// ==============================================================================
// MasterDnsVPN — public embeddable server (for V2bX / other Go hosts)
//
// internal/udpserver is an internal package and cannot be imported by other
// modules. This package is the stable, public surface: an embedder builds a
// node from Options, starts it, manages users, and reads per-user traffic.
// ==============================================================================

package server

import (
	"context"
	"errors"
	"sync"

	"masterdnsvpn-go/internal/config"
	"masterdnsvpn-go/internal/logger"
	"masterdnsvpn-go/internal/security"
	udp "masterdnsvpn-go/internal/udpserver"
)

// UserBytes is a per-user traffic sample (bytes since the last reset).
type UserBytes = udp.UserBytes

// UserRateLimiter lets an embedder pace a user's traffic with its own policy.
type UserRateLimiter = udp.UserRateLimiter

// Options is the minimal per-node configuration an embedder supplies. Every
// other tunnel parameter falls back to the library defaults.
type Options struct {
	Domains           []string // delegated DNS zone(s) — required
	UDPHost           string   // listen host ("" = all interfaces)
	UDPPort           int      // UDP listener port
	EncryptionMethod  int      // 0..5 (NONE/XOR/ChaCha20/AES-128/192/256-GCM)
	EncryptionKey     string   // node transport key (hex; length must match method)
	NodeSecret        string   // secret for per-user token derivation (from panel)
	LogLevel          string   // "error"/"warn"/"info"/"debug" ("" keeps default)
	UseExternalSOCKS5 bool     // route egress through an upstream SOCKS5
	ForwardIP         string   // upstream SOCKS5 host (when UseExternalSOCKS5)
	ForwardPort       int      // upstream SOCKS5 port

	// UserRateLimiter is called when a user is registered. A non-nil result
	// supplies the shared upload and download limit for that account. Returning
	// nil keeps the server's SetUserSpeedLimit pacing for that user.
	UserRateLimiter func(uuid string) UserRateLimiter

	// RequireSessionV2 refuses v1 sessions from registered users. Leave it off
	// until every client in the field speaks v2 (see package sessioncrypto);
	// with it off a node serves both.
	RequireSessionV2 bool
	// MaxSessionsPerUser caps one subscriber's live sessions; a new one then
	// replaces their longest-silent one. 0 keeps the default (8); negative
	// removes the cap.
	MaxSessionsPerUser int
	// DisableEarlyData stops offering early data (a connection's first bytes
	// sent right behind its SYN, one round trip sooner). On by default;
	// clients that predate it never use it.
	DisableEarlyData bool
}

// Server is a running (or startable) MasterDnsVPN node.
type Server struct {
	inner *udp.Server
	log   *logger.Logger

	mu     sync.Mutex
	cancel context.CancelFunc
	done   chan struct{}
}

// New builds a node from opts but does not start it.
func New(opts Options) (*Server, error) {
	if len(opts.Domains) == 0 {
		return nil, errors.New("mdns server: at least one domain is required")
	}
	if opts.UDPPort <= 0 {
		return nil, errors.New("mdns server: UDPPort must be set")
	}

	cfg := config.DefaultServerConfig()
	cfg.Domain = opts.Domains
	cfg.UDPHost = opts.UDPHost
	cfg.UDPPort = opts.UDPPort
	cfg.DataEncryptionMethod = opts.EncryptionMethod
	cfg.NodeSecret = opts.NodeSecret
	cfg.UseExternalSOCKS5 = opts.UseExternalSOCKS5
	cfg.ForwardIP = opts.ForwardIP
	cfg.ForwardPort = opts.ForwardPort
	cfg.RequireSessionV2 = opts.RequireSessionV2
	cfg.EarlyDataEnabled = !opts.DisableEarlyData
	switch {
	case opts.MaxSessionsPerUser > 0:
		cfg.MaxSessionsPerUser = opts.MaxSessionsPerUser
	case opts.MaxSessionsPerUser < 0:
		cfg.MaxSessionsPerUser = 0
	}
	if opts.LogLevel != "" {
		cfg.LogLevel = opts.LogLevel
	}

	cfg, err := config.FinalizeServerConfig(cfg)
	if err != nil {
		return nil, err
	}
	codec, err := security.NewCodec(cfg.DataEncryptionMethod, opts.EncryptionKey)
	if err != nil {
		return nil, err
	}

	log := logger.New("mdns", cfg.LogLevel)
	return &Server{inner: udp.NewWithUserRateLimiter(cfg, log, codec, opts.UserRateLimiter), log: log}, nil
}

// Start binds the listener and then runs the node in the background.
func (s *Server) Start() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		return errors.New("mdns server already started")
	}
	serve, err := s.inner.Listen()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	s.cancel = cancel
	s.done = done
	go func() {
		defer close(done)
		if err := serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
			s.log.Errorf("mdns server stopped: %v", err)
		}
	}()
	return nil
}

// Close stops the node and waits for it to finish.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cancel != nil {
		s.cancel()
		<-s.done
		s.cancel = nil
		s.done = nil
	}
	return nil
}

// AddUser registers a user by V2board UUID (idempotent).
func (s *Server) AddUser(uuid string) { s.inner.AddUser(uuid) }

// DelUser removes a user and closes their current sessions.
func (s *Server) DelUser(uuid string) { s.inner.DelUser(uuid) }

// DelUserAndTakeTraffic removes a user and returns their unreported bytes.
func (s *Server) DelUserAndTakeTraffic(uuid string) UserBytes {
	return s.inner.DelUserAndTakeTraffic(uuid)
}

// UserCount is the number of registered users.
func (s *Server) UserCount() int { return s.inner.UserCount() }

// Traffic returns per-user byte counters, resetting them when reset is true.
func (s *Server) Traffic(reset bool) []UserBytes { return s.inner.Traffic(reset) }

// SetUserSpeedLimit paces a user to bytesPerSecond across both directions;
// zero or negative removes the limit. Users with a rate limiter supplied by the
// embedder use that limiter. Unknown users are ignored.
func (s *Server) SetUserSpeedLimit(uuid string, bytesPerSecond int64) {
	s.inner.SetUserSpeedLimit(uuid, bytesPerSecond)
}

// SessionAuthorizer decides whether an authenticated user may open a session
// from a given address.
type SessionAuthorizer = udp.SessionAuthorizer

// SetSessionAuthorizer installs an authorisation hook, called once per
// handshake after the user's token has been verified. Returning false rejects
// the session; nil (the default) admits everyone.
//
// This is how a device limit is enforced here. The tunnel deliberately does not
// hold that policy: a limit is a property of the subscription and is counted
// across every node the subscriber might be on, which only the panel-facing
// side knows.
func (s *Server) SetSessionAuthorizer(fn SessionAuthorizer) {
	s.inner.SetSessionAuthorizer(fn)
}

// OnlineIPTraffic reports bytes carried per user, per live address, since the
// last reset - what a panel needs to tell a real device from one address out of
// a carrier's rotating pool before enforcing a device limit.
func (s *Server) OnlineIPTraffic(reset bool) map[string]map[string]int64 {
	return s.inner.OnlineIPTraffic(reset)
}

// OnlineIPs reports the source addresses each user has recently been seen from,
// keyed by UUID, so a panel can count devices on this node. Users with no live
// address are omitted.
func (s *Server) OnlineIPs() map[string][]string { return s.inner.OnlineIPs() }
