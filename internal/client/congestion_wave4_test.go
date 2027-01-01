package client

import (
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
	Enums "masterdnsvpn-go/internal/enums"
)

func TestQueryTrackerPathCongestionAIMDAndVegas(t *testing.T) {
	q := newQueryTracker()
	r1 := netip.MustParseAddrPort("198.51.100.10:53")
	base := time.Unix(1_700_000_000, 0)

	// Send 5 packets and verify exact inFlight tracking.
	for i := uint16(1); i <= 5; i++ {
		q.sentAddrPort(dnsID(i), r1, "sock", base)
	}
	ps := q.lookupPathState(r1)
	if ps == nil {
		t.Fatal("missing pathCongestionState")
	}
	if got := ps.inFlight.Load(); got != 5 {
		t.Fatalf("inFlight after 5 sends = %d, want 5", got)
	}

	// Answer 1..3 cleanly at 40ms -> inFlight drops to 2 and cwnd grows.
	initCWND := ps.cwndMilli.Load()
	for i := uint16(1); i <= 3; i++ {
		q.answeredAddrPort(dnsID(i), r1, "sock", base.Add(40*time.Millisecond))
	}
	if got := ps.inFlight.Load(); got != 2 {
		t.Fatalf("inFlight after 3 answers = %d, want 2", got)
	}
	if ps.cwndMilli.Load() <= initCWND {
		t.Fatalf("expected AIMD growth on clean ACKs: before=%d after=%d", initCWND, ps.cwndMilli.Load())
	}

	// Moderate jitter (40ms -> 90ms, well below 100ms+minRTT threshold) must NOT set congested or back off.
	beforeJitter := ps.cwndMilli.Load()
	for i := range 20 {
		id := uint16(100 + i)
		ts := base.Add(time.Duration(i) * 20 * time.Millisecond)
		q.sentAddrPort(dnsID(id), r1, "sock", ts)
		q.answeredAddrPort(dnsID(id), r1, "sock", ts.Add(90*time.Millisecond))
	}
	if ps.congested.Load() {
		t.Fatal("moderate jitter set congested=true")
	}
	if ps.cwndMilli.Load() <= beforeJitter {
		t.Fatalf("moderate jitter triggered false backoff: before=%d after=%d", beforeJitter, ps.cwndMilli.Load())
	}

	// Sustained bufferbloat (srtt >> 40ms + 100ms = 140ms) sets congested=true and triggers Vegas-lite backoff.
	beforeQueue := ps.cwndMilli.Load()
	for i := range 40 {
		id := uint16(200 + i)
		ts := base.Add(time.Second + time.Duration(i)*20*time.Millisecond)
		q.sentAddrPort(dnsID(id), r1, "sock", ts)
		q.answeredAddrPort(dnsID(id), r1, "sock", ts.Add(260*time.Millisecond))
	}
	if !ps.congested.Load() {
		t.Fatal("expected congested=true on sustained bufferbloat")
	}
	if ps.cwndMilli.Load() >= beforeQueue {
		t.Fatalf("expected Vegas-lite backoff on bufferbloat: before=%d after=%d", beforeQueue, ps.cwndMilli.Load())
	}

	// Isolated single drop at or below init CWND must NOT shrink cwnd further.
	ps.cwndMilli.Store(resolverCWNDInitMilli)
	ps.lastDecreaseAt = 0
	ps.lossWindowStartAt = 0
	ps.lossWindowCount = 0
	ps.noteSweepLossLocked(1, base.Add(5*time.Second).UnixNano())
	if ps.cwndMilli.Load() != resolverCWNDInitMilli {
		t.Fatalf("isolated single drop shrunk cwnd below init: got=%d want=%d", ps.cwndMilli.Load(), resolverCWNDInitMilli)
	}

	// Second drop in the same window triggers throttled 7/8 backoff.
	ps.noteSweepLossLocked(1, base.Add(5*time.Second+10*time.Millisecond).UnixNano())
	afterLoss := ps.cwndMilli.Load()
	if afterLoss >= resolverCWNDInitMilli {
		t.Fatalf("expected loss backoff on 2 drops in window: got=%d init=%d", afterLoss, resolverCWNDInitMilli)
	}
	// Third drop inside cooldown window is throttled.
	ps.noteSweepLossLocked(2, base.Add(5*time.Second+20*time.Millisecond).UnixNano())
	if ps.cwndMilli.Load() != afterLoss {
		t.Fatalf("loss backoff was not throttled: before=%d after=%d", afterLoss, ps.cwndMilli.Load())
	}

	// Expiring remaining in-flight packets decrements inFlight to 0.
	_ = q.inFlight(base.Add(10 * time.Second))
	if got := ps.inFlight.Load(); got != 0 {
		t.Fatalf("inFlight after expiry = %d, want 0", got)
	}
}

func TestBalancerCongestionAndSizeAwareRouting(t *testing.T) {
	pool := NewResolverPool(4, nil)
	b := NewBalancer(BalancingLeastLoss, nil, pool)
	qt := newQueryTracker()
	b.SetCongestionTracker(qt)

	small := &Connection{Key: "small", Resolver: "198.51.100.1", ResolverPort: 53, ResolverLabel: "198.51.100.1:53", Domain: "d.test", UploadMTUBytes: 80, DownloadMTUBytes: 500}
	largeA := &Connection{Key: "largeA", Resolver: "198.51.100.2", ResolverPort: 53, ResolverLabel: "198.51.100.2:53", Domain: "d.test", UploadMTUBytes: 150, DownloadMTUBytes: 500}
	largeB := &Connection{Key: "largeB", Resolver: "198.51.100.3", ResolverPort: 53, ResolverLabel: "198.51.100.3:53", Domain: "d.test", UploadMTUBytes: 150, DownloadMTUBytes: 500}

	pool.SetConnections([]*Connection{small, largeA, largeB})
	for _, conn := range []*Connection{small, largeA, largeB} {
		pool.SetConnectionMTU(conn.Key, conn.UploadMTUBytes, conn.UploadMTUBytes*2, conn.DownloadMTUBytes)
		pool.SetConnectionValidity(conn.Key, true)
	}

	// 1. Size-aware filtering excludes small resolver for large payload (>80B).
	got, err := b.SelectTargetsForPayloadInto(nil, Enums.PACKET_STREAM_DATA, 0, 2, 120)
	if err != nil || len(got) != 2 {
		t.Fatalf("SelectTargetsForPayloadInto(120): got=%v err=%v", got, err)
	}
	for _, conn := range got {
		if conn.Key == "small" {
			t.Fatalf("small resolver selected for 120B payload: %+v", got)
		}
	}

	// Small PING/ACK still sees all 3 resolvers.
	allGot, err := b.SelectTargetsForPayloadInto(nil, Enums.PACKET_PING, 0, 3, 16)
	if err != nil || len(allGot) != 3 {
		t.Fatalf("SelectTargetsForPayloadInto(16): got=%d err=%v, want 3", len(allGot), err)
	}

	// 2. Give all resolvers 1 send so loss ranking is active, then saturate largeA (>= 48 inFlight).
	for _, key := range []string{"small", "largeA", "largeB"} {
		b.ReportSend(key)
	}
	now := time.Unix(1_700_000_000, 0)
	apA := netip.MustParseAddrPort("198.51.100.2:53")
	apB := netip.MustParseAddrPort("198.51.100.3:53")
	for i := uint16(1); i <= 50; i++ {
		qt.sentAddrPort(dnsID(i), apA, "s", now)
	}
	qt.sentAddrPort(dnsID(1), apB, "s", now)
	qt.answeredAddrPort(dnsID(1), apB, "s", now.Add(50*time.Millisecond))

	picked, err := b.SelectTargetsForPayloadInto(nil, Enums.PACKET_STREAM_DATA, 0, 1, 120)
	if err != nil || len(picked) != 1 || picked[0].Key != "largeB" {
		t.Fatalf("expected unsaturated largeB, got=%v err=%v", picked, err)
	}

	// 3. Extreme-RTT penalty: unsaturate largeA with 1200ms SRTT, give largeB 50ms/1% loss.
	qt.reset()
	b.ResetServerStats("largeA")
	b.ResetServerStats("largeB")
	b.ReportSend("largeA")
	for range 100 {
		b.ReportSend("largeB")
	}
	b.ReportTimeout("largeB", now, 10*time.Second, 1) // 1/100 = 1% (score 10)

	qt.sentAddrPort(dnsID(10), apA, "s", now)
	qt.answeredAddrPort(dnsID(10), apA, "s", now.Add(1200*time.Millisecond)) // penalty (1200-400)/40 = 20
	qt.sentAddrPort(dnsID(11), apB, "s", now)
	qt.answeredAddrPort(dnsID(11), apB, "s", now.Add(50*time.Millisecond)) // penalty 0

	picked, err = b.SelectTargetsForPayloadInto(nil, Enums.PACKET_STREAM_DATA, 0, 1, 120)
	if err != nil || len(picked) != 1 || picked[0].Key != "largeB" {
		t.Fatalf("expected fast 50ms/1%% largeB to beat 1200ms/0%% largeA, got=%v err=%v", picked, err)
	}
}

func TestAdaptivePullDepth(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	// Explicit PullPipelineDepth must be strictly preserved.
	explicitCfg := config.DefaultClientConfig()
	explicitCfg.RX_TX_Workers = 16
	explicitCfg.PullPipelineDepth = 40
	cExplicit := buildTestClientWithResolvers(explicitCfg, "r0", "r1", "r2", "r3")
	if got := cExplicit.effectivePullDepth(now); got != 40 {
		t.Fatalf("explicit effectivePullDepth = %d, want 40", got)
	}

	// Auto mode: RX_TX_WORKERS=16 -> base=64, ceiling=128. 4 resolvers x 48 = 192 -> clamped to ceiling 128.
	autoCfg, err := loadTestAutoConfig(t)
	if err != nil {
		t.Fatal(err)
	}
	c := buildTestClientWithResolvers(autoCfg, "r0", "r1", "r2", "r3")
	if got := c.effectivePullDepth(now); got != 128 {
		t.Fatalf("4-resolver auto effectivePullDepth = %d, want 128", got)
	}

	// Merely saturated (not congested!) must NOT choke pulling to 0.
	for r := range 4 {
		ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(5300+r))
		for i := uint16(1); i <= 48; i++ {
			c.queries.sentAddrPort(dnsID(i), ap, "s", now)
		}
	}
	if got := c.effectivePullDepth(now); got < 64 {
		t.Fatalf("saturated non-congested auto effectivePullDepth = %d, want >= base 64", got)
	}

	// Genuine Vegas bufferbloat (congested=true) backs down to base (never 0).
	ap0 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 5300)
	ps0 := c.queries.lookupPathState(ap0)
	ps0.congested.Store(true)
	if got := c.effectivePullDepth(now); got != 64 {
		t.Fatalf("congested auto effectivePullDepth = %d, want base 64", got)
	}

	// Single resolver keeps base floor (64) instead of choking below base.
	c1 := buildTestClientWithResolvers(autoCfg, "r0")
	if got := c1.effectivePullDepth(now); got != 64 {
		t.Fatalf("1-resolver auto effectivePullDepth = %d, want base 64", got)
	}
}

func loadTestAutoConfig(t *testing.T) (config.ClientConfig, error) {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "client_config.toml")
	resPath := filepath.Join(dir, "client_resolvers.txt")
	if err := os.WriteFile(resPath, []byte("127.0.0.1:5300\n"), 0o600); err != nil {
		return config.ClientConfig{}, err
	}
	if err := os.WriteFile(cfgPath, []byte(`
PROTOCOL_TYPE = "SOCKS5"
DOMAINS = ["t.example.com"]
DATA_ENCRYPTION_METHOD = 0
RX_TX_WORKERS = 16
`), 0o600); err != nil {
		return config.ClientConfig{}, err
	}
	return config.LoadClientConfig(cfgPath)
}
