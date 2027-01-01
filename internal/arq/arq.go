// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
// Package arq provides a high-performance, QUIC-inspired reliable transport
// overlay specifically designed to operate over DNS/UDP architectures.
// ==============================================================================
package arq

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// StreamState mirrors Python's Stream_State enum
type StreamState int

const (
	StateOpen StreamState = iota
	StateHalfClosedLocal
	StateHalfClosedRemote
	StateClosing
	StateReset
	StateClosed
	StateDraining
	StateTimeWait
)

// PacketEnqueuer abstracts the transmission layer (Client or Server stream)
type PacketEnqueuer interface {
	PushTXPacket(priority int, packetType uint8, sequenceNum uint16, fragmentID uint8, totalFragments uint8, compressionType uint8, ttl time.Duration, payload []byte) bool
}

type sackEnqueuer interface {
	PushOrReplaceSACK(priority int, cumAck uint16, payload []byte) bool
}

type terminalOwner interface {
	OnARQClosed(reason string)
}

type queuedDataRemover interface {
	RemoveQueuedData(sequenceNum uint16) bool
}

type queuedDataNackRemover interface {
	RemoveQueuedDataNack(sequenceNum uint16) bool
}

type txBacklogChecker interface {
	HasPendingTX() bool
}

type Logger interface {
	Debugf(format string, args ...any)
	Infof(format string, args ...any)
	Errorf(format string, args ...any)
}

type DummyLogger struct{}

func (d *DummyLogger) Debugf(f string, a ...any) {}
func (d *DummyLogger) Infof(f string, a ...any)  {}
func (d *DummyLogger) Errorf(f string, a ...any) {}

type arqDataItem struct {
	Data            []byte
	CreatedAt       time.Time
	LastSentAt      time.Time
	Dispatched      bool
	LastNackSentAt  time.Time
	Retries         int
	CurrentRTO      time.Duration
	SampleEligible  bool
	CompressionType uint8
	TTL             time.Duration
}

type arqControlItem struct {
	PacketType     uint8
	SequenceNum    uint16
	FragmentID     uint8
	TotalFragments uint8
	AckType        uint8
	Payload        []byte
	Priority       int
	CreatedAt      time.Time
	LastSentAt     time.Time
	Dispatched     bool
	Retries        int
	CurrentRTO     time.Duration
	SampleEligible bool
	TTL            time.Duration
}

type adaptiveRTOState struct {
	srtt        time.Duration
	rttvar      time.Duration
	currentBase time.Duration
	initialized bool
}

type rtxJob struct {
	sn              uint16
	data            []byte
	compressionType uint8
}
type rxPayload struct {
	sn   uint16
	data []byte
}

// rxQueue hands received payloads from the packet workers to rxLoop, in
// order. It grows with the backlog instead of reserving its whole limit up
// front: the channel it replaces held 512 payloads, 16 KB on every stream
// whether it ever received a byte or not.
type rxQueue struct {
	mu     sync.Mutex
	items  []rxPayload
	limit  int
	notify chan struct{}
}

func newRxQueue(limit int) *rxQueue {
	return &rxQueue{limit: max(limit, 1), notify: make(chan struct{}, 1)}
}

// push queues p; false when the queue is at its limit.
func (q *rxQueue) push(p rxPayload) bool {
	q.mu.Lock()
	if len(q.items) >= q.limit {
		q.mu.Unlock()
		return false
	}
	q.items = append(q.items, p)
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
	return true
}

// take moves everything queued into dst (reused) and empties the queue.
func (q *rxQueue) take(dst []rxPayload) []rxPayload {
	q.mu.Lock()
	dst = append(dst[:0], q.items...)
	clear(q.items)
	if cap(q.items) > 64 {
		q.items = nil
	} else {
		q.items = q.items[:0]
	}
	q.mu.Unlock()
	return dst
}

func (q *rxQueue) len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items)
}

var setupControlPacketTypes = map[uint8]bool{
	Enums.PACKET_STREAM_SYN: true,
	Enums.PACKET_SOCKS5_SYN: true,
}

type ackStamp struct {
	sn   uint16
	atNs int64
}

type ARQ struct {
	mu sync.RWMutex

	streamID             uint16
	sessionID            uint8
	ioReady              bool
	streamWorkersStarted bool
	enqueuer             PacketEnqueuer
	localConn            io.ReadWriteCloser
	logger               Logger

	mtu             int
	compressionType uint8

	// Sequence and buffers
	sndUna         uint16
	sndNxt         uint16
	rcvNxt         uint16
	sndBuf         map[uint16]*arqDataItem
	sndBufLen      atomic.Int32
	rcvBuf         map[uint16][]byte
	recentDataAcks [64]ackStamp
	controlSndBuf  map[uint32]*arqControlItem // key: ptype << 24 | sn << 8 | fragID

	// Stream lifecycle and flags
	state        StreamState
	closed       bool
	closeReason  string
	lastActivity time.Time

	closeReadSent     bool
	closeReadReceived bool
	closeReadAcked    bool
	closeReadSeqSent  *uint16

	closeWriteSent     bool
	closeWriteReceived bool
	closeWriteAcked    bool
	closeWriteSeqSent  *uint16

	rstReceived bool
	rstSent     bool
	rstAcked    bool
	rstSeqSent  *uint16

	localWriteClosed   bool
	localWriterBroken  bool
	localWritePending  bool
	stopLocalRead      bool
	deferredClose      bool
	deferredReason     string
	deferredDeadline   time.Time
	deferredPacket     uint8
	clientEOFAt        time.Time
	closeReadAckedAt   time.Time
	lastDuplicateAckAt time.Time
	waitingAck         bool
	waitingAckFor      uint8
	ackWaitDeadline    time.Time
	drainProgressAt    time.Time
	drainQueueFailAt   time.Time
	drainQueueFails    int
	drainStallLogged   bool

	IsClient bool

	// Backpressure
	windowSize        int
	receiveWindowSize int
	limit             int
	windowNotFull     chan struct{} // Acts as asyncio.Event
	writeLock         sync.Mutex    // equivalent to asyncio.Lock for writer

	// Tuning Configuration
	rto                  time.Duration
	maxRTO               time.Duration
	inactivityTimeout    time.Duration
	dataPacketTTL        time.Duration
	maxDataRetries       int
	terminalDrainTimeout time.Duration
	terminalAckWait      time.Duration

	// Control-plane tuning
	enableControlReliability bool
	controlRto               time.Duration
	controlMaxRto            time.Duration
	controlMaxRetries        int
	controlPacketTTL         time.Duration
	dataAdaptiveRTO          adaptiveRTOState
	controlAdaptiveRTO       adaptiveRTOState
	dataNackMaxGap           int
	dataNackInitialDelay     time.Duration
	dataNackRepeatInterval   time.Duration

	// Virtual streams do not emit local close side effects.
	isVirtual bool

	firstDataNackSeen map[uint16]time.Time
	lastDataNackSent  map[uint16]time.Time
	// nackPrunedAt is the rcvNxt the NACK state was last pruned against. A
	// prune at the same rcvNxt deletes nothing unless an entry behind it was
	// added since (nackStaleAdded), so it is skipped: it walked both maps on
	// every packet that arrived ahead of the next expected one.
	nackPrunedAt   uint16
	nackPruned     bool
	nackStaleAdded bool
	// closedFlag and resetFlag mirror closed and IsReset's condition for the
	// readers that only ask: the server asks for every packet it routes to a
	// stream, and the read lock it took waited on every writer of a.mu.
	// Written with the fields they mirror, under a.mu.
	closedFlag  atomic.Bool
	resetFlag   atomic.Bool
	sackEnabled atomic.Bool

	// Concurrency
	ctx            context.Context
	cancel         context.CancelFunc
	wg             sync.WaitGroup
	flushSignal    chan struct{}
	rtxWake        chan struct{}
	rtxQuiet       atomic.Bool // retransmitLoop is in its quiet-mode sleep
	rxQueue        *rxQueue
	pendingInbound int
}

type closeWriter interface {
	CloseWrite() error
}

type writeDeadlineSetter interface {
	SetWriteDeadline(time.Time) error
}

type ioErrorClass int

const (
	ioErrorFatal ioErrorClass = iota
	ioErrorTimeout
	ioErrorEOF
	ioErrorClosed
	ioErrorTransient
)

const (
	ioRetryBackoff         = 100 * time.Millisecond
	ioTransientReadBudget  = 3 * time.Second
	ioTransientWriteBudget = 3
)

func classifyIOError(err error) ioErrorClass {
	if err == nil {
		return ioErrorFatal
	}
	if errors.Is(err, io.EOF) {
		return ioErrorEOF
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, io.ErrClosedPipe) {
		return ioErrorClosed
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		if netErr.Timeout() {
			return ioErrorTimeout
		}
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if errors.Is(opErr.Err, syscall.EAGAIN) || errors.Is(opErr.Err, syscall.EWOULDBLOCK) || errors.Is(opErr.Err, syscall.EINTR) {
			return ioErrorTransient
		}
	}
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EINTR) {
		return ioErrorTransient
	}
	return ioErrorFatal
}

// Config represents the extensive ARQ tuning configuration identically ported from Python
type Config struct {
	WindowSize                  int
	RTO                         float64
	MaxRTO                      float64
	IsVirtual                   bool
	StartPaused                 bool
	EnableControlReliability    bool
	ControlRTO                  float64
	ControlMaxRTO               float64
	ControlMaxRetries           int
	InactivityTimeout           float64
	DataPacketTTL               float64
	MaxDataRetries              int
	ControlPacketTTL            float64
	DataNackMaxGap              int
	DataNackInitialDelaySeconds float64
	DataNackRepeatSeconds       float64
	TerminalDrainTimeout        float64
	TerminalAckWaitTimeout      float64
	CompressionType             uint8
	IsClient                    bool
	InboundQueueSize            int
	EnableSACK                  bool
}

type CloseOptions struct {
	Force          bool
	SendRST        bool
	SendCloseWrite bool
	SendCloseRead  bool
	AfterDrain     bool
	TTL            time.Duration
}

func (a *ARQ) IsClosed() bool {
	return a.closedFlag.Load()
}

func (a *ARQ) SetSACKEnabled(enabled bool) {
	if a == nil {
		return
	}
	a.sackEnabled.Store(enabled)
}

func (a *ARQ) SACKEnabled() bool {
	return a != nil && a.sackEnabled.Load()
}

func (a *ARQ) State() StreamState {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.state
}

func (a *ARQ) HasPendingSequence(sn uint16) bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	_, ok := a.sndBuf[sn]
	return ok
}

// NewARQ instantiates a pristine reliable streaming overlay suitable for client or server
func NewARQ(streamID uint16, sessionID uint8, enqueuer PacketEnqueuer, localConn io.ReadWriteCloser, mtu int, logger Logger, cfg Config) *ARQ {
	if logger == nil {
		logger = &DummyLogger{}
	}

	windowSize := max(cfg.WindowSize, 300)
	receiveWindowSize := max(windowSize, windowSize*2)

	limit := max(int(float64(windowSize)*0.8), 50)

	a := &ARQ{
		streamID:  streamID,
		sessionID: sessionID,
		ioReady:   !cfg.StartPaused,
		enqueuer:  enqueuer,
		localConn: localConn,
		logger:    logger,
		mtu:       mtu,

		sndBuf:        make(map[uint16]*arqDataItem),
		rcvBuf:        make(map[uint16][]byte),
		controlSndBuf: make(map[uint32]*arqControlItem),

		state:        StateOpen,
		lastActivity: time.Now(),

		windowSize:        windowSize,
		receiveWindowSize: receiveWindowSize,
		limit:             limit,
		windowNotFull:     make(chan struct{}, 1),
		writeLock:         sync.Mutex{},
		flushSignal:       make(chan struct{}, 1),
		rtxWake:           make(chan struct{}, 1),

		inactivityTimeout:    time.Duration(maxF(120.0, cfg.InactivityTimeout) * float64(time.Second)),
		dataPacketTTL:        time.Duration(maxF(120.0, cfg.DataPacketTTL) * float64(time.Second)),
		maxDataRetries:       maxI(60, cfg.MaxDataRetries),
		terminalDrainTimeout: time.Duration(maxF(60.0, cfg.TerminalDrainTimeout) * float64(time.Second)),
		terminalAckWait:      time.Duration(maxF(30.0, cfg.TerminalAckWaitTimeout) * float64(time.Second)),

		enableControlReliability: cfg.EnableControlReliability,
		controlMaxRetries:        maxI(5, cfg.ControlMaxRetries),
		controlPacketTTL:         time.Duration(maxF(120.0, cfg.ControlPacketTTL) * float64(time.Second)),
		dataNackMaxGap:           maxI(0, cfg.DataNackMaxGap),
		dataNackInitialDelay:     time.Duration(maxF(0.0, cfg.DataNackInitialDelaySeconds) * float64(time.Second)),
		dataNackRepeatInterval:   time.Duration(maxF(0.1, cfg.DataNackRepeatSeconds) * float64(time.Second)),

		isVirtual:         cfg.IsVirtual,
		compressionType:   cfg.CompressionType,
		firstDataNackSeen: make(map[uint16]time.Time),
		lastDataNackSent:  make(map[uint16]time.Time),

		rxQueue: newRxQueue(func() int {
			if cfg.InboundQueueSize > 0 {
				return cfg.InboundQueueSize
			}

			if windowSize <= 512 {
				return windowSize * 4
			} else if windowSize <= 2048 {
				return windowSize * 2
			}

			return windowSize + (windowSize / 2)
		}()),
	}

	a.streamWorkersStarted = false
	a.sackEnabled.Store(cfg.EnableSACK)

	// Apply Event unblock state
	a.signalWindowNotFull()

	userMaxRto := maxF(0.05, cfg.MaxRTO)
	a.maxRTO = time.Duration(userMaxRto * float64(time.Second))
	a.rto = time.Duration(minF(maxF(0.05, cfg.RTO), userMaxRto) * float64(time.Second))

	userControlMaxRto := maxF(0.05, cfg.ControlMaxRTO)
	a.controlMaxRto = time.Duration(userControlMaxRto * float64(time.Second))
	a.controlRto = time.Duration(minF(maxF(0.05, cfg.ControlRTO), userControlMaxRto) * float64(time.Second))
	a.dataAdaptiveRTO = adaptiveRTOState{currentBase: a.rto}
	a.controlAdaptiveRTO = adaptiveRTOState{currentBase: a.controlRto}
	a.IsClient = cfg.IsClient

	a.ctx, a.cancel = context.WithCancel(context.Background())
	return a
}

// Start launches the core background loops for IO multiplexing and retransmission
func (a *ARQ) Start() {
	a.wg.Add(1)
	go a.retransmitLoop()

	a.wg.Add(1)
	go a.rxLoop()

	if a.ioReady {
		a.startStreamWorkers()
	}
}

func (a *ARQ) startStreamWorkers() {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.streamWorkersStarted {
		return
	}

	if a.localConn == nil {
		return
	}

	a.streamWorkersStarted = true

	a.wg.Add(1)
	go a.ioLoop()

	a.wg.Add(1)
	go a.writeLoop()

	a.signalFlushReady()
}

func (a *ARQ) SetLocalConn(conn io.ReadWriteCloser) {
	a.mu.Lock()
	if a.localConn != nil {
		a.mu.Unlock()
		return
	}
	a.localConn = conn
	shouldStart := a.ctx != nil && a.ctx.Err() == nil && a.ioReady
	a.mu.Unlock()

	if shouldStart {
		a.startStreamWorkers()
		a.signalFlushReady()
	}
}

func (a *ARQ) SetIOReady(ready bool) {
	a.mu.Lock()
	changed := a.ioReady != ready
	a.ioReady = ready
	a.mu.Unlock()

	if !changed {
		return
	}

	if ready {
		a.startStreamWorkers()
		a.signalFlushReady()
	}
}

// Done returns a channel that is closed when the ARQ context is cancelled or the stream is closed.
func (a *ARQ) Done() <-chan struct{} {
	return a.ctx.Done()
}

// ---------------------------------------------------------------------
// Small Utilities
// ---------------------------------------------------------------------

func minF(x, y float64) float64 {
	if x < y {
		return x
	}
	return y
}

func maxF(x, y float64) float64 {
	if x > y {
		return x
	}
	return y
}

func maxI(x, y int) int {
	if x > y {
		return x
	}
	return y
}

func absDuration(d time.Duration) time.Duration {
	if d < 0 {
		return -d
	}
	return d
}

func clampDuration(v, minV, maxV time.Duration) time.Duration {
	if v < minV {
		return minV
	}
	if v > maxV {
		return maxV
	}
	return v
}

// adaptiveRTOFloor is how low a measured RTO may go. The configured RTO is
// only the starting point, used before the first round trip is measured.
//
// ⚠️ It used to be the floor as well, and every sample was clamped up to it
// before being averaged, so on a 150 ms path the "adaptive" RTO stayed at the
// configured 1 s: each lost packet cost a second or more. A lost chat message
// or TLS record is exactly that kind of loss - the last packet of a burst,
// with nothing after it to reveal the gap - and only the timer recovers it.
const adaptiveRTOFloor = 200 * time.Millisecond

func adaptiveFloor(configured time.Duration) time.Duration {
	if configured < adaptiveRTOFloor {
		return configured
	}
	return adaptiveRTOFloor
}

func updateAdaptiveRTO(state adaptiveRTOState, sample, minRTO, maxRTO time.Duration) adaptiveRTOState {
	sample = clampDuration(sample, time.Millisecond, maxRTO)

	if !state.initialized {
		state.srtt = sample
		state.rttvar = sample / 2
		state.initialized = true
	} else {
		delta := absDuration(state.srtt - sample)
		state.rttvar = time.Duration((3*state.rttvar + delta) / 4)
		state.srtt = time.Duration((7*state.srtt + sample) / 8)
	}

	state.currentBase = clampDuration(state.srtt+4*state.rttvar, minRTO, maxRTO)
	return state
}

const (
	dataRetransmitRTOGrowthFactor    = 1.35
	controlRetransmitRTOGrowthFactor = 1.25
	setupControlRTOGrowthFactor      = 1.15
)

// ---------------------------------------------------------------------
// Flow Control & Shared State Helpers
// ---------------------------------------------------------------------

// interruptLocalReadLocked wakes ioLoop out of a blocked read of the local
// connection, so it sees stopLocalRead or closed. Caller holds a.mu.
func (a *ARQ) interruptLocalReadLocked() {
	if c, ok := a.localConn.(interface{ SetReadDeadline(time.Time) error }); ok {
		_ = c.SetReadDeadline(time.Unix(1, 0))
	}
}

func (a *ARQ) signalWindowNotFull() {
	select {
	case a.windowNotFull <- struct{}{}:
	default:
	}
}

// waitWindowNotFull blocks while the send window is full. timer belongs to
// the caller (ioLoop) and is reused; it used to be a new timer per call, one
// allocation for every read of the local connection.
func (a *ARQ) waitWindowNotFull(timer *time.Timer) {
	waitStarted := time.Time{}

	for {
		a.mu.RLock()
		sndBufLen := len(a.sndBuf)
		if sndBufLen < a.limit || a.closed {
			a.mu.RUnlock()
			return
		}
		a.mu.RUnlock()

		now := time.Now()
		if waitStarted.IsZero() {
			waitStarted = now
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(200 * time.Millisecond)

		select {
		case <-a.windowNotFull:
		case <-timer.C:
		case <-a.ctx.Done():
			return
		}
	}
}

// wakeRetransmit ends a quiet-mode sleep of retransmitLoop, so a packet sent
// or received after a long silence is tracked on its normal schedule. On a
// busy stream the loop is not in quiet mode and this is one atomic load.
func (a *ARQ) wakeRetransmit() {
	if !a.rtxQuiet.Load() {
		return
	}
	select {
	case a.rtxWake <- struct{}{}:
	default:
	}
}

func (a *ARQ) signalFlushReady() {
	select {
	case a.flushSignal <- struct{}{}:
	default:
	}
}

// IsReset checks whether stream is explicitly in reset path
func (a *ARQ) IsReset() bool {
	return a.resetFlag.Load()
}

// setState atomically transitions the stream. Caller must hold a.mu.
func (a *ARQ) setState(newState StreamState) {
	a.state = newState
	a.resetFlag.Store(newState == StateReset || a.rstReceived || a.rstSent)
}

func (a *ARQ) closeReadReceivedLocked() bool {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.closeReadReceived
}

func (a *ARQ) isClosed() bool {
	return a.IsClosed()
}

// PendingSendCount returns the number of outbound data packets currently awaiting ACK.
func (a *ARQ) PendingSendCount() int {
	if a == nil {
		return 0
	}
	return int(a.sndBufLen.Load())
}

func (a *ARQ) advanceSndUnaLocked() {
	for a.sndUna != a.sndNxt {
		if _, exists := a.sndBuf[a.sndUna]; exists {
			return
		}
		a.sndUna++
	}
}

// clearAllQueues is used to wipe state instantly (RST / Abort semantics)
// Caller must hold a.mu.
func (a *ARQ) clearAllQueues(clearControl bool) {
	a.sndBuf = make(map[uint16]*arqDataItem)
	a.sndUna = a.sndNxt
	a.sndBufLen.Store(0)
	a.rcvBuf = make(map[uint16][]byte)
	if clearControl {
		a.controlSndBuf = make(map[uint32]*arqControlItem)
	}
	a.clearDataNackStateLocked()

	a.signalWindowNotFull()
}

// clearDataNackStateLocked clears data NACK tracking maps.
// Caller must hold a.mu.
func (a *ARQ) clearDataNackStateLocked() {
	clear(a.firstDataNackSeen)
	clear(a.lastDataNackSent)
}

func (a *ARQ) clearOutboundStateLocked(clearControl bool) {
	if remover, ok := a.enqueuer.(queuedDataRemover); ok {
		for sn := range a.sndBuf {
			remover.RemoveQueuedData(sn)
		}
	}

	if nackRemover, ok := a.enqueuer.(queuedDataNackRemover); ok {
		for sn := range a.lastDataNackSent {
			nackRemover.RemoveQueuedDataNack(sn)
		}
	}

	a.sndBuf = make(map[uint16]*arqDataItem)
	a.sndBufLen.Store(0)
	if clearControl {
		a.controlSndBuf = make(map[uint32]*arqControlItem)
	}
	a.clearDataNackStateLocked()
	a.signalWindowNotFull()
}

func (a *ARQ) contiguousReadyLocked() int {
	ready := 0
	for sn := a.rcvNxt; ; sn++ {
		if _, exists := a.rcvBuf[sn]; !exists {
			break
		}
		ready++
	}
	return ready
}

func formatAgoFrom(now time.Time, ts time.Time) string {
	if ts.IsZero() {
		return "-"
	}
	return now.Sub(ts).Round(time.Millisecond).String()
}

func formatDeadlineDelta(now time.Time, deadline time.Time) string {
	if deadline.IsZero() {
		return "-"
	}
	delta := deadline.Sub(now).Round(time.Millisecond)
	return delta.String()
}

// dataTimerRTO is how long a sent data packet waits for its ACK before it is
// sent again.
//
// ⚠️ A packet takes the stream's RTO when it is queued, and a stream starts on
// the configured one (ARQ_INITIAL_RTO_SECONDS, 1 s by default) until its first
// round trip is measured. A burst queued in that first instant - an upload, a
// page's first request - kept the 1 s timer after the path had been measured
// at a fraction of it, and a packet lost at the end of the burst, with nothing
// after it to reveal the gap, held the stream for a second: TestTrafficEfficiency
// took ~1.3 s instead of ~0.3 s in about half its runs. A first transmission
// now follows the current estimate when that is shorter, as RFC 6298 (5.3)
// restarts the timer with the current RTO; a retransmission keeps its backoff.
func dataTimerRTO(info *arqDataItem, current time.Duration) time.Duration {
	if info.Retries == 0 && current > 0 && current < info.CurrentRTO {
		return current
	}
	return info.CurrentRTO
}

func (a *ARQ) currentDataBaseRTO() time.Duration {
	base := a.dataAdaptiveRTO.currentBase
	if base <= 0 {
		return a.rto
	}
	return clampDuration(base, adaptiveFloor(a.rto), a.maxRTO)
}

func (a *ARQ) currentControlBaseRTO() time.Duration {
	base := a.controlAdaptiveRTO.currentBase
	if base <= 0 {
		return a.controlRto
	}
	return clampDuration(base, adaptiveFloor(a.controlRto), a.controlMaxRto)
}

func (a *ARQ) noteSuccessfulDataSample(sample time.Duration) {
	a.mu.Lock()
	a.dataAdaptiveRTO = updateAdaptiveRTO(a.dataAdaptiveRTO, sample, adaptiveFloor(a.rto), a.maxRTO)
	a.mu.Unlock()
}

func (a *ARQ) noteSuccessfulControlSample(sample time.Duration) {
	a.mu.Lock()
	a.controlAdaptiveRTO = updateAdaptiveRTO(a.controlAdaptiveRTO, sample, adaptiveFloor(a.controlRto), a.controlMaxRto)
	a.mu.Unlock()
}

func (a *ARQ) NoteTXPacketDequeued(packetType uint8, sequenceNum uint16, fragmentID uint8) {
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()

	switch packetType {
	case Enums.PACKET_STREAM_DATA, Enums.PACKET_STREAM_RESEND:
		if info, exists := a.sndBuf[sequenceNum]; exists {
			info.LastSentAt = now
			info.Dispatched = true
		}
	default:
		if !a.enableControlReliability {
			return
		}
		key := uint32(packetType)<<24 | uint32(sequenceNum)<<8 | uint32(fragmentID)
		if info, exists := a.controlSndBuf[key]; exists {
			info.LastSentAt = now
			info.Dispatched = true
		}
	}
}

// ---------------------------------------------------------------------
// Transitions & Hooks
// ---------------------------------------------------------------------
func (a *ARQ) MarkCloseReadSent() {
	a.mu.Lock()
	a.closeReadSent = true

	if a.closeReadReceived {
		a.setState(StateClosing)
	} else {
		a.setState(StateHalfClosedLocal)
	}
	a.mu.Unlock()

	a.tryFinalizeRemoteEOF()
}

func (a *ARQ) MarkCloseReadReceived() {
	a.mu.Lock()
	if a.isVirtual {
		a.mu.Unlock()
		return
	}

	a.closeReadReceived = true

	if a.closeReadSent {
		a.setState(StateClosing)
	} else {
		a.setState(StateHalfClosedRemote)
	}
	a.mu.Unlock()

	a.signalFlushReady()
	a.tryFinalizeRemoteEOF()
}

func (a *ARQ) markCloseReadAcked() {
	a.mu.Lock()
	a.closeReadAcked = true
	a.closeReadAckedAt = time.Now()

	if a.closeReadReceived {
		a.setState(StateClosing)
	}

	a.mu.Unlock()
}

func (a *ARQ) MarkCloseWriteSent() {
	a.mu.Lock()
	a.closeWriteSent = true
	a.localWriterBroken = true
	a.localWriteClosed = true
	a.rcvBuf = make(map[uint16][]byte)
	if a.closeReadReceived {
		a.setState(StateClosing)
	}
	a.mu.Unlock()
}

func (a *ARQ) MarkCloseWriteReceived() {
	a.mu.Lock()
	if a.isVirtual {
		a.mu.Unlock()
		return
	}
	a.closeWriteReceived = true
	a.stopLocalRead = true
	a.interruptLocalReadLocked()

	if remover, ok := a.enqueuer.(queuedDataRemover); ok {
		for sn := range a.sndBuf {
			remover.RemoveQueuedData(sn)
		}
	}
	a.sndBuf = make(map[uint16]*arqDataItem)
	a.sndBufLen.Store(0)
	a.signalWindowNotFull()
	a.mu.Unlock()

	// A peer close-write can empty outbound state without passing through ReceiveAck.
	// If we were draining toward a deferred terminal packet, re-evaluate it now.
	a.settleTerminalDrain()
	a.tryFinalizeRemoteEOF()
}

func (a *ARQ) markCloseWriteAcked() {
	a.mu.Lock()
	a.closeWriteAcked = true
	a.localWriterBroken = true
	a.localWriteClosed = true
	a.mu.Unlock()
}

func (a *ARQ) maybeInitiateClientCloseReadAfterWriterBreak() {
	a.mu.Lock()
	shouldInitiate := a.IsClient &&
		a.localWriterBroken &&
		!a.closed &&
		!a.rstSent &&
		!a.rstReceived &&
		!a.closeReadSent &&
		!a.closeReadReceived
	pendingOutbound := len(a.sndBuf) > 0 || a.localWritePending
	a.mu.Unlock()

	if !shouldInitiate {
		return
	}

	a.Close("Client local endpoint disconnected after write side closed", CloseOptions{
		SendCloseRead: true,
		AfterDrain:    pendingOutbound,
	})
}

func (a *ARQ) tryFinalizeClientLocalDisconnect() {
	a.mu.Lock()
	shouldClose := a.IsClient &&
		!a.closed &&
		a.localWriterBroken &&
		a.closeWriteAcked &&
		a.closeReadSent &&
		a.closeReadAcked &&
		len(a.sndBuf) == 0 &&
		len(a.rcvBuf) == 0 &&
		a.pendingInbound == 0 &&
		!a.localWritePending &&
		!a.waitingAck &&
		!a.deferredClose
	a.mu.Unlock()

	if shouldClose {
		a.finalizeClose("client local disconnect completed")
	}
}

func (a *ARQ) markLocalWriterBroken(reason string) {
	a.mu.Lock()
	a.localWriterBroken = true
	a.localWritePending = false
	a.rcvBuf = make(map[uint16][]byte)
	a.mu.Unlock()
}

func (a *ARQ) noteClientEOF(now time.Time) {
	a.mu.Lock()
	if a.IsClient && a.clientEOFAt.IsZero() {
		a.clientEOFAt = now
	}
	a.mu.Unlock()
}

func (a *ARQ) halfCloseLocalWriter() {
	a.mu.Lock()
	if a.localWriteClosed || a.closed {
		a.mu.Unlock()
		return
	}

	a.localWriteClosed = true
	conn := a.localConn
	a.mu.Unlock()

	if conn == nil {
		return
	}

	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}

func (a *ARQ) clearWaitingAck(packetType uint8) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.waitingAck && a.waitingAckFor == packetType {
		a.waitingAck = false
		a.waitingAckFor = 0
		a.ackWaitDeadline = time.Time{}
	}
}

func (a *ARQ) resetDrainTrackingLocked(now time.Time) {
	a.drainProgressAt = now
	a.drainQueueFailAt = time.Time{}
	a.drainQueueFails = 0
	a.drainStallLogged = false
}

func (a *ARQ) noteDrainProgressLocked(now time.Time) {
	a.resetDrainTrackingLocked(now)
}

func (a *ARQ) noteDrainQueueFailure(now time.Time) {
	a.mu.Lock()
	if a.deferredClose || a.state == StateDraining {
		a.drainQueueFailAt = now
		a.drainQueueFails++
	}
	a.mu.Unlock()
}

// finalAckRepeatFor bounds the final-ACK repeats to this long after the
// stream's last activity: a lost ACK is recovered within a few repeats, and a
// server that keeps its side open for minutes (a keep-alive connection the
// local app has closed) is not waiting for one. Unbounded, it went out every
// 2 s for as long as the server stayed open, and each one counted as
// traffic, which kept the whole tunnel polling at its fastest rate.
const finalAckRepeatFor = 12 * time.Second

func (a *ARQ) runFinalAckWatchdog(now time.Time) {
	a.mu.Lock()
	silentFor := now.Sub(a.lastActivity)
	shouldAck := !a.closed &&
		!a.rstSent &&
		!a.rstReceived &&
		a.IsClient &&
		a.closeReadSent &&
		a.closeReadAcked &&
		!a.closeReadReceived &&
		!a.closeWriteSent &&
		!a.closeWriteAcked &&
		!a.closeWriteReceived &&
		!a.localWriterBroken &&
		len(a.rcvBuf) == 0 &&
		a.pendingInbound == 0 &&
		!a.localWritePending &&
		a.rcvNxt > 0 &&
		silentFor >= 2*time.Second &&
		silentFor < finalAckRepeatFor &&
		(a.lastDuplicateAckAt.IsZero() || now.Sub(a.lastDuplicateAckAt) >= 2*time.Second)
	if !shouldAck {
		a.mu.Unlock()
		return
	}

	ackSN := a.rcvNxt - 1
	var sackCum uint16
	var sackBitmap uint64
	useSACK := a.sackEnabled.Load()
	if useSACK {
		sackCum, sackBitmap = a.buildSACKLocked()
	}
	lastActivityAgo := now.Sub(a.lastActivity).Round(time.Millisecond)
	a.lastDuplicateAckAt = now
	a.mu.Unlock()

	a.logger.Debugf(
		"ARQ Final ACK Watchdog | Session: %d | Stream: %d | AckSeq: %d | LastActivityAgo: %s",
		a.sessionID,
		a.streamID,
		ackSN,
		lastActivityAgo,
	)

	if useSACK {
		a.emitSACK(sackCum, sackBitmap)
		return
	}

	a.enqueuer.PushTXPacket(
		Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
		Enums.PACKET_STREAM_DATA_ACK,
		ackSN, 0, 0, 0, 0, nil,
	)
}

func (a *ARQ) clearTrackedControlPacket(packetType uint8, sequenceNum uint16, fragmentID uint8) {
	a.mu.Lock()
	delete(a.controlSndBuf, uint32(packetType)<<24|uint32(sequenceNum)<<8|uint32(fragmentID))
	a.mu.Unlock()
}

func (a *ARQ) tryFinalizeRemoteEOF() {
	a.mu.Lock()
	waitingForCloseReadAck := a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_READ
	receiveDrained := (len(a.rcvBuf) == 0 && a.pendingInbound == 0) || a.localWriterBroken
	writeSideSettled := (!a.localWriterBroken && (!a.closeWriteSent || a.closeWriteAcked)) ||
		(a.localWriterBroken && (a.closeWriteAcked || a.closeWriteReceived))
	shouldClose := !a.closed &&
		a.closeReadReceived &&
		receiveDrained &&
		(!a.localWritePending || a.localWriterBroken) &&
		(a.closeReadAcked || (a.closeReadSent && !waitingForCloseReadAck)) &&
		writeSideSettled
	a.mu.Unlock()

	if shouldClose {
		a.finalizeClose("close handshake completed")
		return
	}

	a.tryFinalizeClientLocalDisconnect()
}

func (a *ARQ) tryFinalizePeerResetDrain() bool {
	a.mu.Lock()
	if !a.rstReceived || a.closed {
		a.mu.Unlock()
		return false
	}

	contiguousReady := a.contiguousReadyLocked()
	rcvBufLen := len(a.rcvBuf)
	pendingInbound := a.pendingInbound
	localWritePending := a.localWritePending
	a.mu.Unlock()

	if contiguousReady > 0 {
		a.signalFlushReady()
		return false
	}

	if localWritePending || pendingInbound > 0 {
		return false
	}

	if rcvBufLen > 0 {
		a.finalizeClose("peer reset received with non-contiguous buffered data")
		return true
	}

	a.finalizeClose("peer reset received")
	return true
}

func (a *ARQ) MarkRstSent() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rstSent = true
	a.resetFlag.Store(true)
	a.clearAllQueues(true)
	a.setState(StateReset)
}

func (a *ARQ) MarkRstReceived() {
	a.mu.Lock()
	if a.isVirtual {
		a.mu.Unlock()
		return
	}

	a.rstReceived = true
	a.resetFlag.Store(true)
	a.stopLocalRead = true
	a.interruptLocalReadLocked()
	a.clearOutboundStateLocked(true)
	a.setState(StateReset)
	a.mu.Unlock()
	a.signalFlushReady()
}

func (a *ARQ) markRstAcked() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rstAcked = true
	a.clearAllQueues(true)
	a.setState(StateReset)
}

// ---------------------------------------------------------------------
// Core Loops
// ---------------------------------------------------------------------

// ioLoop reads from local socket data and enqueues reliable outbound packets
func (a *ARQ) ioLoop() {
	defer a.wg.Done()

	resetRequired := false
	resetAfterDrain := false
	gracefulEOF := false
	alreadyHandled := false
	var errorReason string
	var transientReadSince time.Time

	buf := make([]byte, max(a.mtu, 1))
	ioReadyTimer := time.NewTimer(100 * time.Millisecond)
	windowTimer := time.NewTimer(time.Hour)
	defer func() {
		for _, t := range []*time.Timer{ioReadyTimer, windowTimer} {
			if !t.Stop() {
				select {
				case <-t.C:
				default:
				}
			}
		}
	}()

	for !a.isClosed() {
		a.waitWindowNotFull(windowTimer)

		a.mu.Lock()
		if a.stopLocalRead || a.closed {
			a.mu.Unlock()
			alreadyHandled = true
			break
		}

		if !a.ioReady {
			a.mu.Unlock()
			if !ioReadyTimer.Stop() {
				select {
				case <-ioReadyTimer.C:
				default:
				}
			}
			ioReadyTimer.Reset(100 * time.Millisecond)
			select {
			case <-a.ctx.Done():
				return
			case <-ioReadyTimer.C:
				continue
			}
		}

		if a.localConn == nil {
			a.mu.Unlock()
			errorReason = "Local connection missing"
			resetRequired = true
			break
		}
		localConn := a.localConn
		a.mu.Unlock()

		// The read blocks until data, EOF or close. It used to wake every
		// 500 ms to look at the stop flags - two syscalls a second on every
		// idle stream; interruptLocalRead now wakes it when they change.
		n, err := localConn.Read(buf)
		if n > 0 {
			transientReadSince = time.Time{}
			raw := append([]byte(nil), buf[:n]...)

			now := time.Now()
			a.mu.Lock()
			a.lastActivity = now
			sn := a.sndNxt
			a.sndNxt++
			currentRTO := a.currentDataBaseRTO()
			a.sndBuf[sn] = &arqDataItem{
				Data:            raw,
				CreatedAt:       now,
				LastSentAt:      time.Time{},
				Dispatched:      false,
				Retries:         0,
				CurrentRTO:      currentRTO,
				SampleEligible:  true,
				CompressionType: a.compressionType,
				TTL:             0,
			}
			a.sndBufLen.Store(int32(len(a.sndBuf)))
			a.mu.Unlock()
			a.wakeRetransmit()

			ok := a.enqueuer.PushTXPacket(
				Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA),
				Enums.PACKET_STREAM_DATA,
				sn, 0, 0, a.compressionType, 0, raw,
			)
			if !ok {
				a.mu.Lock()
				if info, exists := a.sndBuf[sn]; exists {
					info.Dispatched = true
					info.LastSentAt = time.Now().Add(-info.CurrentRTO)
				}
				a.mu.Unlock()
			}
		}

		if err != nil {
			switch classifyIOError(err) {
			case ioErrorTimeout:
				transientReadSince = time.Time{}
				continue
			case ioErrorTransient:
				now := time.Now()
				if transientReadSince.IsZero() {
					transientReadSince = now
				} else if now.Sub(transientReadSince) > ioTransientReadBudget {
					errorReason = "Repeated transient read errors: " + err.Error()
					resetRequired = true
					resetAfterDrain = n > 0
					break
				}
				time.Sleep(ioRetryBackoff)
				continue
			case ioErrorEOF:
				transientReadSince = time.Time{}
				errorReason = "Local App Closed Connection (EOF)"
				a.noteClientEOF(time.Now())
				gracefulEOF = true
			case ioErrorClosed:
				transientReadSince = time.Time{}
				if a.isGracefulCloseInProgress() {
					alreadyHandled = true
					break
				}
				errorReason = "Local connection closed"
				resetRequired = true
				resetAfterDrain = n > 0
			default:
				transientReadSince = time.Time{}
				errorReason = "Read Error: " + err.Error()
				resetRequired = true
				resetAfterDrain = n > 0
			}
			break
		}

		if n <= 0 {
			continue
		}
	}

	if a.isClosed() || alreadyHandled {
		return
	}

	if resetRequired {
		a.Close(errorReason, CloseOptions{SendRST: true, AfterDrain: resetAfterDrain})
		return
	}

	if gracefulEOF {
		a.Close(errorReason, CloseOptions{SendCloseRead: true, AfterDrain: true})
		return
	}
}

// ---------------------------------------------------------------------
// Terminal Emit / Drain Helpers
// ---------------------------------------------------------------------

// deferTerminalPacket arms a drain-before-terminal phase.
// It stops new local reads, waits for pending outbound data to drain,
// then `settleTerminalDrain` decides whether to emit the requested close packet or fall back to RST.
func (a *ARQ) deferTerminalPacket(reason string, packetType uint8) {
	a.mu.Lock()
	if a.closed || a.isVirtual {
		a.mu.Unlock()
		return
	}

	if a.state != StateReset && a.state != StateClosed {
		a.setState(StateDraining)
	}

	a.stopLocalRead = true
	a.interruptLocalReadLocked()
	a.deferredClose = true
	a.deferredReason = reason
	a.deferredPacket = packetType

	deadline := time.Now().Add(a.terminalDrainTimeout)
	if a.deferredDeadline.IsZero() || deadline.After(a.deferredDeadline) {
		a.deferredDeadline = deadline
	}
	a.resetDrainTrackingLocked(time.Now())

	sndBufLen := len(a.sndBuf)
	a.mu.Unlock()

	if sndBufLen == 0 {
		a.settleTerminalDrain()
	}
}

// settleTerminalDrain completes a previously deferred terminal close.
func (a *ARQ) settleTerminalDrain() {
	var (
		packetType uint8
		shouldEmit bool
		reason     string
	)

	a.mu.Lock()
	if a.closed || !a.deferredClose {
		a.mu.Unlock()
		return
	}

	switch {
	case len(a.sndBuf) == 0:
		shouldEmit = true
		packetType = a.deferredPacket
		reason = a.deferredReason
	case !a.deferredDeadline.IsZero() && time.Now().After(a.deferredDeadline):
		shouldEmit = true
		packetType = Enums.PACKET_STREAM_RST
		reason = a.deferredReason + " but drain timeout expired"
	default:
		a.mu.Unlock()
		return
	}

	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0
	a.mu.Unlock()
	if shouldEmit {
		a.Close(reason, CloseOptions{
			SendCloseRead:  packetType == Enums.PACKET_STREAM_CLOSE_READ,
			SendCloseWrite: packetType == Enums.PACKET_STREAM_CLOSE_WRITE,
			SendRST:        packetType == Enums.PACKET_STREAM_RST,
		})
	}
}

func (a *ARQ) emitTerminalPacketWithTTL(packetType uint8, reason string, ttl time.Duration) {
	a.mu.Lock()
	if a.closed || a.isVirtual {
		a.mu.Unlock()
		return
	}

	a.closeReason = reason
	a.stopLocalRead = true
	a.interruptLocalReadLocked()
	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0

	if a.waitingAck && a.waitingAckFor == packetType {
		a.mu.Unlock()
		return
	}

	switch packetType {
	case Enums.PACKET_STREAM_CLOSE_READ:
		if a.rstSent || a.rstReceived || a.closeReadSent {
			a.mu.Unlock()
			return
		}
		if a.closeReadSeqSent == nil {
			seq := uint16(0)
			a.closeReadSeqSent = &seq
		}
		seq := *a.closeReadSeqSent
		a.waitingAck = true
		a.waitingAckFor = packetType
		a.ackWaitDeadline = time.Now().Add(a.terminalAckWait)
		a.mu.Unlock()

		a.MarkCloseReadSent()
		ackType := uint8(Enums.PACKET_STREAM_CLOSE_READ_ACK)
		a.SendControlPacketWithTTL(Enums.PACKET_STREAM_CLOSE_READ, seq, 0, 0, nil, Enums.DefaultPacketPriority(Enums.PACKET_STREAM_CLOSE_READ), a.enableControlReliability, &ackType, ttl)
	case Enums.PACKET_STREAM_CLOSE_WRITE:
		if a.rstReceived || a.rstSent || a.closeWriteSent {
			a.mu.Unlock()
			return
		}
		if a.closeWriteSeqSent == nil {
			seq := uint16(0)
			a.closeWriteSeqSent = &seq
		}
		seq := *a.closeWriteSeqSent
		a.waitingAck = true
		a.waitingAckFor = packetType
		a.ackWaitDeadline = time.Now().Add(a.terminalAckWait)
		a.mu.Unlock()

		a.MarkCloseWriteSent()
		ackType := uint8(Enums.PACKET_STREAM_CLOSE_WRITE_ACK)
		a.SendControlPacketWithTTL(Enums.PACKET_STREAM_CLOSE_WRITE, seq, 0, 0, nil, Enums.DefaultPacketPriority(Enums.PACKET_STREAM_CLOSE_WRITE), a.enableControlReliability, &ackType, ttl)
	case Enums.PACKET_STREAM_RST:
		if a.rstReceived || a.rstSent {
			a.mu.Unlock()
			return
		}
		if a.rstSeqSent == nil {
			seq := uint16(0)
			a.rstSeqSent = &seq
		}
		rstSeq := *a.rstSeqSent
		a.clearAllQueues(true)
		a.waitingAck = true
		a.waitingAckFor = packetType
		a.ackWaitDeadline = time.Now().Add(a.terminalAckWait)
		a.mu.Unlock()

		a.MarkRstSent()
		ackType := uint8(Enums.PACKET_STREAM_RST_ACK)
		a.SendControlPacketWithTTL(Enums.PACKET_STREAM_RST, rstSeq, 0, 0, nil, Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RST), a.enableControlReliability, &ackType, ttl)
	default:
		a.mu.Unlock()
	}
}

// ---------------------------------------------------------------------
// Retransmit Scheduler
// ---------------------------------------------------------------------

const (
	// arqQuietAfter is how long an open stream must be silent, with nothing
	// in flight, before its housekeeping slows down.
	arqQuietAfter = 5 * time.Second
	// arqQuietCheckInterval is the housekeeping tick of a quiet stream. A
	// busy stream checks every RTO/3; an idle one used to check every
	// 0.2-0.7 s for ever, which on a node with thousands of open, idle
	// connections was thousands of wakeups a second for nothing. Anything
	// sent or received wakes it at once (wakeRetransmit).
	arqQuietCheckInterval = 2 * time.Second
)

// isQuietLocked reports an open stream with nothing to retransmit, nothing
// to reorder, no close in progress, and no traffic for arqQuietAfter.
// Caller holds a.mu.
func (a *ARQ) isQuietLocked(now time.Time) bool {
	return a.state == StateOpen &&
		len(a.rcvBuf) == 0 &&
		a.pendingInbound == 0 &&
		!a.deferredClose &&
		!a.waitingAck &&
		!a.rstSent &&
		!a.rstReceived &&
		!a.closeReadSent &&
		!a.closeReadReceived &&
		!a.closeWriteSent &&
		!a.closeWriteReceived &&
		a.clientEOFAt.IsZero() &&
		now.Sub(a.lastActivity) >= arqQuietAfter
}

func (a *ARQ) retransmitLoop() {
	defer a.wg.Done()

	timer := time.NewTimer(100 * time.Millisecond)
	defer func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}()

	for {
		a.mu.Lock()
		// The measured RTOs, not the configured ones: a timer checked every
		// configured-RTO/3 fired up to a third of a second late.
		rtoFactor := a.currentDataBaseRTO()
		if a.enableControlReliability {
			if c := a.currentControlBaseRTO(); c < rtoFactor {
				rtoFactor = c
			}
		}

		baseInterval := max(rtoFactor/3, 50*time.Millisecond)

		hasPending := len(a.sndBuf) > 0 || (a.enableControlReliability && len(a.controlSndBuf) > 0)
		quiet := !hasPending && a.isQuietLocked(time.Now())
		// Set under a.mu: anything added to the buffers after this point is
		// added after the lock is released, and its wakeRetransmit sees it.
		a.rtxQuiet.Store(quiet)
		a.mu.Unlock()

		interval := baseInterval
		if !hasPending {
			interval = max(baseInterval*4, 100*time.Millisecond)
		}
		if quiet {
			interval = arqQuietCheckInterval
		}

		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(interval)
		select {
		case <-a.ctx.Done():
			return
		case <-timer.C:
		case <-a.rtxWake:
		}
		a.rtxQuiet.Store(false)

		func() {
			defer func() {
				if r := recover(); r != nil {
					a.logger.Debugf("Retransmit check panic on stream %d: %v", a.streamID, r)
				}
			}()
			a.checkRetransmits()
		}()
	}
}

// ---------------------------------------------------------------------
// Data Plane
// ---------------------------------------------------------------------

// ReceiveData queues inbound STREAM_DATA for processing by the receiver.
func (a *ARQ) ReceiveData(sn uint16, data []byte) bool {
	return a.receiveData(sn, data, false)
}

// ReceiveDataForReply lets a server return the ACK in the DNS response to
// the data itself. Waiting for rxLoop can spend this response on a PONG
// and then spend the next poll on the ACK instead of the application reply.
// Local socket writes always stay on writeLoop.
func (a *ARQ) ReceiveDataForReply(sn uint16, data []byte) bool {
	return a.receiveData(sn, data, true)
}

const maxDupDataAckCooldown = 80 * time.Millisecond
const minDupDataAckCooldown = 5 * time.Millisecond

func (a *ARQ) dupAckCooldownLocked() time.Duration {
	cooldown := maxDupDataAckCooldown
	if base := a.currentDataBaseRTO(); base > 0 {
		if half := base / 2; half < cooldown {
			cooldown = half
		}
	}
	if cooldown < minDupDataAckCooldown {
		cooldown = minDupDataAckCooldown
	}
	return cooldown
}

func (a *ARQ) recordDataAckLocked(sn uint16, nowNs int64) {
	a.recentDataAcks[sn&63] = ackStamp{sn: sn, atNs: nowNs}
}

func (a *ARQ) enqueuerHasPendingTX() bool {
	checker, ok := a.enqueuer.(txBacklogChecker)
	return ok && checker.HasPendingTX()
}

func (a *ARQ) shouldEmitDataAckLocked(sn uint16, nowNs int64, replying bool) bool {
	slot := &a.recentDataAcks[sn&63]
	if slot.atNs != 0 && slot.sn == sn && nowNs-slot.atNs < int64(a.dupAckCooldownLocked()) {
		if replying && !a.enqueuerHasPendingTX() {
			return true
		}
		return false
	}
	slot.sn = sn
	slot.atNs = nowNs
	return true
}

// buildSACKLocked computes the cumulative next expected sequence number and
// 64-bit out-of-order selective ACK bitmap relative to it. Caller holds a.mu.
func (a *ARQ) buildSACKLocked() (cumAck uint16, bitmap uint64) {
	contig := a.contiguousReadyLocked()
	cumAck = a.rcvNxt + uint16(contig)
	if len(a.rcvBuf) > contig {
		if len(a.rcvBuf) <= 64 {
			for sn := range a.rcvBuf {
				off := uint16(sn - cumAck)
				if off >= 1 && off <= 64 {
					bitmap |= uint64(1) << (off - 1)
				}
			}
		} else {
			for k := uint16(1); k <= 64; k++ {
				if _, exists := a.rcvBuf[cumAck+k]; exists {
					bitmap |= uint64(1) << (k - 1)
				}
			}
		}
	}
	return cumAck, bitmap
}

func (a *ARQ) emitSACK(cumAck uint16, bitmap uint64) {
	payload := VpnProto.EncodeSACKBitmap(bitmap)
	priority := Enums.DefaultPacketPriority(Enums.PACKET_STREAM_SACK)
	if se, ok := a.enqueuer.(sackEnqueuer); ok {
		se.PushOrReplaceSACK(priority, cumAck, payload)
		return
	}
	a.enqueuer.PushTXPacket(priority, Enums.PACKET_STREAM_SACK, cumAck, 0, 0, 0, 0, payload)
}

func (a *ARQ) receiveData(sn uint16, data []byte, replying bool) bool {
	a.mu.Lock()
	if a.closed || a.rstReceived || a.rstSent {
		a.mu.Unlock()
		return false
	}

	if a.localWriterBroken {
		needCloseWrite := a.localWriterBroken &&
			!a.closeWriteSent &&
			!(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) &&
			!a.closed &&
			!a.rstReceived &&
			!a.rstSent
		a.mu.Unlock()
		if needCloseWrite {
			a.Close("Inbound data received after local writer closed", CloseOptions{SendCloseWrite: true})
		}
		return false
	}

	diff := sn - a.rcvNxt
	alreadyDelivered := diff >= 32768
	_, alreadyBuffered := a.rcvBuf[sn]
	if alreadyDelivered || alreadyBuffered {
		now := time.Now()
		a.lastActivity = now
		emitAck := a.shouldEmitDataAckLocked(sn, now.UnixNano(), replying)
		useSACK := emitAck && a.sackEnabled.Load()
		var sackCum uint16
		var sackBitmap uint64
		if useSACK {
			sackCum, sackBitmap = a.buildSACKLocked()
		}
		a.mu.Unlock()
		if emitAck {
			if useSACK {
				a.emitSACK(sackCum, sackBitmap)
				if off := uint16(sn - sackCum); off > 64 && off < 32768 {
					a.enqueuer.PushTXPacket(
						Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
						Enums.PACKET_STREAM_DATA_ACK,
						sn, 0, 0, 0, 0, nil,
					)
				}
			} else {
				a.enqueuer.PushTXPacket(
					Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
					Enums.PACKET_STREAM_DATA_ACK,
					sn, 0, 0, 0, 0, nil,
				)
			}
			if alreadyBuffered {
				a.maybeSendDataNacks(sn)
			}
		}
		return true
	}

	// Only bypass the queue for the next expected sequence on an
	// empty receiver. Backlogs and gaps keep their usual ordering.
	inline := replying && sn == a.rcvNxt && a.pendingInbound == 0 && len(a.rcvBuf) == 0
	a.pendingInbound++
	a.mu.Unlock()

	safeData := append([]byte(nil), data...)
	if inline {
		a.processReceivedData(sn, safeData, true)
		return true
	}

	if a.rxQueue.push(rxPayload{sn: sn, data: safeData}) {
		return true
	}
	a.mu.Lock()
	if a.pendingInbound > 0 {
		a.pendingInbound--
	}
	a.mu.Unlock()
	return false
}

func (a *ARQ) rxLoop() {
	defer a.wg.Done()

	var batch []rxPayload
	for {
		select {
		case <-a.ctx.Done():
			if drained := len(a.rxQueue.take(nil)); drained > 0 {
				a.mu.Lock()
				a.pendingInbound -= drained
				if a.pendingInbound < 0 {
					a.pendingInbound = 0
				}
				a.mu.Unlock()
			}
			return
		case <-a.rxQueue.notify:
			batch = a.rxQueue.take(batch)
			for i := range batch {
				a.processReceivedData(batch[i].sn, batch[i].data, false)
				batch[i] = rxPayload{}
			}
			if cap(batch) > 64 {
				batch = nil
			}
		}
	}
}

// processReceivedData handles inbound data on the original per-packet path so
// ACK/NACK/flush timing stays conservative under heavy loss and reordering.
func (a *ARQ) processReceivedData(sn uint16, data []byte, replying bool) {
	now := time.Now()
	nowNs := now.UnixNano()

	a.mu.Lock()
	if a.pendingInbound > 0 {
		a.pendingInbound--
	}

	if a.localWriterBroken || a.closeWriteSent || a.closeWriteAcked {
		needCloseWrite := a.localWriterBroken &&
			!a.closeWriteSent &&
			!(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) &&
			!a.closed &&
			!a.rstReceived &&
			!a.rstSent
		a.mu.Unlock()
		if needCloseWrite {
			a.Close("Inbound data received after local writer closed", CloseOptions{SendCloseWrite: true})
		}
		return
	}

	a.lastActivity = now
	diff := sn - a.rcvNxt

	if diff >= 32768 {
		emitAck := a.shouldEmitDataAckLocked(sn, nowNs, replying)
		useSACK := emitAck && a.sackEnabled.Load()
		var sackCum uint16
		var sackBitmap uint64
		if useSACK {
			sackCum, sackBitmap = a.buildSACKLocked()
		}
		a.mu.Unlock()
		if emitAck {
			if useSACK {
				a.emitSACK(sackCum, sackBitmap)
			} else {
				a.enqueuer.PushTXPacket(
					Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
					Enums.PACKET_STREAM_DATA_ACK,
					sn, 0, 0, 0, 0, nil,
				)
			}
		}
		return
	}

	if int(diff) > a.receiveWindowSize {
		a.mu.Unlock()
		return
	}

	_, exists := a.rcvBuf[sn]
	if !exists && len(a.rcvBuf) >= a.receiveWindowSize && sn != a.rcvNxt {
		a.mu.Unlock()
		return
	}

	emitAck := false
	if !exists {
		a.rcvBuf[sn] = data
		a.recordDataAckLocked(sn, nowNs)
		emitAck = true
	} else {
		emitAck = a.shouldEmitDataAckLocked(sn, nowNs, replying)
	}
	useSACK := emitAck && a.sackEnabled.Load()
	var sackCum uint16
	var sackBitmap uint64
	if useSACK {
		sackCum, sackBitmap = a.buildSACKLocked()
	}
	a.mu.Unlock()
	if !exists {
		a.wakeRetransmit()
	}

	if emitAck {
		if useSACK {
			a.emitSACK(sackCum, sackBitmap)
			if off := uint16(sn - sackCum); off > 64 && off < 32768 {
				a.enqueuer.PushTXPacket(
					Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
					Enums.PACKET_STREAM_DATA_ACK,
					sn, 0, 0, 0, 0, nil,
				)
			}
		} else {
			a.enqueuer.PushTXPacket(
				Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_ACK),
				Enums.PACKET_STREAM_DATA_ACK,
				sn, 0, 0, 0, 0, nil,
			)
		}
	}

	if !exists {
		a.clearSentDataNack(sn)
		a.maybeSendDataNacks(sn)
		a.signalFlushReady()
	} else if emitAck {
		a.maybeSendDataNacks(sn)
	}
}

func (a *ARQ) processReceivedDataBatch(batch []rxPayload) {
	for _, payload := range batch {
		a.processReceivedData(payload.sn, payload.data, false)
	}
}

func (a *ARQ) writeLoop() {
	defer a.wg.Done()

	const maxRetainedMergeBuf = 256 * 1024

	var mergeBuf []byte              // reusable merge buffer across iterations
	toWrite := make([][]byte, 0, 16) // reusable slice for contiguous chunks
	var lastWriteDeadline time.Time
	var lastWriteConn io.ReadWriteCloser

	for {
		// Check rcvBuf before blocking — signals may have been coalesced
		// while we were writing, so data can be ready without a new signal.
		a.mu.RLock()
		hasReady := false
		if _, ok := a.rcvBuf[a.rcvNxt]; ok {
			hasReady = true
		}
		a.mu.RUnlock()

		if !hasReady {
			lastWriteDeadline = time.Time{}
			select {
			case <-a.ctx.Done():
				return
			case <-a.flushSignal:
			}
		}

		for {
			if a.isClosed() {
				return
			}

			a.mu.Lock()
			if !a.ioReady || a.closed {
				a.mu.Unlock()
				break
			}

			if a.localConn == nil {
				a.mu.Unlock()
				a.Close("Local connection missing for writer", CloseOptions{SendRST: true, AfterDrain: true})
				return
			}

			toWrite = toWrite[:0]
			for {
				data, exists := a.rcvBuf[a.rcvNxt]
				if !exists {
					break
				}
				toWrite = append(toWrite, data)
				delete(a.rcvBuf, a.rcvNxt)
				a.rcvNxt++
			}
			a.localWritePending = len(toWrite) > 0
			conn := a.localConn
			a.mu.Unlock()

			if len(toWrite) == 0 {
				a.mu.Lock()
				cr := a.closeReadReceived
				rstReceived := a.rstReceived
				pendingInbound := a.pendingInbound
				a.mu.Unlock()
				if cr && pendingInbound == 0 {
					a.halfCloseLocalWriter()
				}
				if rstReceived && a.tryFinalizePeerResetDrain() {
					return
				}
				a.tryFinalizeRemoteEOF()
				break
			}

			// Coalesce contiguous chunks into a single write to reduce syscalls.
			if len(toWrite) > 1 {
				totalSize := 0
				for _, chunk := range toWrite {
					totalSize += len(chunk)
				}

				merged := mergeBuf
				if totalSize <= maxRetainedMergeBuf {
					if cap(merged) >= totalSize {
						merged = merged[:0]
					} else {
						merged = make([]byte, 0, totalSize)
					}
					mergeBuf = merged
				} else {
					merged = make([]byte, 0, totalSize)
				}
				for _, chunk := range toWrite {
					merged = append(merged, chunk...)
				}
				toWrite = toWrite[:1]
				toWrite[0] = merged
			}

			shouldExit := false
			recheckClose := false
			func() {
				defer func() {
					a.mu.Lock()
					a.localWritePending = false
					a.mu.Unlock()
					if recheckClose {
						a.tryFinalizeRemoteEOF()
					}
				}()

				if conn != lastWriteConn {
					lastWriteConn = conn
					lastWriteDeadline = time.Time{}
				}

				for _, chunk := range toWrite {
					remaining := chunk
					transientRetries := 0
					for len(remaining) > 0 {
						if wd, ok := conn.(writeDeadlineSetter); ok {
							now := time.Now()
							if lastWriteDeadline.IsZero() || now.After(lastWriteDeadline.Add(-250*time.Millisecond)) {
								deadline := now.Add(500 * time.Millisecond)
								_ = wd.SetWriteDeadline(deadline)
								lastWriteDeadline = deadline
							}
						}
						a.writeLock.Lock()
						n, err := conn.Write(remaining)
						a.writeLock.Unlock()
						if n > 0 {
							remaining = remaining[n:]
						}
						if err == nil {
							continue
						}
						lastWriteDeadline = time.Time{}

						class := classifyIOError(err)
						if class == ioErrorTimeout || class == ioErrorTransient {
							if transientRetries >= ioTransientWriteBudget {
								a.markLocalWriterBroken("local app write timeout/transient budget exceeded: " + err.Error())
								if a.isGracefulCloseInProgress() {
									a.Close("Local App Write Error during graceful close: "+err.Error(), CloseOptions{SendCloseWrite: true})
									shouldExit = true
									return
								}
								a.Close("Local App Write Error: "+err.Error(), CloseOptions{SendCloseWrite: true})
								shouldExit = true
								return
							}
							transientRetries++
							time.Sleep(ioRetryBackoff)
							continue
						}

						if class == ioErrorEOF || class == ioErrorClosed {
							a.markLocalWriterBroken("local app writer closed: " + err.Error())
							if a.isGracefulCloseInProgress() {
								a.Close("Local App Closed Connection (writer closed during graceful close)", CloseOptions{SendCloseWrite: true})
								shouldExit = true
								return
							}
							a.Close("Local App Closed Connection (writer closed)", CloseOptions{SendCloseWrite: true})
							shouldExit = true
							return
						}

						if a.isGracefulCloseInProgress() {
							a.markLocalWriterBroken("local app write error during graceful close: " + err.Error())
							a.Close("Local App Write Error during graceful close: "+err.Error(), CloseOptions{SendCloseWrite: true})
							shouldExit = true
							return
						}
						a.markLocalWriterBroken("local app write error: " + err.Error())
						a.Close("Local App Write Error: "+err.Error(), CloseOptions{SendCloseWrite: true})
						shouldExit = true
						return
					}
				}
			}()
			if shouldExit {
				return
			}
			if a.tryFinalizePeerResetDrain() {
				return
			}
			a.tryFinalizeRemoteEOF()
		}
	}
}

func (a *ARQ) isGracefulCloseInProgress() bool {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.closed {
		return true
	}

	if a.waitingAck && (a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_READ || a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) {
		return true
	}

	if a.deferredClose && (a.deferredPacket == Enums.PACKET_STREAM_CLOSE_READ || a.deferredPacket == Enums.PACKET_STREAM_CLOSE_WRITE) {
		return true
	}

	switch a.state {
	case StateHalfClosedLocal, StateHalfClosedRemote, StateClosing, StateDraining, StateTimeWait:
		return true
	}

	return a.closeReadSent || a.closeReadReceived || a.closeWriteSent || a.closeWriteReceived
}

// ReceiveAck resolves inbound STREAM_DATA_ACK and frees SEND_WINDOW backpressure buffer slots.
// It returns true only when this ARQ instance was actually tracking the data packet.
func (a *ARQ) ReceiveAck(packetType uint8, sn uint16) bool {
	a.mu.Lock()
	now := time.Now()
	a.lastActivity = now
	handled := false
	shouldSignalWindow := false
	needRemoveQueued := false
	closeReadReceived := false
	needSettleDrain := false

	if info, exists := a.sndBuf[sn]; exists {
		if info.SampleEligible && info.Dispatched && !info.LastSentAt.IsZero() {
			sample := now.Sub(info.LastSentAt)
			a.dataAdaptiveRTO = updateAdaptiveRTO(a.dataAdaptiveRTO, sample, adaptiveFloor(a.rto), a.maxRTO)
		}
		needRemoveQueued = !info.Dispatched || info.Retries > 0 || !info.LastNackSentAt.IsZero()
		delete(a.sndBuf, sn)
		if sn == a.sndUna {
			a.advanceSndUnaLocked()
		}
		a.sndBufLen.Store(int32(len(a.sndBuf)))
		if a.deferredClose || a.state == StateDraining {
			a.noteDrainProgressLocked(now)
			needSettleDrain = true
		}
		if len(a.sndBuf) < a.limit {
			shouldSignalWindow = true
		}
		closeReadReceived = a.closeReadReceived
		handled = true
	}
	a.mu.Unlock()

	if shouldSignalWindow {
		a.signalWindowNotFull()
	}

	if handled {
		if needRemoveQueued {
			if remover, ok := a.enqueuer.(queuedDataRemover); ok {
				remover.RemoveQueuedData(sn)
			}
		}
		if closeReadReceived {
			a.tryFinalizeRemoteEOF()
		}
		if needSettleDrain {
			a.settleTerminalDrain()
		}
	}
	return handled
}

// ReceiveSack processes a cumulative next-expected sequence number and 64-bit
// selective ACK bitmap in O(delta) without scanning sndBuf. It retires all
// acknowledged packets, samples one RTT update from the newest newly-acked
// eligible packet, and triggers jitter-resistant fast retransmit (up to 4
// packets) using adaptive RTT-based delays.
func (a *ARQ) ReceiveSack(cumAck uint16, bitmap uint64) bool {
	a.mu.Lock()
	now := time.Now()
	a.lastActivity = now

	// Reject bogus future cumAck ahead of sndNxt.
	if cumAck != a.sndNxt && uint16(a.sndNxt-cumAck) >= 32768 {
		a.mu.Unlock()
		return false
	}

	var removeStack [32]uint16
	toRemove := removeStack[:0]
	handled := false

	var bestSample time.Duration
	var bestDist uint16
	hasSample := false

	retireLocked := func(sn uint16) {
		info, exists := a.sndBuf[sn]
		if !exists {
			return
		}
		handled = true
		if info.SampleEligible && info.Dispatched && !info.LastSentAt.IsZero() {
			dist := uint16(a.sndNxt - sn)
			if !hasSample || dist < bestDist {
				hasSample = true
				bestDist = dist
				bestSample = now.Sub(info.LastSentAt)
			}
		}
		if !info.Dispatched || info.Retries > 0 || !info.LastNackSentAt.IsZero() {
			toRemove = append(toRemove, sn)
		}
		delete(a.sndBuf, sn)
	}

	if seqBehind(cumAck, a.sndUna) {
		for sn := a.sndUna; sn != cumAck; sn++ {
			retireLocked(sn)
		}
		a.sndUna = cumAck
	}
	for rem := bitmap; rem != 0; rem &= rem - 1 {
		bit := uint16(bits.TrailingZeros64(rem))
		retireLocked(cumAck + 1 + bit)
	}
	if handled {
		a.advanceSndUnaLocked()
	}

	if hasSample {
		a.dataAdaptiveRTO = updateAdaptiveRTO(a.dataAdaptiveRTO, bestSample, adaptiveFloor(a.rto), a.maxRTO)
	}

	var fastRtx [4]struct {
		sn              uint16
		data            []byte
		compressionType uint8
		ttl             time.Duration
		prevNackSentAt  time.Time
		prevEligible    bool
	}
	fastCount := 0
	if bitmap != 0 && len(a.sndBuf) > 0 {
		minDelay := 50 * time.Millisecond
		if a.dataAdaptiveRTO.initialized && a.dataAdaptiveRTO.srtt > 0 {
			jitter := a.dataAdaptiveRTO.srtt / 4
			if j2 := 2 * a.dataAdaptiveRTO.rttvar; j2 > jitter {
				jitter = j2
			}
			minDelay = a.dataAdaptiveRTO.srtt + jitter
			if minDelay < 45*time.Millisecond {
				minDelay = 45 * time.Millisecond
			}
			if minDelay > 400*time.Millisecond {
				minDelay = 400 * time.Millisecond
			}
		}
		repeatInterval := a.dataNackRepeatInterval
		if a.dataAdaptiveRTO.initialized && a.dataAdaptiveRTO.srtt > 0 {
			r := 2 * a.dataAdaptiveRTO.srtt
			if r < 120*time.Millisecond {
				r = 120 * time.Millisecond
			}
			if repeatInterval <= 0 || r < repeatInterval {
				repeatInterval = r
			}
		}
		hi := uint16(63 - bits.LeadingZeros64(bitmap))
		for off := uint16(0); off <= hi && fastCount < len(fastRtx); off++ {
			if off > 0 && (bitmap&(uint64(1)<<(off-1))) != 0 {
				continue
			}
			higher := bits.OnesCount64(bitmap >> off)
			if higher < 2 {
				break
			}
			sn := cumAck + off
			info, exists := a.sndBuf[sn]
			if !exists || !info.Dispatched {
				continue
			}
			age := now.Sub(info.LastSentAt)
			if !((higher >= 3 && age >= minDelay) || (higher == 2 && age >= 2*minDelay)) {
				continue
			}
			if !info.LastNackSentAt.IsZero() && now.Sub(info.LastNackSentAt) < repeatInterval {
				continue
			}
			fastRtx[fastCount].sn = sn
			fastRtx[fastCount].data = append([]byte(nil), info.Data...)
			fastRtx[fastCount].compressionType = info.CompressionType
			fastRtx[fastCount].ttl = info.TTL
			fastRtx[fastCount].prevNackSentAt = info.LastNackSentAt
			fastRtx[fastCount].prevEligible = info.SampleEligible
			info.LastNackSentAt = now
			info.SampleEligible = false
			fastCount++
		}
	}

	shouldSignalWindow := false
	closeReadReceived := false
	needSettleDrain := false
	if handled {
		a.sndBufLen.Store(int32(len(a.sndBuf)))
		if a.deferredClose || a.state == StateDraining {
			a.noteDrainProgressLocked(now)
			needSettleDrain = true
		}
		if len(a.sndBuf) < a.limit {
			shouldSignalWindow = true
		}
		closeReadReceived = a.closeReadReceived
	}
	a.mu.Unlock()

	if shouldSignalWindow {
		a.signalWindowNotFull()
	}
	if len(toRemove) > 0 {
		if remover, ok := a.enqueuer.(queuedDataRemover); ok {
			for _, sn := range toRemove {
				remover.RemoveQueuedData(sn)
			}
		}
	}
	for i := 0; i < fastCount; i++ {
		fr := &fastRtx[i]
		ok := a.enqueuer.PushTXPacket(
			Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RESEND),
			Enums.PACKET_STREAM_RESEND,
			fr.sn, 0, 0, fr.compressionType, fr.ttl, fr.data,
		)
		if !ok {
			a.mu.Lock()
			if info, exists := a.sndBuf[fr.sn]; exists && info.LastNackSentAt.Equal(now) {
				info.LastNackSentAt = fr.prevNackSentAt
				info.SampleEligible = fr.prevEligible
			}
			a.mu.Unlock()
		}
	}
	if handled {
		if closeReadReceived {
			a.tryFinalizeRemoteEOF()
		}
		if needSettleDrain {
			a.settleTerminalDrain()
		}
	}
	return handled
}

func (a *ARQ) HandleDataNack(sn uint16) bool {
	if a.isClosed() || a.IsReset() {
		return false
	}

	now := time.Now()
	a.mu.Lock()
	a.lastActivity = now
	info, exists := a.sndBuf[sn]
	if !exists {
		a.mu.Unlock()
		return false
	}
	prevNackSentAt := info.LastNackSentAt
	if !prevNackSentAt.IsZero() && now.Sub(prevNackSentAt) < a.dataNackRepeatInterval {
		a.mu.Unlock()
		return false
	}
	info.LastNackSentAt = now

	data := append([]byte(nil), info.Data...)
	compressionType := info.CompressionType
	ttl := info.TTL
	a.mu.Unlock()

	ok := a.enqueuer.PushTXPacket(
		Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RESEND),
		Enums.PACKET_STREAM_RESEND,
		sn, 0, 0, compressionType, ttl, data,
	)
	if !ok {
		a.mu.Lock()
		if info, exists := a.sndBuf[sn]; exists && info.LastNackSentAt.Equal(now) {
			info.LastNackSentAt = prevNackSentAt
		}
		a.mu.Unlock()
		return false
	}
	a.mu.Lock()
	if info, exists := a.sndBuf[sn]; exists {
		info.SampleEligible = false
	}
	a.mu.Unlock()
	return true
}

func (a *ARQ) maybeSendDataNacks(sn uint16) {
	a.maybeSendDataNacksAt(sn, time.Now())
}

func (a *ARQ) maybeSendDataNacksAt(sn uint16, now time.Time) {
	if a == nil || a.dataNackMaxGap <= 0 {
		return
	}

	// The NACKs to send gather here and go out once the lock is released;
	// there are rarely more than a few, and more grow the slice.
	var stack [16]uint16
	toSend := stack[:0]

	// One lock for the scan and every decision, made in the same order as
	// before. It was taken three times, then once per missing number, for
	// every packet that arrived ahead of the next expected one: with several
	// resolvers, most of them.
	a.mu.Lock()
	rcvNxt := a.rcvNxt
	if a.closed {
		a.mu.Unlock()
		return
	}

	diff := sn - rcvNxt
	if diff == 0 || diff >= 32768 {
		a.mu.Unlock()
		return
	}
	if a.sackEnabled.Load() {
		cumAck := a.rcvNxt + uint16(a.contiguousReadyLocked())
		if cdiff := uint16(sn - cumAck); cdiff == 0 || cdiff <= 64 || cdiff >= 32768 {
			a.mu.Unlock()
			return
		}
	}

	a.pruneDataNackStateLocked(rcvNxt)

	windowSpan := uint16(a.dataNackMaxGap)
	if diff <= windowSpan {
		for missing := rcvNxt; missing != sn; missing++ {
			if _, buffered := a.rcvBuf[missing]; buffered {
				continue
			}
			if a.shouldSendDataNackLocked(missing, now) {
				toSend = append(toSend, missing)
			}
		}
	} else {
		seen := make(map[uint16]struct{}, maxI(2, a.dataNackMaxGap/20+1))
		sampleCount := maxI(1, (a.dataNackMaxGap+19)/20) // ~5% of configured gap, at least 1

		for missing, added := rcvNxt, 0; missing != sn && added < sampleCount; missing++ {
			if _, buffered := a.rcvBuf[missing]; buffered {
				continue
			}
			if a.shouldSendDataNackLocked(missing, now) {
				toSend = append(toSend, missing)
			}
			seen[missing] = struct{}{}
			added++
		}

		frontier := uint16(uint32(rcvNxt) + uint32(windowSpan) - 1)
		for candidate := frontier; ; candidate-- {
			if _, buffered := a.rcvBuf[candidate]; !buffered {
				if _, exists := seen[candidate]; !exists && a.shouldSendDataNackLocked(candidate, now) {
					toSend = append(toSend, candidate)
				}
				break
			}
			if candidate == rcvNxt {
				break
			}
		}
	}
	a.mu.Unlock()

	for _, missing := range toSend {
		if !a.enqueuer.PushTXPacket(
			Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_NACK),
			Enums.PACKET_STREAM_DATA_NACK,
			missing, 0, 0, 0, 0, nil,
		) {
			a.noteDrainQueueFailure(now)
			continue
		}
		a.noteDataNackSent(missing, now)
	}
}

func (a *ARQ) shouldSendDataNack(sn uint16, now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.shouldSendDataNackLocked(sn, now)
}

func (a *ARQ) shouldSendDataNackLocked(sn uint16, now time.Time) bool {
	firstSeenAt, exists := a.firstDataNackSeen[sn]
	if !exists {
		a.firstDataNackSeen[sn] = now
		a.noteNackStateAddedLocked(sn)
		return a.dataNackInitialDelay <= 0
	}
	if a.dataNackInitialDelay > 0 && now.Sub(firstSeenAt) < a.dataNackInitialDelay {
		return false
	}

	lastSentAt, exists := a.lastDataNackSent[sn]
	if !exists {
		return true
	}
	return now.Sub(lastSentAt) >= a.dataNackRepeatInterval
}

func (a *ARQ) noteDataNackSent(sn uint16, now time.Time) {
	a.mu.Lock()
	a.lastDataNackSent[sn] = now
	a.noteNackStateAddedLocked(sn)
	a.mu.Unlock()
}

// noteNackStateAddedLocked marks an entry for sn behind rcvNxt, which the
// next prune must see even when rcvNxt has not moved.
func (a *ARQ) noteNackStateAddedLocked(sn uint16) {
	if seqBehind(a.rcvNxt, sn) {
		a.nackStaleAdded = true
	}
}

func seqBehind(base uint16, candidate uint16) bool {
	return candidate != base && uint16(base-candidate) < 32768
}

func (a *ARQ) pruneDataNackStateLocked(rcvNxt uint16) {
	if a.nackPruned && rcvNxt == a.nackPrunedAt && !a.nackStaleAdded {
		return
	}
	a.nackPrunedAt, a.nackPruned, a.nackStaleAdded = rcvNxt, true, false
	for sn := range a.firstDataNackSeen {
		if seqBehind(rcvNxt, sn) {
			delete(a.firstDataNackSeen, sn)
		}
	}
	for sn := range a.lastDataNackSent {
		if seqBehind(rcvNxt, sn) {
			delete(a.lastDataNackSent, sn)
		}
	}
}

func (a *ARQ) clearSentDataNack(sn uint16) {
	a.mu.Lock()
	delete(a.firstDataNackSeen, sn)
	delete(a.lastDataNackSent, sn)
	a.mu.Unlock()

	if remover, ok := a.enqueuer.(queuedDataNackRemover); ok {
		remover.RemoveQueuedDataNack(sn)
	}
}

func (a *ARQ) gapRecoveryCandidatesLocked() []uint16 {
	if a.dataNackMaxGap <= 0 || len(a.rcvBuf) == 0 {
		return nil
	}
	if _, exists := a.rcvBuf[a.rcvNxt]; exists {
		return nil
	}

	maxGap := uint16(a.dataNackMaxGap)
	missingSeqs := make([]uint16, 0, a.dataNackMaxGap)
	for candidate := a.rcvNxt; ; candidate++ {
		if uint16(candidate-a.rcvNxt) >= maxGap {
			break
		}
		if _, buffered := a.rcvBuf[candidate]; buffered {
			continue
		}
		missingSeqs = append(missingSeqs, candidate)
	}
	return missingSeqs
}

func (a *ARQ) runGapRecoveryWatchdog(now time.Time) {
	if a == nil || a.dataNackMaxGap <= 0 || a.isClosed() {
		return
	}

	a.mu.RLock()
	closed := a.closed
	lastActivity := a.lastActivity
	rcvNxt := a.rcvNxt
	missingSeqs := a.gapRecoveryCandidatesLocked()
	a.mu.RUnlock()

	if closed || len(missingSeqs) == 0 {
		return
	}

	if now.Sub(lastActivity) < a.dataNackRepeatInterval {
		return
	}

	a.mu.Lock()
	a.pruneDataNackStateLocked(rcvNxt)
	a.mu.Unlock()

	for _, missing := range missingSeqs {
		if !a.shouldSendDataNack(missing, now) {
			continue
		}
		if !a.enqueuer.PushTXPacket(
			Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA_NACK),
			Enums.PACKET_STREAM_DATA_NACK,
			missing, 0, 0, 0, 0, nil,
		) {
			continue
		}
		a.noteDataNackSent(missing, now)
	}
}

// ---------------------------------------------------------------------
// Control Plane Verification
// ---------------------------------------------------------------------

func (a *ARQ) SendControlPacketWithTTL(packetType uint8, sequenceNum uint16, fragmentID uint8, totalFragments uint8, payload []byte, priority int, trackForAck bool, customAckType *uint8, ttl time.Duration) bool {
	copyData := append([]byte(nil), payload...)
	priority = Enums.NormalizePacketPriority(packetType, priority)

	if !a.enableControlReliability || !trackForAck {
		return a.enqueuer.PushTXPacket(priority, packetType, sequenceNum, fragmentID, totalFragments, 0, ttl, copyData)
	}

	var expectedAck uint8
	if customAckType != nil {
		expectedAck = *customAckType
	} else {
		val, ok := Enums.ControlAckFor(packetType)
		if !ok {
			return true
		}
		expectedAck = val
	}

	key := uint32(packetType)<<24 | uint32(sequenceNum)<<8 | uint32(fragmentID)
	now := time.Now()

	a.mu.Lock()
	defer a.mu.Unlock()
	if _, exists := a.controlSndBuf[key]; exists {
		return true
	}

	initialRTO := a.currentControlBaseRTO()
	if setupControlPacketTypes[packetType] {
		altRto := 350 * time.Millisecond
		if altRto < initialRTO {
			initialRTO = altRto
		}
	}

	ok := a.enqueuer.PushTXPacket(priority, packetType, sequenceNum, fragmentID, totalFragments, 0, ttl, copyData)

	dispatchedFlag := false
	lastSentAt := time.Time{}
	if !ok {
		dispatchedFlag = true
		lastSentAt = now.Add(-initialRTO)
	}

	a.wakeRetransmit()
	a.controlSndBuf[key] = &arqControlItem{
		PacketType:     packetType,
		SequenceNum:    sequenceNum,
		FragmentID:     fragmentID,
		TotalFragments: totalFragments,
		AckType:        expectedAck,
		Payload:        copyData,
		Priority:       priority,
		CreatedAt:      now,
		LastSentAt:     lastSentAt,
		Dispatched:     dispatchedFlag,
		Retries:        0,
		CurrentRTO:     initialRTO,
		SampleEligible: true,
		TTL:            ttl,
	}

	return ok
}

func (a *ARQ) handleTrackedPacketTTLExpiry(packetType uint8, reason string) {
	if _, ok := Enums.GetPacketCloseStream(packetType); ok &&
		packetType != Enums.PACKET_STREAM_CLOSE_READ &&
		packetType != Enums.PACKET_STREAM_CLOSE_WRITE {
		a.finalizeClose(reason)
		return
	}

	a.Close(reason, CloseOptions{SendRST: true})
}

func (a *ARQ) handleTrackedTerminalAck(originPtype uint8) bool {
	if _, ok := Enums.GetPacketCloseStream(originPtype); ok &&
		originPtype != Enums.PACKET_STREAM_CLOSE_READ &&
		originPtype != Enums.PACKET_STREAM_CLOSE_WRITE &&
		originPtype != Enums.PACKET_STREAM_RST {
		a.finalizeClose(fmt.Sprintf("%s acknowledged", Enums.PacketTypeName(originPtype)))
		return true
	}

	return false
}

func (a *ARQ) handleWaitingTerminalAck(ackPacketType uint8, isWaitingCloseRead bool, isWaitingCloseWrite bool, isWaitingRst bool) bool {
	if ackPacketType == Enums.PACKET_STREAM_CLOSE_READ_ACK && isWaitingCloseRead {
		a.markCloseReadAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_READ)
		a.tryFinalizeRemoteEOF()
		return true
	}

	if ackPacketType == Enums.PACKET_STREAM_CLOSE_WRITE_ACK && isWaitingCloseWrite {
		a.markCloseWriteAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_WRITE)
		a.maybeInitiateClientCloseReadAfterWriterBreak()
		a.tryFinalizeRemoteEOF()
		return true
	}

	if ackPacketType == Enums.PACKET_STREAM_RST_ACK && isWaitingRst {
		a.markRstAcked()
		a.finalizeClose("RST acknowledged")
		return true
	}

	return false
}

func (a *ARQ) handleTrackedCloseOrResetAck(originPtype uint8) bool {
	switch originPtype {
	case Enums.PACKET_STREAM_CLOSE_READ:
		a.markCloseReadAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_READ)
		a.tryFinalizeRemoteEOF()
		return true
	case Enums.PACKET_STREAM_CLOSE_WRITE:
		a.markCloseWriteAcked()
		a.clearWaitingAck(Enums.PACKET_STREAM_CLOSE_WRITE)
		a.maybeInitiateClientCloseReadAfterWriterBreak()
		a.tryFinalizeRemoteEOF()
		return true
	case Enums.PACKET_STREAM_RST:
		a.markRstAcked()
		a.finalizeClose("RST acknowledged")
		return true
	default:
		return false
	}
}

func (a *ARQ) ReceiveControlAck(ackPacketType uint8, sequenceNum uint16, fragmentID uint8) bool {
	a.mu.Lock()
	now := time.Now()
	a.lastActivity = now
	originPtype, ok := Enums.ReverseControlAckFor(ackPacketType)
	if !ok {
		a.mu.Unlock()
		return false
	}

	key := uint32(originPtype)<<24 | uint32(sequenceNum)<<8 | uint32(fragmentID)
	info, tracked := a.controlSndBuf[key]
	_, isCloseStreamPacket := Enums.GetPacketCloseStream(originPtype)
	var sample time.Duration
	sampleEligible := false

	if !tracked && isCloseStreamPacket {
		for _, info := range a.controlSndBuf {
			if info.PacketType == originPtype {
				tracked = true
				break
			}
		}
	}

	waitingFor := a.waitingAckFor
	isWaitingCloseRead := ackPacketType == Enums.PACKET_STREAM_CLOSE_READ_ACK && waitingFor == Enums.PACKET_STREAM_CLOSE_READ
	isWaitingCloseWrite := ackPacketType == Enums.PACKET_STREAM_CLOSE_WRITE_ACK && waitingFor == Enums.PACKET_STREAM_CLOSE_WRITE
	isWaitingRst := ackPacketType == Enums.PACKET_STREAM_RST_ACK && waitingFor == Enums.PACKET_STREAM_RST

	if !tracked && !isWaitingCloseRead && !isWaitingCloseWrite && !isWaitingRst {
		a.mu.Unlock()
		return false
	}

	if tracked {
		if info != nil && info.SampleEligible && info.Dispatched && !info.LastSentAt.IsZero() {
			sample = now.Sub(info.LastSentAt)
			sampleEligible = true
		}
		if isCloseStreamPacket {
			for trackedKey, info := range a.controlSndBuf {
				if info.PacketType == originPtype {
					delete(a.controlSndBuf, trackedKey)
				}
			}
		} else {
			delete(a.controlSndBuf, key)
		}
	}
	a.mu.Unlock()

	if tracked && sampleEligible {
		a.noteSuccessfulControlSample(sample)
	}

	if tracked && a.handleTrackedCloseOrResetAck(originPtype) {
		return true
	}

	if tracked && a.handleTrackedTerminalAck(originPtype) {
		return true
	}

	if a.handleWaitingTerminalAck(ackPacketType, isWaitingCloseRead, isWaitingCloseWrite, isWaitingRst) {
		return true
	}

	return tracked
}

func (a *ARQ) HandleAckPacket(packetType uint8, sequenceNum uint16, fragmentID uint8) bool {
	if packetType == Enums.PACKET_STREAM_DATA_ACK {
		return a.ReceiveAck(packetType, sequenceNum)
	}

	if _, ok := Enums.ReverseControlAckFor(packetType); !ok {
		return false
	}

	return a.ReceiveControlAck(packetType, sequenceNum, fragmentID)
}

// ---------------------------------------------------------------------
// Retransmit Checks
// ---------------------------------------------------------------------

func (a *ARQ) checkRetransmits() {
	if a.isClosed() {
		return
	}

	now := time.Now()
	a.runGapRecoveryWatchdog(now)
	a.runFinalAckWatchdog(now)

	if a.handleTerminalRetransmitState(now) {
		return
	}

	a.mu.RLock()
	var jobs []rtxJob
	var ttlExpired bool
	var retryExceeded bool
	draining := a.deferredClose || a.state == StateDraining
	drainRTOCap := clampDuration(2*time.Second, a.rto, a.maxRTO)
	dataBase := a.currentDataBaseRTO()

	for sn, info := range a.sndBuf {
		if info.TTL > 0 {
			if now.Sub(info.CreatedAt) >= info.TTL {
				ttlExpired = true
				break
			}
		} else if now.Sub(info.CreatedAt) >= a.dataPacketTTL && info.Retries >= a.maxDataRetries {
			retryExceeded = true
			break
		}

		effectiveRTO := dataTimerRTO(info, dataBase)
		if draining && effectiveRTO > drainRTOCap {
			effectiveRTO = drainRTOCap
		}

		if !info.Dispatched || now.Sub(info.LastSentAt) < effectiveRTO {
			continue
		}

		jobs = append(jobs, rtxJob{
			sn:              sn,
			data:            info.Data,
			compressionType: info.CompressionType,
		})
	}
	a.mu.RUnlock()

	if ttlExpired {
		a.handleTrackedPacketTTLExpiry(Enums.PACKET_STREAM_DATA, "Packet TTL expired")
		return
	}
	if retryExceeded {
		a.Close("Max retransmissions exceeded", CloseOptions{SendRST: true})
		return
	}

	priorityKinds := a.retransmitPriorityKinds(jobs)
	for i, j := range jobs {
		priority := Enums.DefaultPacketPriority(Enums.PACKET_STREAM_DATA)
		packetType := uint8(Enums.PACKET_STREAM_DATA)

		if priorityKinds[i] {
			priority = Enums.DefaultPacketPriority(Enums.PACKET_STREAM_RESEND)
			packetType = uint8(Enums.PACKET_STREAM_RESEND)
		}

		// ⚠️ Noted before the push: the packet can leave the queue before
		// PushTXPacket returns, and what NoteTXPacketDequeued notes then has to
		// stay. Noted afterwards, the packet counted as still queued and was
		// never repeated again. If it or its ACK was lost, the stream did not
		// drain, and its end reached the peer with the drain timeout, two minutes
		// after the last byte: at 20% loss in 4 of 176 downloads of 256 KiB, all
		// on a busy machine.
		a.mu.Lock()
		info, exists := a.sndBuf[j.sn]
		if !exists {
			a.mu.Unlock()
			continue // acknowledged in the meantime
		}
		before := *info
		dataFloor := a.currentDataBaseRTO()
		// Back off from the timer that just expired, not the one the
		// packet was queued with.
		expired := dataTimerRTO(info, dataFloor)
		info.LastSentAt = now
		info.Dispatched = false
		info.Retries++
		info.SampleEligible = false
		grownRTO := time.Duration(float64(expired) * dataRetransmitRTOGrowthFactor)
		maxRTO := a.maxRTO
		if draining && maxRTO > drainRTOCap {
			maxRTO = drainRTOCap
		}
		info.CurrentRTO = clampDuration(grownRTO, dataFloor, maxRTO)
		a.mu.Unlock()

		ok := a.enqueuer.PushTXPacket(
			priority,
			packetType,
			j.sn, 0, 0, j.compressionType, 0, j.data,
		)
		if !ok {
			a.mu.Lock()
			if !info.Dispatched { // unless a copy that was queued already has just left
				info.Dispatched, info.LastSentAt = before.Dispatched, before.LastSentAt
			}
			info.Retries, info.CurrentRTO, info.SampleEligible = before.Retries, before.CurrentRTO, before.SampleEligible
			a.mu.Unlock()
			a.noteDrainQueueFailure(now)
		}
	}

	if a.enableControlReliability {
		a.checkControlRetransmits(now)
	}
}

func (a *ARQ) retransmitPriorityKinds(jobs []rtxJob) []bool {
	if len(jobs) == 0 {
		return nil
	}

	kinds := make([]bool, len(jobs))
	if len(jobs) == 1 {
		kinds[0] = true
		return kinds
	}

	frontBudget := a.windowSize / 10
	if frontBudget < 1 {
		frontBudget = 1
	}
	if frontBudget > 64 {
		frontBudget = 64
	}
	if frontBudget > len(jobs) {
		frontBudget = len(jobs)
	}

	sndNxt := a.sndNxt
	bestIdx := make([]int, 0, frontBudget)
	bestDist := make([]uint16, 0, frontBudget)

	insertBest := func(idx int, dist uint16) {
		pos := len(bestIdx)
		for pos > 0 {
			prev := pos - 1
			prevDist := bestDist[prev]
			prevIdx := bestIdx[prev]
			if prevDist > dist || (prevDist == dist && jobs[prevIdx].sn <= jobs[idx].sn) {
				break
			}
			pos--
		}

		bestIdx = append(bestIdx, 0)
		bestDist = append(bestDist, 0)
		copy(bestIdx[pos+1:], bestIdx[pos:])
		copy(bestDist[pos+1:], bestDist[pos:])
		bestIdx[pos] = idx
		bestDist[pos] = dist

		if len(bestIdx) > frontBudget {
			bestIdx = bestIdx[:frontBudget]
			bestDist = bestDist[:frontBudget]
		}
	}

	for i := range jobs {
		dist := uint16(sndNxt - jobs[i].sn)
		if len(bestIdx) < frontBudget {
			insertBest(i, dist)
			continue
		}

		last := len(bestIdx) - 1
		if dist > bestDist[last] || (dist == bestDist[last] && jobs[i].sn < jobs[bestIdx[last]].sn) {
			insertBest(i, dist)
		}
	}

	for _, idx := range bestIdx {
		kinds[idx] = true
	}

	return kinds
}

func (a *ARQ) handleTerminalRetransmitState(now time.Time) bool {
	a.mu.Lock()
	if a.deferredClose {
		pending := len(a.sndBuf)
		shouldClose := pending == 0
		shouldAbort := !a.deferredDeadline.IsZero() && now.After(a.deferredDeadline)
		stalledFor := time.Duration(0)
		if !a.drainProgressAt.IsZero() {
			stalledFor = now.Sub(a.drainProgressAt)
		}
		queueBlocked := a.drainQueueFails >= 3 &&
			!a.drainQueueFailAt.IsZero() &&
			now.Sub(a.drainQueueFailAt) <= 30*time.Second
		shouldAbortEarly := pending > 0 && queueBlocked && stalledFor >= 20*time.Second
		if shouldAbortEarly && !a.drainStallLogged {
			a.drainStallLogged = true
			a.logger.Debugf(
				"ARQ Drain Stall | Session: %d | Stream: %d | Pending: %d | QueueFails: %d | StalledFor: %s | LastQueueFailAgo: %s | Reason: %s",
				a.sessionID,
				a.streamID,
				pending,
				a.drainQueueFails,
				stalledFor.Round(time.Millisecond),
				now.Sub(a.drainQueueFailAt).Round(time.Millisecond),
				a.deferredReason,
			)
		}
		a.mu.Unlock()

		if shouldClose || shouldAbort {
			a.settleTerminalDrain()
		} else if shouldAbortEarly {
			a.Close("Deferred drain stalled after resend queue pressure", CloseOptions{SendRST: true})
		}

		return a.isClosed()
	}

	if a.waitingAck && !a.ackWaitDeadline.IsZero() && now.After(a.ackWaitDeadline) {
		waitingFor := a.waitingAckFor
		a.mu.Unlock()

		if waitingFor == Enums.PACKET_STREAM_RST {
			a.finalizeClose("Terminal ACK wait timeout")
			return true
		}

		if waitingFor == Enums.PACKET_STREAM_CLOSE_READ || waitingFor == Enums.PACKET_STREAM_CLOSE_WRITE {
			a.Close("Close handshake ACK wait timeout", CloseOptions{SendRST: true})
			return false
		}

		return false
	}

	// Check for peer-signaled reset termination.
	// Only trigger on a.rstReceived (peer sent RST to us). Do NOT use
	// a.state==StateReset here because StateReset is also set by MarkRstSent()
	// (when WE send RST). That would cause every locally-initiated RST to be
	// mis-identified as a peer reset, killing the stream immediately before the
	// RST_ACK arrives.
	if a.rstReceived && !a.closed {
		a.mu.Unlock()
		return a.tryFinalizePeerResetDrain()
	}

	receiveDrainedForCloseWrite := len(a.rcvBuf) == 0 && a.pendingInbound == 0 && !a.localWritePending
	peerFinishedSending := a.closeReadReceived || a.localWriterBroken
	shouldInitiateCloseWriteAfterEOF := a.IsClient &&
		((!a.clientEOFAt.IsZero() && now.Sub(a.clientEOFAt) >= 2*time.Second) ||
			(!a.closeReadAckedAt.IsZero() && now.Sub(a.closeReadAckedAt) >= 2*time.Second)) &&
		!a.closed &&
		!a.rstSent &&
		!a.rstReceived &&
		a.closeReadSent &&
		a.closeReadAcked &&
		!a.closeWriteSent &&
		!a.closeWriteAcked &&
		!a.closeWriteReceived &&
		!(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_CLOSE_WRITE) &&
		receiveDrainedForCloseWrite &&
		peerFinishedSending
	if shouldInitiateCloseWriteAfterEOF {
		a.mu.Unlock()
		a.Close("Client close-read grace elapsed", CloseOptions{SendCloseWrite: true})
		return false
	}

	if now.Sub(a.lastActivity) > a.inactivityTimeout {
		hasPending := len(a.sndBuf) > 0 || (a.enableControlReliability && len(a.controlSndBuf) > 0)
		if hasPending {
			a.lastActivity = now
			a.mu.Unlock()
			return false
		}

		a.mu.Unlock()
		a.Close("Stream Inactivity Timeout (Dead)", CloseOptions{SendRST: true})
		return true
	}

	a.mu.Unlock()
	return false
}

func (a *ARQ) checkControlRetransmits(now time.Time) {
	a.mu.Lock()

	for key, info := range a.controlSndBuf {
		if info.TTL > 0 {
			if now.Sub(info.CreatedAt) >= info.TTL {
				delete(a.controlSndBuf, key)
				a.mu.Unlock()
				a.handleTrackedPacketTTLExpiry(info.PacketType, "Packet TTL expired")
				return
			}
		} else {
			maxRetries := a.controlMaxRetries
			packetTTL := a.controlPacketTTL

			if setupControlPacketTypes[info.PacketType] {
				if maxRetries < 120 {
					maxRetries = 120
				}
				if packetTTL < 300*time.Second {
					packetTTL = 300 * time.Second
				}
			}

			expiredByTTL := now.Sub(info.CreatedAt) >= packetTTL
			exceededRetries := info.Retries >= maxRetries
			if expiredByTTL || exceededRetries {
				delete(a.controlSndBuf, key)
				reason := "Control packet expired"
				if exceededRetries {
					reason = "Control packet max retransmissions exceeded"
				}
				a.mu.Unlock()
				a.handleTrackedPacketTTLExpiry(info.PacketType, reason)
				return
			}
		}

		if info.TTL == 0 {
			// no-op: legacy retry ownership remains active for non-TTL packets
		}

		if !info.Dispatched || now.Sub(info.LastSentAt) < info.CurrentRTO {
			continue
		}

		ok := a.enqueuer.PushTXPacket(info.Priority, info.PacketType, info.SequenceNum, info.FragmentID, info.TotalFragments, 0, info.TTL, info.Payload)
		if !ok {
			continue
		}

		info.LastSentAt = now
		info.Dispatched = false
		info.Retries++
		info.SampleEligible = false
		growth := controlRetransmitRTOGrowthFactor
		floorRto := a.currentControlBaseRTO()

		if setupControlPacketTypes[info.PacketType] {
			growth = setupControlRTOGrowthFactor
			altFloor := 350 * time.Millisecond
			if altFloor < floorRto {
				floorRto = altFloor
			}
		}

		grownRTO := time.Duration(float64(info.CurrentRTO) * growth)
		info.CurrentRTO = clampDuration(grownRTO, floorRto, a.controlMaxRto)
	}
	a.mu.Unlock()
}

// ---------------------------------------------------------------------
// Final Close Path
// ---------------------------------------------------------------------

func (a *ARQ) finalizeClose(reason string) {
	a.mu.Lock()
	if a.closed || a.isVirtual {
		a.mu.Unlock()
		return
	}

	sndBufLen := len(a.sndBuf)
	rcvBufLen := len(a.rcvBuf)
	controlSndBufLen := len(a.controlSndBuf)
	contiguousReady := a.contiguousReadyLocked()
	pendingInbound := a.pendingInbound
	rxQueueLen := a.rxQueue.len()
	rxQueueCap := a.rxQueue.limit
	prevState := a.state
	closeReadSent := a.closeReadSent
	closeReadReceived := a.closeReadReceived
	closeReadAcked := a.closeReadAcked
	closeWriteSent := a.closeWriteSent
	closeWriteReceived := a.closeWriteReceived
	closeWriteAcked := a.closeWriteAcked
	rstSent := a.rstSent
	rstReceived := a.rstReceived
	rstAcked := a.rstAcked
	localWritePending := a.localWritePending
	localWriteClosed := a.localWriteClosed
	localWriterBroken := a.localWriterBroken
	waitingAck := a.waitingAck
	waitingAckFor := a.waitingAckFor
	deferredClose := a.deferredClose
	deferredPacket := a.deferredPacket
	rcvNxt := a.rcvNxt
	priorReason := a.closeReason
	ioReady := a.ioReady
	stopLocalRead := a.stopLocalRead
	streamWorkersStarted := a.streamWorkersStarted
	lastActivityAgo := formatAgoFrom(time.Now(), a.lastActivity)
	clientEOFAgo := formatAgoFrom(time.Now(), a.clientEOFAt)
	closeReadAckedAgo := formatAgoFrom(time.Now(), a.closeReadAckedAt)
	ackDeadlineIn := formatDeadlineDelta(time.Now(), a.ackWaitDeadline)
	deferredDeadlineIn := formatDeadlineDelta(time.Now(), a.deferredDeadline)
	a.closeReason = reason
	a.closed = true
	a.closedFlag.Store(true)
	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0
	a.waitingAck = false
	a.waitingAckFor = 0
	a.ackWaitDeadline = time.Time{}

	if a.state == StateReset || a.rstReceived || a.rstSent {
		a.setState(StateReset)
	} else if a.closeReadSent || a.closeReadReceived || a.closeWriteSent || a.closeWriteReceived {
		a.setState(StateTimeWait)
	} else {
		a.setState(StateClosing)
	}

	a.cancel()

	if a.localConn != nil {
		_ = a.localConn.Close()
	}

	a.clearAllQueues(true)
	a.mu.Unlock()

	a.logger.Debugf(
		"ARQ Stream Closed | Session: %d | Stream: %d | Reason: %s | PriorReason: %s | PrevState: %d | SndBuf: %d | RcvBuf: %d | ControlSndBuf: %d | ContigRcv: %d | PendingInbound: %d | RxQueue: %d/%d | RcvNxt: %d | LocalWrite: pending=%t closed=%t broken=%t | CloseRead: %t/%t/%t | CloseWrite: %t/%t/%t | WaitingAck: %t/%s/%s | Deferred: %t/%s/%s | IO: ready=%t stopRead=%t workers=%t | RST: %t/%t/%t | Since: lastActivity=%s clientEOF=%s closeReadAcked=%s",
		a.sessionID,
		a.streamID,
		reason,
		priorReason,
		prevState,
		sndBufLen,
		rcvBufLen,
		controlSndBufLen,
		contiguousReady,
		pendingInbound,
		rxQueueLen,
		rxQueueCap,
		rcvNxt,
		localWritePending,
		localWriteClosed,
		localWriterBroken,
		closeReadSent,
		closeReadReceived,
		closeReadAcked,
		closeWriteSent,
		closeWriteReceived,
		closeWriteAcked,
		waitingAck,
		Enums.PacketTypeName(waitingAckFor),
		ackDeadlineIn,
		deferredClose,
		Enums.PacketTypeName(deferredPacket),
		deferredDeadlineIn,
		ioReady,
		stopLocalRead,
		streamWorkersStarted,
		rstSent,
		rstReceived,
		rstAcked,
		lastActivityAgo,
		clientEOFAgo,
		closeReadAckedAgo,
	)

	if owner, ok := a.enqueuer.(terminalOwner); ok {
		owner.OnARQClosed(reason)
	}
}

// Close is the single close entrypoint for this ARQ stream.
// Modes are expressed through options:
// - Force: finalize immediately
// - SendCloseRead: local read side ended; peer should finish draining inbound and close writer
// - SendCloseWrite: local write side ended; peer should stop sending to us
// - SendRST: reset close, optionally after drain
func (a *ARQ) Close(reason string, opts CloseOptions) {
	if a.isVirtual && !opts.Force {
		return
	}

	if opts.Force || (!opts.SendRST && !opts.SendCloseRead && !opts.SendCloseWrite) {
		a.mu.Lock()
		a.isVirtual = false
		a.mu.Unlock()
		a.finalizeClose(reason)
		return
	}

	if opts.SendCloseRead {
		if opts.AfterDrain {
			a.deferTerminalPacket(reason, Enums.PACKET_STREAM_CLOSE_READ)
			return
		}

		a.emitTerminalPacketWithTTL(Enums.PACKET_STREAM_CLOSE_READ, reason, opts.TTL)
		return
	}

	if opts.SendCloseWrite {
		a.emitTerminalPacketWithTTL(Enums.PACKET_STREAM_CLOSE_WRITE, reason, opts.TTL)
		return
	}

	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}

	alreadyResetting := a.rstSent || a.rstReceived ||
		(a.waitingAck && a.waitingAckFor == Enums.PACKET_STREAM_RST) ||
		(a.deferredClose && a.deferredPacket == Enums.PACKET_STREAM_RST)

	if alreadyResetting {
		a.mu.Unlock()
		return
	}

	hasPendingData := len(a.sndBuf) > 0
	a.closeReason = reason
	a.setState(StateReset)
	a.deferredClose = false
	a.deferredReason = ""
	a.deferredDeadline = time.Time{}
	a.deferredPacket = 0
	a.mu.Unlock()

	if opts.AfterDrain && hasPendingData {
		a.deferTerminalPacket(reason, Enums.PACKET_STREAM_RST)
		return
	}

	a.emitTerminalPacketWithTTL(Enums.PACKET_STREAM_RST, reason, opts.TTL)
}
