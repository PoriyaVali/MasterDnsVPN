package client

import (
	"context"
	"testing"
	"time"
)

// slowKeysProber is FakeResolverProber with a per-resolver MTU delay that
// gives up when its context ends, like a real probe.
type slowKeysProber struct {
	*FakeResolverProber
	delay map[string]time.Duration
}

func (p *slowKeysProber) ProbeMTU(ctx context.Context, conn Connection, maxUploadPayload int) (MTUProbeResult, error) {
	if d := p.delay[conn.Key]; d > 0 {
		select {
		case <-ctx.Done():
			return MTUProbeResult{Success: false, RejectReason: "context cancelled"}, ctx.Err()
		case <-time.After(d):
		}
	}
	return p.FakeResolverProber.ProbeMTU(ctx, conn, maxUploadPayload)
}

func earlyReadySetup(t *testing.T) (*ResolverPool, DiscoveryConfig, *slowKeysProber) {
	t.Helper()
	_, pool, cfg := createTestDiscoverySetup(6)
	pool.SetMaxActive(6)
	cfg.TargetResolvers = 6
	cfg.MaxActiveResolvers = 6
	cfg.Parallelism = 6
	cfg.MicroBurstParallelism = 6
	cfg.EarlyReadyMin = 3
	cfg.EarlyReadyGrace = 200 * time.Millisecond
	prober := &slowKeysProber{FakeResolverProber: NewFakeResolverProber(), delay: map[string]time.Duration{
		"conn-4": 30 * time.Second, "conn-5": 30 * time.Second, "conn-6": 30 * time.Second,
	}}
	return pool, cfg, prober
}

// Startup does not wait for slow resolvers once enough have qualified; the
// ones it stopped stay untested for the background recheck.
func TestDiscoveryEngine_EarlyReadyStopsWaitingForSlowResolvers(t *testing.T) {
	pool, cfg, prober := earlyReadySetup(t)
	started := time.Now()
	if err := NewDiscoveryEngine(cfg, prober, pool, nil).Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if took := time.Since(started); took > 5*time.Second {
		t.Fatalf("startup waited %v for slow resolvers", took)
	}
	if got := pool.ActiveCount(); got != 3 {
		t.Fatalf("active = %d, want the 3 fast resolvers", got)
	}
	for _, key := range []string{"conn-4", "conn-5", "conn-6"} {
		if state, ok := pool.CandidateState(key); !ok || state != StateUntested {
			t.Fatalf("%s state = %v, want untested for the background recheck", key, state)
		}
	}
}

// When too few of the fast resolvers pass the micro-burst, startup waits for
// the slow ones as it did before.
func TestDiscoveryEngine_EarlyReadyNeedsQualifiedResolvers(t *testing.T) {
	pool, cfg, prober := earlyReadySetup(t)
	for _, key := range []string{"conn-4", "conn-5", "conn-6"} {
		prober.delay[key] = 600 * time.Millisecond
	}
	lossy := BurstProbeResult{SentCount: 6, ReceivedCount: 2, LossRatio: 0.66, Qualified: false}
	prober.SetBurstResponse("conn-1", lossy)
	prober.SetBurstResponse("conn-2", lossy)
	if err := NewDiscoveryEngine(cfg, prober, pool, nil).Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := pool.ActiveCount(); got != 4 {
		t.Fatalf("active = %d, want conn-3 and the 3 slow resolvers", got)
	}
}

// Without EarlyReadyMin every resolver is waited for.
func TestDiscoveryEngine_EarlyReadyOff(t *testing.T) {
	pool, cfg, prober := earlyReadySetup(t)
	cfg.EarlyReadyMin = 0
	for _, key := range []string{"conn-4", "conn-5", "conn-6"} {
		prober.delay[key] = 600 * time.Millisecond
	}
	if err := NewDiscoveryEngine(cfg, prober, pool, nil).Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if got := pool.ActiveCount(); got != 6 {
		t.Fatalf("active = %d, want 6", got)
	}
}

// The startup burst waits about three round trips of the resolver's MTU test,
// not the whole probe timeout, for an answer lost on a lossy path.
func TestBurstTimeoutFollowsResolveTime(t *testing.T) {
	cases := []struct {
		rt, timeout, want time.Duration
	}{
		{0, 2 * time.Second, 2 * time.Second},
		{100 * time.Millisecond, 2 * time.Second, 600 * time.Millisecond},
		{time.Second, 2 * time.Second, 2 * time.Second},
	}
	for _, c := range cases {
		if got := burstTimeoutFor(Connection{MTUResolveTime: c.rt}, c.timeout); got != c.want {
			t.Fatalf("burstTimeoutFor(rt=%v, timeout=%v) = %v, want %v", c.rt, c.timeout, got, c.want)
		}
	}
}

func TestEarlyReadyGracePreservesShortListRetries(t *testing.T) {
	if got := earlyReadyGrace(6, 2*time.Second); got != 4*time.Second {
		t.Fatalf("only %v for a short list, want two probe timeouts", got)
	}
	if got := earlyReadyGrace(120, 1500*time.Millisecond); got > time.Second || got <= 0 {
		t.Fatalf("long list grace = %v, expected a positive delay under a second", got)
	}
}
