package client

import (
	"net"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
)

func weakBurst() BurstProbeResult {
	return BurstProbeResult{
		qualityLimited: true, SentCount: 6, ReceivedCount: 1,
		AverageRTT: 200 * time.Millisecond, LossRatio: 5.0 / 6,
	}
}

func admitWeakPath(t *testing.T, p *ResolverPool, key string) {
	t.Helper()
	p.SetConnectionValidity(key, false)
	lease, ok := p.AcquireCandidateForChecking(key)
	if !ok {
		t.Fatalf("cannot check %s", key)
	}
	p.AdmitStartupBatch([]QualifiedResolver{{Connection: lease, BurstResult: weakBurst()}})
	if state, _ := p.CandidateState(key); state != StateReserve {
		t.Fatalf("%s: state = %s, want Reserve", key, state)
	}
}

func TestReserveOnlyWhenAllPrimariesSilent(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{ResolverBalancingStrategy: BalancingCommonScore}, "a", "b", "weak")
	p := c.resolverPool
	admitWeakPath(t, p, "weak")
	if p.ActiveCount() != 2 || len(p.StandbyPaths()) != 0 || p.CoverageStats().DistinctQualified != 2 || len(p.RankedEndpoints(10)) != 2 {
		t.Fatal("reserve leaked into normal coverage or persisted rankings")
	}
	check := func(want string, copies int) {
		t.Helper()
		got, err := c.balancer.SelectTargets(0, 0, copies)
		if err != nil || len(got) == 0 || got[0].Key != want || selectedKeys(got)["weak"] != (want == "weak") {
			t.Fatalf("want primary %s, got %v, %v", want, selectedKeys(got), err)
		}
	}
	start := time.Now().Add(-3 * time.Second)
	sendSilentQueries(c, "a", "192.0.2.1", start, silentMinSends)
	check("b", 3)
	sendSilentQueries(c, "b", "192.0.2.2", start, silentMinSends)
	check("weak", 3)
	got, err := c.balancer.SelectTargets(0, 0, 3)
	if err != nil || len(got) != 1 || got[0].Key != "weak" {
		t.Fatalf("unexpected copies while on reserve: %v, %v", selectedKeys(got), err)
	}
	if _, ok := p.AcquireNextInactiveForRecheck(time.Now(), 0); ok {
		t.Fatal("scheduled recheck interrupted the sole working reserve")
	}
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 53}
	c.balancer.TrackResolverSuccess(slowTestPacket(1000+silentMinSends-1), addr, "", time.Now(), 0)
	check("b", 1)
	if _, ok := p.AcquireNextInactiveForRecheck(time.Now().Add(time.Minute), time.Second); !ok {
		t.Fatal("idle reserve never returned to the recheck queue")
	}
}

func TestReserveRecheckLifecycle(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{}, "weak")
	p := c.resolverPool
	p.SetSessionMTU(120, 220)
	admitWeakPath(t, p, "weak")
	lease := func() Connection {
		t.Helper()
		conn, ok := p.AcquireCandidateForChecking("weak")
		if !ok {
			t.Fatal("could not lease reserve")
		}
		return conn
	}
	check := func(want CandidateState) {
		t.Helper()
		if state, _ := p.CandidateState("weak"); state != want {
			t.Fatalf("state=%v, want %v", state, want)
		}
	}
	first := lease()
	p.CancelChecking(first)
	check(StateReserve)
	p.ReleaseRecheck(lease())
	check(StateReserve)
	burst := weakBurst()
	p.CompleteRecheck(ResolverRecheckResult{Connection: lease(), MTUVerified: true, Burst: &burst})
	check(StateReserve)
	if _, ok := p.CompleteRecheck(ResolverRecheckResult{Connection: first, MTUVerified: true}); ok {
		t.Fatal("stale lease promoted a reserve")
	}
	if len(p.reservePaths(time.Now())) != 1 {
		t.Fatal("a completed recheck with partial loss should retain the reserve")
	}
	p.SetSessionMTU(120, 221)
	if len(p.reservePaths(time.Now())) != 0 {
		t.Fatal("used a reserve below negotiated MTU")
	}
	p.ReleaseRecheck(lease())
	check(StateRejected)
	p.SetSessionMTU(120, 220)
	p.CompleteRecheck(ResolverRecheckResult{Connection: lease(), MTUVerified: true, Burst: &burst})
	check(StateReserve)
	p.CompleteRecheck(ResolverRecheckResult{Connection: lease(), MTUVerified: false, Burst: &burst})
	check(StateRejected)
	for _, bad := range []BurstProbeResult{
		{SentCount: 6},
		{SentCount: 6, ReceivedCount: 1, AverageRTT: time.Second, RejectReason: "interrupted"},
		{qualityLimited: true, SentCount: 6, ReceivedCount: 1, AverageRTT: time.Second, Incomplete: true},
	} {
		p.CompleteRecheck(ResolverRecheckResult{Connection: lease(), MTUVerified: true, Burst: &bad})
		check(StateRejected)
		if len(p.reservePaths(time.Now())) != 0 {
			t.Fatal("routed on an unverified path")
		}
	}
	p.CompleteRecheck(ResolverRecheckResult{Connection: lease(), MTUVerified: true, Burst: &burst})
	check(StateReserve)
	burst.Qualified, burst.qualityLimited = true, false
	burst.ReceivedCount, burst.LossRatio = 6, 0
	p.CompleteRecheck(ResolverRecheckResult{Connection: lease(), MTUVerified: true, Burst: &burst})
	check(StateActive)
}

func TestReserveOutageRespectsCapAndRetainsOtherPaths(t *testing.T) {
	keys := []string{"a", "b", "c", "d", "e"}
	c := buildTestClientWithResolvers(config.ClientConfig{}, keys...)
	p := c.resolverPool
	for _, key := range keys {
		admitWeakPath(t, p, key)
	}
	p.SetMaxActive(2)
	now := time.Now()
	got := p.reservePaths(now)
	if len(got) != 2 || got[0].EndpointKey() == got[1].EndpointKey() {
		t.Fatalf("want 2 distinct paths, got %v", got)
	}
	for i, conn := range got {
		sendSilentQueries(c, conn.Key, []string{"192.0.2.1", "192.0.2.2"}[i], now.Add(-3*time.Second), silentMinSends)
	}
	next := p.reservePaths(now.Add(time.Second))
	if len(next) != 2 || selectedKeys(got)[next[0].Key] || selectedKeys(got)[next[1].Key] {
		t.Fatalf("unused reserves not retained: %v then %v", selectedKeys(got), selectedKeys(next))
	}
	p.SetConnections(nil)
	if len(p.reservePaths(now)) != 0 {
		t.Fatal("old reserve survived a pool reset")
	}
}

func TestSessionInitRetriesOnVerifiedReserve(t *testing.T) {
	c, counts := newInitRaceClient(t, initWrongVerify, initAccept)
	admitWeakPath(t, c.resolverPool, "1")
	if err := c.InitializeSession(2); err != nil {
		t.Fatal(err)
	}
	if counts[0].Load() != 1 || counts[1].Load() != 1 || !c.SessionReady() {
		t.Fatal("expected an invalid primary reply followed by a verified reserve reply")
	}
}

func TestReservePrioritizesStandbyAndLimitsRecoveryProbes(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{}, "a", "b", "good", "weak")
	p := c.resolverPool
	admitWeakPath(t, p, "weak")
	p.SetConnectionValidity("good", false)
	p.SetConnectionStandbyEligible("good", true)
	now := time.Now()
	sendSilentQueries(c, "a", "192.0.2.1", now.Add(-3*time.Second), silentMinSends)
	sendSilentQueries(c, "b", "192.0.2.2", now.Add(-3*time.Second), silentMinSends)
	if conn, ok := c.balancer.GetBestConnection(); !ok || conn.Key != "good" {
		t.Fatalf("standby should take priority over a weak reserve, got %v", conn.Key)
	}
	for i, want := range []string{"a", "", "b"} {
		at := now.Add(time.Duration(i) * time.Second / 2)
		paths, probes := c.balancer.answeringResolvers(p.ActiveResolvers(), at)
		if len(paths) != 1 || paths[0].Key != "good" {
			t.Fatalf("unexpected paths: %v", selectedKeys(paths))
		}
		if want == "" && len(probes) != 0 || want != "" && (len(probes) != 1 || probes[0].Key != want) {
			t.Fatalf("want probe %q, got %v", want, selectedKeys(probes))
		}
	}
	sendSilentQueries(c, "good", "192.0.2.3", now.Add(-3*time.Second), silentMinSends)
	if paths := p.reservePaths(now.Add(2 * time.Second)); len(paths) != 1 || paths[0].Key != "weak" {
		t.Fatalf("silent standby blocked the weak reserve: %v", selectedKeys(paths))
	}
}
