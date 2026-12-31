package client

import (
	"fmt"
	"testing"
	"time"

	Enums "masterdnsvpn-go/internal/enums"
)

func BenchmarkResolverSelection(b *testing.B) {
	for _, strategy := range []int{BalancingCommonScore, BalancingLeastLoss} {
		for _, paths := range []int{6, 24, 64} {
			for _, copies := range []int{1, 3} {
				b.Run(fmt.Sprintf("strategy%d/paths%d/copies%d", strategy, paths, copies), func(b *testing.B) {
					bal := NewBalancer(strategy, nil)
					conns := make([]*Connection, paths)
					for i := range conns {
						key := fmt.Sprintf("192.0.2.%d:53", i+1)
						conns[i] = &Connection{Key: key, ResolverLabel: key}
					}
					bal.SetConnections(conns)
					for i, conn := range conns {
						bal.SetConnectionValidity(conn.Key, true)
						bal.SeedBurstStats(conn.Key, 100, 100-i%7, time.Duration(50+i%5)*time.Millisecond)
					}
					b.ReportAllocs()
					for b.Loop() {
						got, err := bal.SelectTargets(Enums.PACKET_PING, 0, copies)
						if err != nil || len(got) != copies {
							b.Fatalf("got %d targets, err=%v", len(got), err)
						}
					}
				})
			}
		}
	}
}

// A resolver can remain responsive but get throttled after the initial
// throughput probe. A single outlier must not have the same effect.
func TestCommonScoreFollowsSustainedSlowdown(t *testing.T) {
	pool := NewResolverPool(2, nil)
	b := NewBalancer(BalancingCommonScore, nil, pool)
	pool.SetConnections([]*Connection{{Key: "a"}, {Key: "b"}})
	var results []QualifiedResolver
	for i, key := range []string{"a", "b"} {
		conn, ok := pool.AcquireCandidateForChecking(key)
		if !ok {
			t.Fatal(key)
		}
		rt := time.Duration(i+1) * 50 * time.Millisecond
		pool.SetCheckingMTU(conn, CandidateMTUParams{UploadBytes: 120, UploadChars: 180, DownloadBytes: 500, ResolveTime: rt})
		results = append(results, QualifiedResolver{Connection: conn, BurstResult: BurstProbeResult{
			Qualified: true, SentCount: 6, ReceivedCount: 6, AverageRTT: rt, BurstThroughputKBps: 60 / float64(i+1),
		}})
	}
	pool.AdmitStartupBatch(results)
	report := func(n int, rtt time.Duration) {
		for range n {
			b.ReportSend("a")
			b.ReportSuccess("a", rtt)
		}
	}
	check := func(want string) {
		t.Helper()
		got, err := b.SelectTargets(Enums.PACKET_PING, 0, 1)
		if err != nil || len(got) != 1 || got[0].Key != want {
			t.Fatalf("want %s, got %v, err=%v, scores a=%f b=%f", want, got, err, pool.CalculateConnectionScore("a"), pool.CalculateConnectionScore("b"))
		}
	}
	report(800, 50*time.Millisecond)
	check("a")
	report(1, 2*time.Second)
	check("a")
	report(24, 400*time.Millisecond)
	check("b")
	report(64, 50*time.Millisecond)
	check("a")
}
