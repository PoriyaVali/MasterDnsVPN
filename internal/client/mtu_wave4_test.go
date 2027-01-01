package client

import (
	"context"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
)

func makeMTUConn(key string, up, down int) Connection {
	return Connection{
		Key:              key,
		Resolver:         "198.51.100.1",
		ResolverPort:     53,
		ResolverLabel:    key,
		Domain:           "t.example.com",
		IsValid:          true,
		UploadMTUBytes:   up,
		UploadMTUChars:   up * 2,
		DownloadMTUBytes: down,
	}
}

func TestOptimizeMTUResolversSmallPools(t *testing.T) {
	cases := []struct {
		name     string
		ups      []int
		downs    []int
		wantKept int
		wantMin  int
	}{
		{name: "3-pool drops lone 200", ups: []int{140, 140, 140}, downs: []int{200, 1100, 1100}, wantKept: 2, wantMin: 1100},
		{name: "4-pool drops lone 200", ups: []int{140, 140, 140, 140}, downs: []int{200, 1100, 1100, 1100}, wantKept: 3, wantMin: 1100},
		{name: "3-pool keeps majority low", ups: []int{140, 140, 140}, downs: []int{200, 200, 1100}, wantKept: 3, wantMin: 200},
		{name: "4-pool keeps close 450 vs 512", ups: []int{140, 140, 140, 140}, downs: []int{450, 512, 512, 512}, wantKept: 4, wantMin: 450},
		{name: "4-pool keeps transient 90/360 vs 150/512", ups: []int{90, 150, 150, 150}, downs: []int{360, 512, 512, 512}, wantKept: 4, wantMin: 360},
		{name: "2-pool never drops below 2", ups: []int{140, 140}, downs: []int{200, 1100}, wantKept: 2, wantMin: 200},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := config.DefaultClientConfig()
			cfg.AutoRemoveLowMTUServers = true
			bal := NewBalancer(BalancingLeastLoss, nil)
			conns := make([]*Connection, len(tc.downs))
			vals := make([]Connection, len(tc.downs))
			for i, d := range tc.downs {
				conn := makeMTUConn("r"+string(rune('0'+i)), tc.ups[i], d)
				conns[i] = &conn
				vals[i] = conn
			}
			bal.SetConnections(conns)
			for _, conn := range conns {
				bal.SetConnectionValidity(conn.Key, true)
			}
			c := &Client{cfg: cfg, balancer: bal}
			kept, _, minDown, _ := c.optimizeMTUResolvers(vals)
			if len(kept) != tc.wantKept || minDown != tc.wantMin {
				t.Fatalf("got kept=%d minDown=%d, want kept=%d minDown=%d", len(kept), minDown, tc.wantKept, tc.wantMin)
			}
		})
	}
}

func TestBinarySearchDownloadMTUPivotAndGranularity(t *testing.T) {
	c := &Client{mtuTestRetries: 1}
	ctx := context.Background()

	// 1. Full EDNS0 path succeeds on the very first probe.
	var probes int
	best, _ := c.binarySearchMTUWithOptions(ctx, "down", 100, 1150, 100, 480, 8, func(cand int, _ bool) (bool, time.Duration, error) {
		probes++
		return cand <= 1150, 10 * time.Millisecond, nil
	})
	if best != 1150 || probes != 1 {
		t.Fatalf("full EDNS0: best=%d probes=%d, want best=1150 probes=1", best, probes)
	}

	// 2. Classic 512B-capped resolver converges via 480B pivot + 8B granularity with fewer probes than 1B search.
	probes = 0
	var pivotProbes []int
	best, _ = c.binarySearchMTUWithOptions(ctx, "down", 100, 1150, 100, 480, 8, func(cand int, _ bool) (bool, time.Duration, error) {
		probes++
		pivotProbes = append(pivotProbes, cand)
		return cand <= 485, 10 * time.Millisecond, nil
	})
	if best < 480 || best > 485 {
		t.Fatalf("512B-capped: best=%d, want [480,485]", best)
	}

	naiveProbes := 0
	naiveBest, _ := c.binarySearchMTU(ctx, "down", 100, 1150, 100, func(cand int, _ bool) (bool, time.Duration, error) {
		naiveProbes++
		return cand <= 485, 10 * time.Millisecond, nil
	})
	if naiveBest != 485 {
		t.Fatalf("naive best=%d, want 485", naiveBest)
	}
	if probes >= naiveProbes {
		t.Fatalf("pivot+step search was not faster: probes=%d (%v) >= naive=%d", probes, pivotProbes, naiveProbes)
	}

	// 3. Fails fast when low boundary fails (only high and low probed).
	probes = 0
	best, _ = c.binarySearchMTUWithOptions(ctx, "down", 100, 1150, 100, 480, 8, func(cand int, _ bool) (bool, time.Duration, error) {
		probes++
		return false, 0, nil
	})
	if best != 0 || probes != 2 {
		t.Fatalf("low failure: best=%d probes=%d, want best=0 probes=2", best, probes)
	}
}
