package client

import (
	"net"
	"testing"
	"time"

	"masterdnsvpn-go/internal/config"
)

// sendSilentQueries records n sends to a resolver, starting at start, that get
// no answer.
func sendSilentQueries(c *Client, key, ip string, start time.Time, n int) {
	for i := 0; i < n; i++ {
		c.balancer.TrackResolverSend(slowTestPacket(uint16(1000+i)), ip+":53", "", key, start.Add(time.Duration(i)*10*time.Millisecond), 10*time.Second)
	}
}

func selectedKeys(conns []Connection) map[string]bool {
	keys := map[string]bool{}
	for _, conn := range conns {
		keys[conn.Key] = true
	}
	return keys
}

// Three of four resolvers stop answering mid-session (challenge failover):
// duplicated copies go to the one that answers, and each silent resolver
// gets one probe copy a second, not two copies of every packet.
func TestSilentResolversGetNoCopies(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{
		ResolverBalancingStrategy:       BalancingLeastLoss,
		AutoDisableTimeoutServers:       true,
		AutoDisableTimeoutWindowSeconds: 30,
	}, "a", "b", "c", "d")
	feed(t, c, "a", "192.0.2.1", 60*time.Millisecond, 20, 1)
	for i, key := range []string{"b", "c", "d"} {
		ip := []string{"192.0.2.2", "192.0.2.3", "192.0.2.4"}[i]
		feed(t, c, key, ip, 60*time.Millisecond, 20, 0)
		sendSilentQueries(c, key, ip, time.Now().Add(-3*time.Second), silentMinSends)
	}

	first, err := c.balancer.SelectTargets(0, 0, 3)
	if err != nil {
		t.Fatal(err)
	}
	if keys := selectedKeys(first); !keys["a"] || len(first) != 4 {
		t.Fatalf("first selection %v: want a and one probe copy to each silent resolver", keys)
	}
	for i := 0; i < 20; i++ {
		got, err := c.balancer.SelectTargets(0, 0, 3)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Key != "a" {
			t.Fatalf("selection %d = %v: within a second only a gets copies", i, selectedKeys(got))
		}
	}
	if got := picks(t, c, 20); got["a"] != 20 {
		t.Fatalf("best connection picks %v, want only a", got)
	}

	// An answer brings a resolver back at once.
	addr := &net.UDPAddr{IP: net.ParseIP("192.0.2.2"), Port: 53}
	c.balancer.TrackResolverSuccess(slowTestPacket(1000+silentMinSends-1), addr, "", time.Now(), 0)
	got, _ := c.balancer.SelectTargets(0, 0, 3)
	if keys := selectedKeys(got); !keys["a"] || !keys["b"] {
		t.Fatalf("after b answered: %v", keys)
	}
}

// Unanswered sends make a resolver silent only after silentMinWait, or four
// of its round trips: a slow resolver is not silent.
func TestSilenceWaitsForTheResolversRoundTrip(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{
		ResolverBalancingStrategy:       BalancingLeastLoss,
		AutoDisableTimeoutWindowSeconds: 30,
	}, "fast", "slow")
	feed(t, c, "fast", "192.0.2.1", 60*time.Millisecond, 20, 0)
	feed(t, c, "slow", "192.0.2.2", 1700*time.Millisecond, 20, 0)
	now := time.Now()
	sendSilentQueries(c, "fast", "192.0.2.1", now.Add(-time.Second), silentMinSends)
	sendSilentQueries(c, "slow", "192.0.2.2", now.Add(-3*time.Second), silentMinSends)
	if c.balancer.statsForKey("fast").silentAt(now, 0) {
		t.Fatal("silent after 1 s")
	}
	if c.balancer.statsForKey("slow").silentAt(now, 0) {
		t.Fatal("a resolver with a 1.7 s round trip is silent after 3 s")
	}
	if !c.balancer.statsForKey("slow").silentAt(now.Add(5*time.Second), 0) {
		t.Fatal("not silent after 8 s, over four of its round trips")
	}
}

// When no resolver answers, the network is down: selection goes on as
// before rather than sending nothing.
func TestAllSilentKeepsSelecting(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{
		ResolverBalancingStrategy:       BalancingLeastLoss,
		AutoDisableTimeoutWindowSeconds: 30,
	}, "a", "b")
	sendSilentQueries(c, "a", "192.0.2.1", time.Now().Add(-3*time.Second), silentMinSends)
	sendSilentQueries(c, "b", "192.0.2.2", time.Now().Add(-3*time.Second), silentMinSends)
	got, err := c.balancer.SelectTargets(0, 0, 2)
	if err != nil || len(got) != 2 {
		t.Fatalf("got %v, %v: want both resolvers", selectedKeys(got), err)
	}
}

// Before live answers give a round trip, the MTU test's stands in for it.
func TestSilenceUsesTheMTURoundTripUntilLiveOnes(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{
		ResolverBalancingStrategy:       BalancingLeastLoss,
		AutoDisableTimeoutWindowSeconds: 30,
	}, "slow")
	now := time.Now()
	sendSilentQueries(c, "slow", "192.0.2.1", now.Add(-3*time.Second), silentMinSends)
	stats := c.balancer.statsForKey("slow")
	if !stats.silentAt(now, 0) {
		t.Fatal("without any round trip, 3 s of no answers is silent")
	}
	if stats.silentAt(now, 1700*time.Millisecond) {
		t.Fatal("a resolver whose MTU test took 1.7 s is silent after 3 s")
	}
}

func TestSilenceDuringBulkTransfer(t *testing.T) {
	c := buildTestClientWithResolvers(config.ClientConfig{ResolverBalancingStrategy: BalancingCommonScore}, "fast", "slow", "live")
	now := time.Now()
	for i, key := range []string{"fast", "slow"} {
		ip := []string{"192.0.2.1", "192.0.2.2"}[i]
		feed(t, c, key, ip, []time.Duration{60 * time.Millisecond, 600 * time.Millisecond}[i], 20, 0)
		sendSilentQueries(c, key, ip, now.Add(-900*time.Millisecond), 40)
	}
	stats := c.balancer.statsForKey("fast")
	if stats.silentAt(now.Add(-500*time.Millisecond), 0) {
		t.Fatal("a short burst is not an outage")
	}
	if !stats.silentAt(now, 0) || c.balancer.statsForKey("slow").silentAt(now, 0) {
		t.Fatal("only the previously fast resolver should be silent")
	}
	if stats.silentAt(now, 500*time.Millisecond) {
		t.Fatal("must still respect the MTU RTT")
	}
	// A silent resolver remains eligible for probes, but not regular copies.
	active := c.balancer.ActiveConnections()
	answering, probes := c.balancer.answeringResolvers(active, now)
	if len(answering) != 2 || len(probes) != 1 || probes[0].Key != "fast" {
		t.Fatalf("answering %v, probes %v", selectedKeys(answering), selectedKeys(probes))
	}
	_, probes = c.balancer.answeringResolvers(active, now.Add(100*time.Millisecond))
	if len(probes) != 0 {
		t.Fatal("sent a second probe too early")
	}
}
