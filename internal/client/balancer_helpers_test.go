package client

import (
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// feed gives resolver key n answered queries of the given round trip and
// lost ones, through the paths the runtime uses. The lost ones come first:
// a resolver whose last queries went unanswered is silent
// (balancer_silent.go), which is not what a lossy one is.
func feed(t *testing.T, c *Client, key string, ip string, rtt time.Duration, answered, lost int) {
	t.Helper()
	addr := &net.UDPAddr{IP: net.ParseIP(ip), Port: 53}
	start := time.Now().Add(-2 * time.Minute)
	for i := 0; i < answered+lost; i++ {
		p := make([]byte, 12)
		binary.BigEndian.PutUint16(p, uint16(i))
		at := start.Add(time.Duration(i) * 50 * time.Millisecond)
		c.balancer.TrackResolverSend(p, addr.String(), "", key, at, 10*time.Second)
		if i >= lost {
			c.balancer.TrackResolverSuccess(p, addr, "", at.Add(rtt), 0)
		}
	}
	c.balancer.CollectExpiredResolverTimeouts(time.Now(), 10*time.Second)
}

func picks(t *testing.T, c *Client, n int) map[string]int {
	t.Helper()
	seen := map[string]int{}
	for i := 0; i < n; i++ {
		conn, ok := c.balancer.GetBestConnection()
		if !ok {
			t.Fatal("no connection")
		}
		seen[conn.Key]++
	}
	return seen
}

func slowTestPacket(id uint16) []byte {
	p := make([]byte, 12)
	binary.BigEndian.PutUint16(p, id)
	return p
}
