package server_test

import (
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestVerifiedReserveCarriesSession(t *testing.T) {
	// With the burst cutoff set above any possible speed, the only path is
	// a reserve from the start. Verify the real session handshake and traffic.
	node := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: startPerfNode(t, startPerfApp(t))}
	relay := startLossyRelay(t, node, perfPath{delay: 5 * time.Millisecond})
	port := startPerfClientProfile(t, []*net.UDPAddr{relay}, challengeProfile,
		shortListScan+"\nMICRO_BURST_TEST_ENABLED = true\nMIN_BURST_THROUGHPUT_KBPS = 100000.0")
	if _, err := echoOnce(port, 10*time.Second); err != nil {
		t.Fatalf("reserve-only connection failed: %v", err)
	}
}

func TestVerifiedReserveTakesOverLiveStream(t *testing.T) {
	// A six-query burst of 512-byte replies takes at least 160 ms on
	// the reserve, placing it below the 30 KiB/s normal-duty cutoff.
	node := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: startPerfNode(t, startPerfApp(t))}
	down := &atomic.Bool{}
	backup := &perfPathCounts{}
	primary := startChallengeRelay(t, node, net.IPv4(127, 1, 0, 10), perfPath{delay: 2 * time.Millisecond, blackout: down})
	reserve := startChallengeRelay(t, node, net.IPv4(127, 1, 0, 11), perfPath{delay: 80 * time.Millisecond, counts: backup})
	port := startPerfClientProfile(t, []*net.UDPAddr{primary, reserve}, challengeProfile,
		shortListScan+"\nMICRO_BURST_TEST_ENABLED = true\nMICRO_BURST_PACKET_COUNT = 6\nMIN_BURST_THROUGHPUT_KBPS = 30.0")
	conn, br, err := socksDial(port, "ECHO\nfirst\n", 15*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if msg, err := br.ReadString('\n'); err != nil || msg != "first\n" {
		t.Fatalf("primary echo = %q, %v", msg, err)
	}
	before := backup.upPackets.Load()
	down.Store(true)
	start := time.Now()
	if _, err := fmt.Fprintln(conn, "second"); err != nil {
		t.Fatal(err)
	}
	if msg, err := br.ReadString('\n'); err != nil || msg != "second\n" {
		t.Fatalf("echo on existing stream after primary outage = %q, %v", msg, err)
	}
	if backup.upPackets.Load() <= before {
		t.Fatal("echo did not use the reserve")
	}
	t.Logf("echo after primary outage in %v", time.Since(start))
}
