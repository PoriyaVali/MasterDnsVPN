// ==============================================================================
// MasterDnsVPN
// Author: MasterkinG32
// Github: https://github.com/masterking32
// Year: 2026
// ==============================================================================
// Package client provides the core logic for the MasterDnsVPN client.
// This file (pull.go) keeps queries in flight while the server has data.
// ==============================================================================
package client

import (
	"time"

	Enums "masterdnsvpn-go/internal/enums"
	VpnProto "masterdnsvpn-go/internal/vpnproto"
)

// 🔑 Why downloads need this: a DNS server can only answer, and every answer
// carries one packet. Download speed is therefore (queries in flight) / RTT x
// packet size. Without help the number in flight is whatever the client's
// ACKs and pings happen to add up to. Each data packet that arrives here adds
// one more query while the total is under PULL_PIPELINE_DEPTH: a bulk transfer
// ramps up like TCP slow start, a single chat message costs one extra query,
// and when the server has nothing left its answers are PONGs, data stops
// arriving and so does this.
//
// It does not cost traffic: a transfer still takes about one query per packet
// - measured, the same ~2400 datagrams for 512 KiB at every depth - they are
// just sent sooner. On a 120 ms path with 2% loss, depth 128 took the same
// download from ~45 to ~92 KiB/s.

// pullDepth is the configured base number of queries to keep in flight while
// data flows; <= 0 turns pulling off.
func (c *Client) pullDepth() int {
	return c.cfg.PullPipelineDepth
}

// effectivePullDepth scales the auto-derived pull pipeline depth up toward
// min(ceiling, cwndSum) on healthy multi-resolver pools, keeps base as the
// floor under ordinary loss or single-resolver paths, and backs down only
// when genuine Vegas bufferbloat is detected.
func (c *Client) effectivePullDepth(now time.Time) int {
	base := c.cfg.PullPipelineDepth
	if base <= 0 {
		return 0
	}
	if !c.cfg.AutoPullPipelineDepth() || c.balancer == nil || c.queries == nil {
		return base
	}
	ceiling := 8 * c.cfg.RX_TX_Workers
	if c.hasServerCap(VpnProto.SessionCapSACK) {
		ceiling = 12 * c.cfg.RX_TX_Workers
	}
	if ceiling < base {
		ceiling = base
	}
	if ceiling > 256 {
		ceiling = 256
	}
	cwndSum, answeringCount, anyCongested := c.balancer.AggregateActiveCWND(now)
	if answeringCount == 0 {
		return base
	}
	lossRatio, samples := c.effectiveRecentLoss()
	if anyCongested {
		target := cwndSum
		minFloor := base / 2
		if minFloor < 24 {
			minFloor = 24
		}
		if target < minFloor {
			target = minFloor
		}
		if target > base {
			target = base
		}
		return target
	}
	if samples >= minAdaptiveLossSamples && lossRatio >= 0.15 {
		target := cwndSum
		minFloor := base * 3 / 4
		if minFloor < 32 {
			minFloor = 32
		}
		if target < minFloor {
			target = minFloor
		}
		if target > base {
			target = base
		}
		return target
	}
	target := base
	if answeringCount >= 2 && (samples < minAdaptiveLossSamples || lossRatio < 0.08) {
		if cwndSum > target {
			target = cwndSum
		}
	}
	if target > ceiling {
		target = ceiling
	}
	return target
}

// notePulledData runs for every data packet the server sent. It sends up to two
// polls while fewer than effectivePullDepth queries are in flight (one replaces
// the query just answered and one grows the pipeline by +1, doubling per RTT
// like slow start), counting polls handed to the encoder but not yet on the wire.
func (c *Client) notePulledData(packetType uint8, now time.Time) {
	if packetType != Enums.PACKET_STREAM_DATA && packetType != Enums.PACKET_STREAM_RESEND {
		return
	}
	depth := c.effectivePullDepth(now)
	if depth <= 0 || c.queries == nil || !c.SessionReady() {
		return
	}
	active := int64(c.queries.inFlight(now)) + c.pullsQueued.Load()
	remaining := int64(depth) - active
	if remaining <= 0 {
		return
	}
	burst := 2
	if c.hasServerCap(VpnProto.SessionCapSACK) && active >= 2 && remaining > 4 {
		lossRatio, samples := c.effectiveRecentLoss()
		if samples < minAdaptiveLossSamples || lossRatio < 0.08 {
			burst = 4
		}
	}
	if remaining < int64(burst) {
		burst = int(remaining)
	}
	for i := 0; i < burst; i++ {
		c.sendPull(false)
	}
}

// maybeSendSpeculativePull emits one single-copy poll right after an upload
// DATA_ACK retires a pending packet when nothing else is in flight or queued,
// so an interactive server reply does not wait for the next periodic ping.
func (c *Client) maybeSendSpeculativePull(now time.Time, s *Stream_client) {
	if c == nil || !c.SessionReady() || c.pullDepth() <= 0 || c.queries == nil || c.plannerQueue == nil {
		return
	}
	if s != nil {
		if !s.TerminalSince().IsZero() {
			return
		}
		if s.txQueue != nil && s.txQueue.FastSize() > 0 {
			return
		}
	}
	if len(c.plannerQueue) > 0 {
		return
	}
	if int64(c.queries.inFlight(now))+c.pullsQueued.Load() > 0 {
		return
	}
	c.sendPull(true)
}

// sendPull hands one PING straight to the encoder.
//
// ⚠️ Not through stream 0's queue like a keepalive. The dispatcher serves
// streams in turn and holds a stream-0 PING back while any other stream has
// something queued - right for a keepalive, since that other packet polls
// too, but with eight downloads running there always is something, and the
// pulls sat in the queue. A pull has no stream state to keep in order.
//
// One query, not duplicated: a pull only has to reach the server, and a lost
// one is replaced by the next data packet's.
func (c *Client) sendPull(longPoll bool) {
	if c == nil || c.plannerQueue == nil {
		return
	}
	var payload []byte
	var err error
	isLongPoll := false
	if longPoll && c.hasServerCap(VpnProto.SessionCapLongPoll) && c.sessionKeys.Load() != nil {
		payload, err = c.longPollPingPayload(15)
		isLongPoll = true
	} else {
		payload, err = c.sessionPingPayload()
	}
	if err != nil {
		return
	}
	var seq uint16
	if c.pingManager != nil {
		seq = c.pingManager.nextPingSequence()
	}
	task := plannerTask{
		opts: VpnProto.BuildOptions{
			SessionID:     c.sessionID,
			SessionCookie: c.sessionCookie,
			PacketType:    Enums.PACKET_PING,
			SequenceNum:   seq,
			Payload:       payload,
		},
		dupCount: 1,
		pull:     true,
		longPoll: isLongPoll,
	}
	c.pullsQueued.Add(1)
	select {
	case c.plannerQueue <- task:
		c.NotifyPacket(Enums.PACKET_PING, false)
	default:
		// The encoder is busy: queries are going out anyway.
		c.notePullSent()
	}
}

// notePullSent settles pullsQueued once a pull is on the wire, or dropped.
func (c *Client) notePullSent() {
	for {
		cur := c.pullsQueued.Load()
		if cur <= 0 {
			return
		}
		if c.pullsQueued.CompareAndSwap(cur, cur-1) {
			return
		}
	}
}
