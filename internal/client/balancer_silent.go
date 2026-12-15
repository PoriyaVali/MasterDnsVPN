package client

import (
	"sync/atomic"
	"time"
)

// A resolver that stops answering mid-session (blocked, rate-limited to
// nothing, gone) is detected by unanswered sends, not by the loss ratio: that
// ratio counts a timeout only for tracked samples, and in the failover
// challenge (server/challenge_test.go: three of four resolvers go silent) it
// still read 3-10% for resolvers that had answered none of their last
// hundreds of queries. Strategy 3 then ranked them beside the live one, two of
// every three duplicated copies went to them, and four parallel downloads got
// 30-60 KiB/s where one resolver alone carries 120-130. The pool's auto-disable
// cannot help there: it never takes the active set below four.
const (
	// silentMinSends unanswered sends in a row, over at least
	// silentMinWait (or silentRTTFactor of the resolver's average round
	// trip, if longer), make a resolver silent.
	silentMinSends  = 8
	silentMinWait   = 2 * time.Second
	silentRTTFactor = 4
	// silentProbeEvery is how often a silent resolver still gets one copy,
	// so an answer brings it back.
	silentProbeEvery = time.Second
)

type resolverSilence struct {
	unanswered      atomic.Uint32
	unansweredSince atomic.Int64 // UnixNano of the first unanswered send
	lastProbe       atomic.Int64 // UnixNano
}

func (s *resolverSilence) noteSend(at time.Time) {
	if s.unanswered.Add(1) == 1 {
		s.unansweredSince.Store(at.UnixNano())
	}
}

func (s *resolverSilence) noteAnswer() {
	s.unanswered.Store(0)
}

func (stats *connectionStats) silentAt(now time.Time) bool {
	if stats == nil || stats.silence.unanswered.Load() < silentMinSends {
		return false
	}
	wait := silentMinWait
	if count := stats.rttCount.Load(); count > 0 {
		avg := time.Duration(stats.rttMicrosSum.Load()/count) * time.Microsecond
		if avg*silentRTTFactor > wait {
			wait = avg * silentRTTFactor
		}
	}
	since := stats.silence.unansweredSince.Load()
	return since != 0 && now.Sub(time.Unix(0, since)) >= wait
}

// takeProbe reports whether a silent resolver is due its probe copy.
func (stats *connectionStats) takeProbe(now time.Time) bool {
	last := stats.silence.lastProbe.Load()
	if last != 0 && now.Sub(time.Unix(0, last)) < silentProbeEvery {
		return false
	}
	return stats.silence.lastProbe.CompareAndSwap(last, now.UnixNano())
}

// answeringResolvers is active without its silent resolvers, and the silent
// ones that are due a probe copy. When every resolver is silent - the network
// is down, not the resolvers - active is returned unchanged.
func (b *Balancer) answeringResolvers(active []Connection, now time.Time) (answering []Connection, probes []Connection) {
	var scratch [16]bool
	silent := scratch[:0]
	silentCount := 0
	for _, conn := range active {
		isSilent := b.statsForKey(conn.Key).silentAt(now)
		silent = append(silent, isSilent)
		if isSilent {
			silentCount++
		}
	}
	if silentCount == 0 || silentCount == len(active) {
		return active, nil
	}
	answering = make([]Connection, 0, len(active)-silentCount)
	for i, conn := range active {
		if !silent[i] {
			answering = append(answering, conn)
		} else if b.statsForKey(conn.Key).takeProbe(now) {
			probes = append(probes, conn)
		}
	}
	return answering, probes
}
