package udpserver

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// Per-user speed limiting and online-address tracking.
//
// Both exist because a node running this core was invisible to the panel's
// limits: every other protocol in the fleet enforces a speed limit and counts a
// user's devices, and an mdns node enforced neither. A subscriber moved to mdns
// therefore got unmetered speed and unlimited devices, which is not a policy
// anyone chose - it is just the half that was never wired.
//
// Kept dependency-free on purpose: this module builds on the standard library
// plus three codecs, and a token bucket is twenty lines.

// tokenBucket paces a byte stream to a steady rate, allowing a burst of up to
// one second's worth so an idle user is not punished for arriving.
//
// Deliberately NOT a leaky bucket over a timer: a DNS tunnel already moves data
// in query/response bursts, and pacing every packet through a ticker would add
// latency to traffic that is latency-sensitive by construction. Charging tokens
// and only sleeping when the balance goes negative leaves normal use untouched.
type tokenBucket struct {
	mu       sync.Mutex
	rate     float64 // bytes per second; <= 0 means unlimited
	capacity float64
	tokens   float64
	last     time.Time
}

func newTokenBucket(bytesPerSecond int64) *tokenBucket {
	if bytesPerSecond <= 0 {
		return nil
	}
	r := float64(bytesPerSecond)
	return &tokenBucket{
		rate:     r,
		capacity: r,
		tokens:   r,
		last:     time.Now(),
	}
}

// wait charges bytes already transferred and paces the next I/O.
func (b *tokenBucket) wait(ctx context.Context, n int) error {
	if b == nil || n <= 0 {
		return nil
	}
	b.mu.Lock()
	if b.rate <= 0 {
		b.mu.Unlock()
		return nil
	}
	now := time.Now()
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens += elapsed * b.rate
		if b.tokens > b.capacity {
			b.tokens = b.capacity
		}
		b.last = now
	}
	b.tokens -= float64(n)
	var sleep time.Duration
	if b.tokens < 0 {
		sleep = time.Duration(-b.tokens / b.rate * float64(time.Second))
	}
	b.mu.Unlock()

	// Slept outside the lock so one throttled user cannot stall the others.
	if sleep <= 0 {
		return nil
	}
	timer := time.NewTimer(sleep)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// onlineAddrs remembers which source addresses a user has been seen from - when
// each was last seen and how much it has carried - so the panel can count
// devices and tell a real one from an artefact.
//
// The byte count is the part that keeps this honest. A carrier that hands a
// phone a different egress address per query makes one device look like dozens,
// and a device limit then locks the customer out of the service they paid for -
// this is not hypothetical, it was measured at 22 "devices" for a single phone.
// Recording traffic per address lets the caller drop the addresses that carried
// almost nothing and keep the one or two doing real work.
//
// Bounded and self-pruning: entries older than the TTL are dropped on every
// read, and the map is capped - past the cap the address that has carried the
// least is evicted, so a pathological client costs memory once, not forever,
// and evicting never throws away the device that is actually in use.
type onlineAddrs struct {
	mu   sync.Mutex
	seen map[string]*addrUse
	snap atomic.Pointer[onlineAddrSnap]
}

type onlineAddrSnap struct {
	byIP   map[string]*addrUse
	byAddr map[netip.Addr]*addrUse
}

type addrUse struct {
	lastNs  atomic.Int64 // UnixNano
	bytes   atomic.Int64
	evicted atomic.Bool
}

const (
	onlineAddrTTL = 2 * time.Minute
	onlineAddrCap = 64
)

func (o *onlineAddrs) publishSnapLocked() {
	if len(o.seen) == 0 {
		o.snap.Store(nil)
		return
	}
	byIP := make(map[string]*addrUse, len(o.seen))
	byAddr := make(map[netip.Addr]*addrUse, len(o.seen))
	for ip, use := range o.seen {
		byIP[ip] = use
		if addr, err := netip.ParseAddr(ip); err == nil {
			byAddr[addr.Unmap().WithZone("")] = use
		}
	}
	o.snap.Store(&onlineAddrSnap{byIP: byIP, byAddr: byAddr})
}

// note records a sighting of ip carrying n bytes. n may be zero for a sighting
// with no payload of its own (a handshake).
func (o *onlineAddrs) note(ip string, now time.Time, n int64) {
	_ = o.noteAndPin(ip, now, n)
}

func (o *onlineAddrs) noteAndPin(ip string, now time.Time, n int64) *addrUse {
	if o == nil || ip == "" {
		return nil
	}
	nowNs := now.UnixNano()
	if s := o.snap.Load(); s != nil {
		if use := s.byIP[ip]; use != nil && !use.evicted.Load() {
			use.lastNs.Store(nowNs)
			use.bytes.Add(n)
			return use
		}
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.seen == nil {
		o.seen = make(map[string]*addrUse, 4)
	}
	if use, known := o.seen[ip]; known {
		use.lastNs.Store(nowNs)
		use.bytes.Add(n)
		return use
	}
	if len(o.seen) >= onlineAddrCap {
		// Evict the least-used address rather than the oldest: under per-query
		// address rotation the oldest entry can easily be the one real device,
		// simply because it has been there longest.
		var victim string
		var victimUse *addrUse
		var least int64
		for k, u := range o.seen {
			b := u.bytes.Load()
			if victim == "" || b < least {
				victim, victimUse, least = k, u, b
			}
		}
		if victimUse != nil {
			victimUse.evicted.Store(true)
		}
		delete(o.seen, victim)
	}
	use := &addrUse{}
	use.lastNs.Store(nowNs)
	use.bytes.Store(n)
	o.seen[ip] = use
	o.publishSnapLocked()
	return use
}

func (o *onlineAddrs) noteClientAddr(from clientAddr, now time.Time, n int64) {
	if o == nil {
		return
	}
	if from.text == "" && from.addr.IsValid() {
		norm := from.addr.Unmap().WithZone("")
		if s := o.snap.Load(); s != nil {
			if use := s.byAddr[norm]; use != nil && !use.evicted.Load() {
				use.lastNs.Store(now.UnixNano())
				use.bytes.Add(n)
				return
			}
		}
	}
	o.note(from.String(), now, n)
}

// has reports whether ip is already a live address for this user.
func (o *onlineAddrs) has(ip string, now time.Time) bool {
	if o == nil || ip == "" {
		return false
	}
	nowNs := now.UnixNano()
	if s := o.snap.Load(); s != nil {
		use, ok := s.byIP[ip]
		return ok && !use.evicted.Load() && nowNs-use.lastNs.Load() <= int64(onlineAddrTTL)
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	use, ok := o.seen[ip]
	return ok && nowNs-use.lastNs.Load() <= int64(onlineAddrTTL)
}

// list returns the addresses seen within the TTL, pruning the rest.
func (o *onlineAddrs) list(now time.Time) []string {
	if o == nil {
		return nil
	}
	nowNs := now.UnixNano()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(o.seen))
	changed := false
	for ip, use := range o.seen {
		if nowNs-use.lastNs.Load() > int64(onlineAddrTTL) {
			use.evicted.Store(true)
			delete(o.seen, ip)
			changed = true
			continue
		}
		out = append(out, ip)
	}
	if changed {
		o.publishSnapLocked()
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// traffic returns bytes carried per live address, clearing the counters when
// reset is true so each report covers one interval - the same contract the
// per-user counters use, and what the caller's threshold assumes.
func (o *onlineAddrs) traffic(now time.Time, reset bool) map[string]int64 {
	if o == nil {
		return nil
	}
	nowNs := now.UnixNano()
	o.mu.Lock()
	defer o.mu.Unlock()
	if len(o.seen) == 0 {
		return nil
	}
	out := make(map[string]int64, len(o.seen))
	changed := false
	for ip, use := range o.seen {
		if nowNs-use.lastNs.Load() > int64(onlineAddrTTL) {
			use.evicted.Store(true)
			delete(o.seen, ip)
			changed = true
			continue
		}
		if reset {
			out[ip] = use.bytes.Swap(0)
		} else {
			out[ip] = use.bytes.Load()
		}
	}
	if changed {
		o.publishSnapLocked()
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
