package server_test

// A stress challenge for the MDNS client: the real client and the real node,
// with every resolver simulated by a relay on its own loopback address that
// adds delay, jitter and loss, or goes silent. Each scenario starts a fresh
// node and client and prints one RESULT line.
//
// Run with: MDNS_CHALLENGE=1 go test ./server -run TestChallenge -v -timeout 60m
// MDNS_CHALLENGE_ONLY=name1,name2 runs only those scenarios.

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// challengeProfile is what the Android app writes (mdns_service.dart): the
// default balancing (3), duplication 3, racing 3, setup duplication 6, and
// the MTU scan settings for a short or a long resolver list.
const challengeProfile = `PROTOCOL_TYPE = "SOCKS5"
DOMAINS = [%q]
DATA_ENCRYPTION_METHOD = 2
ENCRYPTION_KEY = %q
UUID = %q
NODE_SECRET = %q
SESSION_V2 = "auto"
LISTEN_IP = "127.0.0.1"
LISTEN_PORT = %d
LOCAL_DNS_ENABLED = false
LOCAL_DNS_CACHE_PERSIST_TO_FILE = false
RESOLVER_BALANCING_STRATEGY = 3
PACKET_DUPLICATION_COUNT = 3
SETUP_PACKET_DUPLICATION_COUNT = 6
SESSION_INIT_RACING_COUNT = 3
MAX_UPLOAD_MTU = 150
MAX_DOWNLOAD_MTU = 512
MAX_PACKETS_PER_BATCH = 32
RX_TX_WORKERS = 24
AUTO_REMOVE_LOW_MTU_SERVERS = true
RECHECK_INACTIVE_SERVERS_ENABLED = true
AUTO_DISABLE_TIMEOUT_SERVERS = true
LOG_LEVEL = "ERROR"
%s
`

const (
	shortListScan = "MTU_TEST_TIMEOUT = 2.0\nMTU_TEST_RETRIES = 3\nMTU_TEST_PARALLELISM = 16"
	longListScan  = "MTU_TEST_TIMEOUT = 1.5\nMTU_TEST_RETRIES = 2\nMTU_TEST_PARALLELISM = 48"
)

type challengeRelay struct {
	path    perfPath
	silent  bool // never answers (a dead or blocked resolver)
	killMid bool // goes silent in the middle of the failover download
}

type challengeScenario struct {
	name     string
	relays   []challengeRelay
	scan     string
	failover bool
}

func many(n int, r challengeRelay) []challengeRelay {
	out := make([]challengeRelay, n)
	for i := range out {
		out[i] = r
	}
	return out
}

func path(delay, jitter time.Duration, loss float64) perfPath {
	return perfPath{delay: delay, jitter: jitter, loss: loss}
}

var challengeScenarios = []challengeScenario{
	{name: "clean", scan: shortListScan,
		relays: many(6, challengeRelay{path: path(40*time.Millisecond, 10*time.Millisecond, 0)})},
	{name: "typical", scan: shortListScan,
		relays: many(6, challengeRelay{path: path(80*time.Millisecond, 40*time.Millisecond, 0.05)})},
	{name: "heavyloss", scan: shortListScan,
		relays: many(6, challengeRelay{path: path(70*time.Millisecond, 30*time.Millisecond, 0.20)})},
	{name: "mixed", scan: shortListScan,
		relays: append(append(append(
			many(3, challengeRelay{path: path(50*time.Millisecond, 10*time.Millisecond, 0.01)}),
			many(3, challengeRelay{path: path(60*time.Millisecond, 20*time.Millisecond, 0.35)})...),
			many(2, challengeRelay{path: path(1200*time.Millisecond, 200*time.Millisecond, 0)})...),
			many(4, challengeRelay{silent: true})...)},
	{name: "throttled", scan: shortListScan,
		relays: many(4, challengeRelay{path: path(1700*time.Millisecond, 100*time.Millisecond, 0.02)})},
	{name: "biglist", scan: longListScan,
		relays: append(
			many(6, challengeRelay{path: path(60*time.Millisecond, 20*time.Millisecond, 0.02)}),
			many(114, challengeRelay{silent: true})...)},
	// single is failover's survivor alone: what one resolver carries.
	{name: "single", scan: shortListScan,
		relays: many(1, challengeRelay{path: path(60*time.Millisecond, 20*time.Millisecond, 0.02)})},
	{name: "failover", scan: shortListScan, failover: true,
		relays: append(
			many(1, challengeRelay{path: path(60*time.Millisecond, 20*time.Millisecond, 0.02)}),
			many(3, challengeRelay{path: path(60*time.Millisecond, 20*time.Millisecond, 0.02), killMid: true})...)},
}

// startChallengeRelay is startLossyRelay on its own loopback address: the
// client counts resolvers by IP, so relays sharing 127.0.0.1 are one resolver.
func startChallengeRelay(t *testing.T, node *net.UDPAddr, ip net.IP, p perfPath) *net.UDPAddr {
	t.Helper()
	front, err := net.ListenUDP("udp", &net.UDPAddr{IP: ip})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = front.Close() })
	var rngMu sync.Mutex
	rng := rand.New(rand.NewPCG(p.seed, 7))
	later := func(b []byte, send func([]byte)) {
		rngMu.Lock()
		drop := rng.Float64() < p.loss
		var j time.Duration
		if p.jitter > 0 {
			j = time.Duration(rng.Int64N(int64(p.jitter)))
		}
		rngMu.Unlock()
		if drop || (p.blackout != nil && p.blackout.Load()) {
			return
		}
		cp := append([]byte(nil), b...)
		time.AfterFunc(p.delay+j, func() { send(cp) })
	}
	var mu sync.Mutex
	back := map[string]*net.UDPConn{}
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := front.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if p.counts != nil {
				p.counts.upPackets.Add(1)
				p.counts.upBytes.Add(uint64(n))
			}
			if p.blackout != nil && p.blackout.Load() {
				continue
			}
			mu.Lock()
			conn := back[from.String()]
			if conn == nil {
				conn, err = net.DialUDP("udp", nil, node)
				if err != nil {
					mu.Unlock()
					continue
				}
				back[from.String()] = conn
				go func(conn *net.UDPConn, client *net.UDPAddr) {
					rb := make([]byte, 65535)
					for {
						m, err := conn.Read(rb)
						if err != nil {
							return
						}
						if p.counts != nil {
							p.counts.downPackets.Add(1)
							p.counts.downBytes.Add(uint64(m))
						}
						later(rb[:m], func(b []byte) { _, _ = front.WriteToUDP(b, client) })
					}
				}(conn, from)
			}
			mu.Unlock()
			later(buf[:n], func(b []byte) { _, _ = conn.Write(b) })
		}
	}()
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range back {
			_ = c.Close()
		}
	})
	return front.LocalAddr().(*net.UDPAddr)
}

// echoOnce opens a tunnelled connection and waits for one echoed line.
func echoOnce(port int, timeout time.Duration) (time.Duration, error) {
	start := time.Now()
	c, br, err := socksDial(port, "ECHO\nhello\n", timeout)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	if _, err := br.ReadString('\n'); err != nil {
		return 0, err
	}
	return time.Since(start), nil
}

// download reads up to n bytes within limit. It returns the bytes that
// arrived, the time until all n had arrived (or until it gave up), and how
// long the close then took to arrive (tail; -1 if it never did).
func download(port, n int, limit time.Duration, during func(time.Duration)) (int64, time.Duration, time.Duration, error) {
	start := time.Now()
	c, br, err := socksDial(port, fmt.Sprintf("GET %d\n", n), limit)
	if err != nil {
		return 0, 0, -1, err
	}
	defer c.Close()
	var got int64
	var full time.Duration
	if during != nil {
		go during(limit)
	}
	buf := make([]byte, 32*1024)
	for {
		k, rerr := br.Read(buf)
		got += int64(k)
		if full == 0 && got >= int64(n) {
			full = time.Since(start)
		}
		if rerr != nil {
			if full == 0 {
				if rerr == io.EOF {
					rerr = fmt.Errorf("closed early")
				}
				return got, time.Since(start), -1, rerr
			}
			if rerr == io.EOF {
				return got, full, time.Since(start) - full, nil
			}
			return got, full, -1, nil
		}
	}
}

func kib(n int64, d time.Duration) float64 {
	if d <= 0 {
		return 0
	}
	return float64(n) / 1024 / d.Seconds()
}

// challengeSeedOffset (MDNS_CHALLENGE_SEED) changes every relay's loss and
// jitter pattern, to tell a behaviour from one unlucky pattern.
func challengeSeedOffset() uint64 {
	n, _ := strconv.ParseUint(os.Getenv("MDNS_CHALLENGE_SEED"), 10, 32)
	return n
}

func runChallenge(t *testing.T, idx int, sc challengeScenario) string {
	app := startPerfApp(t)
	node := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: startPerfNode(t, app)}
	counts := &perfPathCounts{}
	var relays []*net.UDPAddr
	var killers []*atomic.Bool
	for i, r := range sc.relays {
		p := r.path
		p.seed = uint64(idx*1000+i+1) + challengeSeedOffset()*100000
		p.counts = counts
		p.blackout = &atomic.Bool{}
		if r.silent {
			p.blackout.Store(true)
		}
		if r.killMid {
			killers = append(killers, p.blackout)
		}
		ip := net.IPv4(127, 1, byte(idx), byte(10+i))
		relays = append(relays, startChallengeRelay(t, node, ip, p))
	}

	started := time.Now()
	profile := challengeProfile
	if lvl := os.Getenv("MDNS_CHALLENGE_LOG"); lvl != "" {
		profile = strings.Replace(profile, `LOG_LEVEL = "ERROR"`, `LOG_LEVEL = "`+lvl+`"`, 1)
	}
	extra := sc.scan
	// MDNS_CHALLENGE_EXTRA lines replace the profile's line for the same key,
	// or are added when the profile has none.
	for _, line := range strings.Split(os.Getenv("MDNS_CHALLENGE_EXTRA"), "\n") {
		key, _, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		replaced := false
		lines := strings.Split(profile, "\n")
		for i, l := range lines {
			if k, _, ok := strings.Cut(l, "="); ok && strings.TrimSpace(k) == key {
				lines[i], replaced = line, true
			}
		}
		profile = strings.Join(lines, "\n")
		if !replaced {
			extra += "\n" + line
		}
	}
	port := startPerfClientProfile(t, relays, profile, extra)
	var ready time.Duration
	readyErr := fmt.Errorf("not ready")
	for time.Since(started) < 150*time.Second {
		if _, err := echoOnce(port, 15*time.Second); err == nil {
			ready, readyErr = time.Since(started), nil
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if readyErr != nil {
		return fmt.Sprintf("RESULT %-10s ready=FAIL", sc.name)
	}
	upAtReady := counts.upPackets.Load()

	var connect perfStats
	connectFail := 0
	for i := 0; i < 6; i++ {
		if d, err := echoOnce(port, 20*time.Second); err == nil {
			connect = append(connect, d)
		} else {
			connectFail++
		}
		time.Sleep(400 * time.Millisecond)
	}

	var chat perfStats
	chatFail := 0
	if c, br, err := socksDial(port, "ECHO\n", 30*time.Second); err == nil {
		for i := 0; i < 10; i++ {
			_ = c.SetDeadline(time.Now().Add(20 * time.Second))
			s := time.Now()
			if _, err := io.WriteString(c, "message\n"); err != nil {
				chatFail++
				break
			}
			if _, err := br.ReadString('\n'); err != nil {
				chatFail++
				break
			}
			chat = append(chat, time.Since(s))
			time.Sleep(600 * time.Millisecond)
		}
		c.Close()
	} else {
		chatFail = 10
	}

	const bulk = 256 * 1024
	upBefore := counts.upPackets.Load()
	var during func(time.Duration)
	if sc.failover {
		during = func(time.Duration) {
			time.Sleep(1500 * time.Millisecond)
			for _, k := range killers {
				k.Store(true)
			}
			if os.Getenv("MDNS_CHALLENGE_LOG") != "" {
				fmt.Printf("%s challenge: %d resolvers went silent\n", time.Now().Format("2006/01/02 15:04:05.000"), len(killers))
			}
		}
	}
	limit := 120 * time.Second
	got, took, tail, derr := download(port, bulk, limit, during)
	upDuring := counts.upPackets.Load() - upBefore
	dl := fmt.Sprintf("%6.1fKiB/s", kib(got, took))
	if got < bulk {
		dl = fmt.Sprintf("PARTIAL %dKiB/%v", got/1024, derr)
	}
	tailNote := ""
	if tail < 0 && got >= bulk {
		tailNote = " CLOSE_LOST"
	} else if tail > time.Second {
		tailNote = fmt.Sprintf(" close_late=%v", tail.Round(100*time.Millisecond))
	}
	queriesPerKiB := 0.0
	if got > 0 {
		queriesPerKiB = float64(upDuring) / (float64(got) / 1024)
	}

	// After the failover the tunnel must still answer.
	after := ""
	if sc.failover {
		if d, err := echoOnce(port, 30*time.Second); err == nil {
			after = fmt.Sprintf(" after_kill_echo=%dms", d.Milliseconds())
		} else {
			after = " after_kill_echo=FAIL"
		}
	}

	const each, parallel = 64 * 1024, 4
	pstart := time.Now()
	var pwg sync.WaitGroup
	var pgot atomic.Int64
	pfail := atomic.Int32{}
	ptail := atomic.Int32{}
	for i := 0; i < parallel; i++ {
		pwg.Add(1)
		go func() {
			defer pwg.Done()
			n, _, tail, err := download(port, each, 90*time.Second, nil)
			pgot.Add(n)
			if err != nil || n < each {
				pfail.Add(1)
			} else if tail < 0 || tail > time.Second {
				ptail.Add(1)
			}
		}()
	}
	pwg.Wait()
	ptook := time.Since(pstart)

	// MDNS_CHALLENGE_HOLD=<seconds> keeps the client running afterwards, to
	// watch the background recheck in the MDNS_CHALLENGE_LOG=INFO output.
	if hold, err := time.ParseDuration(os.Getenv("MDNS_CHALLENGE_HOLD") + "s"); err == nil && hold > 0 {
		time.Sleep(hold)
	}

	return fmt.Sprintf("RESULT %-10s ready=%5dms connect[%s fail=%d] chat[%s fail=%d] download=%s took=%v%s q/KiB=%.1f parallel=%.1fKiB/s pfail=%d ptail=%d startup_queries=%d%s",
		sc.name, ready.Milliseconds(), connect, connectFail, chat, chatFail, dl, took.Round(100*time.Millisecond), tailNote,
		queriesPerKiB, kib(pgot.Load(), ptook), pfail.Load(), ptail.Load(), upAtReady, after)
}

func TestChallenge(t *testing.T) {
	if os.Getenv("MDNS_CHALLENGE") == "" {
		t.Skip("set MDNS_CHALLENGE=1 to run the stress challenge")
	}
	only := map[string]bool{}
	for _, n := range strings.Split(os.Getenv("MDNS_CHALLENGE_ONLY"), ",") {
		if n != "" {
			only[n] = true
		}
	}
	var results []string
	for i, sc := range challengeScenarios {
		if len(only) > 0 && !only[sc.name] {
			continue
		}
		t.Run(sc.name, func(t *testing.T) {
			line := runChallenge(t, i+1, sc)
			t.Log(line)
			results = append(results, line)
		})
	}
	for _, r := range results {
		fmt.Println(r)
	}
}
