package scan

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---- a server whose answers to the probe can be scripted ----

// front stands in front of a real TLS server and answers the scanner's probes
// the way a server with some other configuration, or a lossy path, would. A
// probe it has no rule for, and every ordinary handshake, goes to the real
// server behind it.
type front struct {
	ln    net.Listener
	conns chan net.Conn
	done  chan struct{}

	// rule decides what happens to the nth probe (from 0) for a group:
	//
	//	"accept"  a HelloRetryRequest naming the group
	//	"alert"   a handshake_failure alert
	//	"drop"    the connection is closed without a word
	//	"hang"    no answer, ever
	//	""        the probe is passed to the real server
	rule func(group uint16, nth int) string

	// browser decides what happens to the nth browser's hello, the one that
	// carries a hybrid and a classical key share together:
	//
	//	"hybrid"  a ServerHello that takes the hybrid share
	//	"drop"    the connection is closed without a word
	//	""        the hello is passed to the real server, which takes x25519
	browser func(nth int) string

	mu       sync.Mutex
	seen     map[uint16]int
	browsers int
	held     []net.Conn
}

func (f *front) Accept() (net.Conn, error) {
	select {
	case c := <-f.conns:
		return c, nil
	case <-f.done:
		return nil, net.ErrClosed
	}
}

func (f *front) Addr() net.Addr { return f.ln.Addr() }

func (f *front) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	select {
	case <-f.done:
		return nil
	default:
	}
	close(f.done)
	for _, c := range f.held {
		c.Close()
	}
	return f.ln.Close()
}

// probes reports how many probes for a group have arrived.
func (f *front) probes(group uint16) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seen[group]
}

// browserHellos reports how many browser's hellos have arrived.
func (f *front) browserHellos() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.browsers
}

func (f *front) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, v := range f.seen {
		n += v
	}
	return n
}

func (f *front) loop() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *front) handle(c net.Conn) {
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		c.Close()
		return
	}
	body := make([]byte, int(binary.BigEndian.Uint16(hdr[3:])))
	if _, err := io.ReadFull(c, body); err != nil {
		c.Close()
		return
	}
	c.SetReadDeadline(time.Time{})
	rec := append(hdr[:], body...)

	action := ""
	group, isProbe := probeHello(rec)
	if isProbe {
		f.mu.Lock()
		n := f.seen[group]
		f.seen[group] = n + 1
		f.mu.Unlock()
		if f.rule != nil {
			action = f.rule(group, n)
		}
	} else if isBrowserHello(rec) {
		f.mu.Lock()
		n := f.browsers
		f.browsers = n + 1
		f.mu.Unlock()
		if f.browser != nil {
			action = f.browser(n)
		}
	}

	switch action {
	case "hybrid":
		c.Write(serverHelloTaking(mlkem768, 1120))
		c.Close()
	case "accept":
		c.Write(helloRetry(group))
		c.Close()
	case "alert":
		c.Write([]byte{recAlert, 0x03, 0x03, 0x00, 0x02, 0x02, 40})
		c.Close()
	case "drop":
		c.Close()
	case "hang":
		f.mu.Lock()
		select {
		case <-f.done:
			c.Close()
		default:
			f.held = append(f.held, c)
		}
		f.mu.Unlock()
	default:
		select {
		case f.conns <- &replayed{Conn: c, r: io.MultiReader(bytes.NewReader(rec), c)}:
		case <-f.done:
			c.Close()
		}
	}
}

// replayed is a connection whose first record has already been read once.
type replayed struct {
	net.Conn
	r io.Reader
}

func (c *replayed) Read(p []byte) (int, error) { return c.r.Read(p) }

// helloOffer reads what a ClientHello record offers: its groups in order and
// its key shares, as group and length. It is written against the wire format
// rather than the builder. ok is false for anything that is not a ClientHello.
func helloOffer(rec []byte) (offered []uint16, shares [][2]int, ok bool) {
	if len(rec) < 9 || rec[0] != recHandshake || rec[5] != 0x01 {
		return nil, nil, false
	}
	r := reader(rec[9:])
	if _, ok := r.take(2 + 32); !ok { // legacy_version, random
		return nil, nil, false
	}
	for _, n := range []int{1, 2, 1} { // session id, cipher suites, compression
		if _, ok := r.vector(n); !ok {
			return nil, nil, false
		}
	}
	exts, ok := r.vector(2)
	if !ok {
		return nil, nil, false
	}
	sawShares := false
	er := reader(exts)
	for {
		typ, ok := er.u16()
		if !ok {
			break
		}
		body, ok := er.vector(2)
		if !ok {
			break
		}
		br := reader(body)
		switch typ {
		case extSupportedGroups:
			g, _ := br.vector(2)
			for i := 0; i+1 < len(g); i += 2 {
				offered = append(offered, binary.BigEndian.Uint16(g[i:]))
			}
		case extKeyShare:
			ks, ok := br.vector(2)
			if !ok {
				continue
			}
			sawShares = true
			kr := reader(ks)
			for {
				g, ok := kr.u16()
				if !ok {
					break
				}
				key, ok := kr.vector(2)
				if !ok {
					break
				}
				shares = append(shares, [2]int{int(g), len(key)})
			}
		}
	}
	return offered, shares, sawShares
}

// probeHello reports whether a record is one of the scanner's probes, a
// ClientHello offering a single group and no key share, and for which group.
func probeHello(rec []byte) (uint16, bool) {
	offered, shares, ok := helloOffer(rec)
	if !ok || len(offered) != 1 || len(shares) != 0 {
		return 0, false
	}
	return offered[0], true
}

// isBrowserHello reports whether a record is the scanner's browser's hello:
// the hybrid group and x25519 on offer, each with a key share. The ordinary
// handshakes the scanner also makes have to go through to the real server.
func isBrowserHello(rec []byte) bool {
	offered, shares, ok := helloOffer(rec)
	if !ok || len(offered) != 4 || len(shares) != 2 {
		return false // crypto/tls's own hello, for one, lists five groups
	}
	return offered[0] == mlkem768 && offered[1] == 0x001D &&
		shares[0] == [2]int{mlkem768, 1216} && shares[1] == [2]int{0x001D, 32}
}

// serverHelloTaking is the record with which a server picks a group and sends
// its own key share for it. The share is filler: the scanner reads the group
// and hangs up.
func serverHelloTaking(group uint16, shareLen int) []byte {
	share := &buf{}
	share.u16(group)
	share.section(2, func() { share.zeros(shareLen) })
	exts := append(
		extension(extSupportedVersions, u16bytes(0x0304)),
		extension(extKeyShare, share.b)...,
	)
	var random [32]byte
	random[0] = 1
	hs := &buf{}
	hs.u8(hsServerHello)
	hs.section(3, func() { hs.raw(serverHello(random, exts)) })

	rec := &buf{}
	rec.u8(recHandshake)
	rec.u16(0x0303)
	rec.section(2, func() { rec.raw(hs.b) })
	return rec.b
}

// helloRetry is the record with which a server says "I can do this group; send
// me a key share for it".
func helloRetry(group uint16) []byte {
	exts := append(
		extension(extSupportedVersions, u16bytes(0x0304)),
		extension(extKeyShare, u16bytes(group))...,
	)
	hs := &buf{}
	hs.u8(hsServerHello)
	hs.section(3, func() { hs.raw(serverHello(hrrRandom, exts)) })

	rec := &buf{}
	rec.u8(recHandshake)
	rec.u16(0x0303)
	rec.section(2, func() { rec.raw(hs.b) })
	return rec.b
}

const mlkem768 = 0x11EC

func isHybridID(g uint16) bool {
	return g == 0x11EC || g == 0x11EB || g == 0x11ED || g == 0x6399
}

// dropsWhatItDoesNotKnow is a server that closes the connection on a hello
// whose only group it has never heard of, instead of sending an alert.
func dropsWhatItDoesNotKnow(g uint16, nth int) string {
	if isHybridID(g) {
		return "drop"
	}
	return ""
}

func acceptsTheHybrid(g uint16, nth int) string {
	if g == mlkem768 {
		return "accept"
	}
	return ""
}

func takesTheHybridShare(nth int) string { return "hybrid" }

// probedServer starts an HTTPS site for name on a loopback port and returns
// its front and port. The server behind the front is a real one restricted to
// classical groups, so a probe that is passed through gets what a server
// without hybrid support sends: an alert for a hybrid group, a
// HelloRetryRequest for a classical one. The restriction is explicit so that
// this holds whatever the toolchain's own defaults are.
func probedServer(t *testing.T, name string, maxVersion uint16, rule func(uint16, int) string) (*front, string) {
	t.Helper()
	return probedServerOn(t, "127.0.0.1:0", name, maxVersion, rule)
}

// probedServerOn is probedServer on a particular loopback address, for tests
// in which one name has two. Where the platform does not route the address,
// the test is skipped.
func probedServerOn(t *testing.T, addr, name string, maxVersion uint16, rule func(uint16, int) string) (*front, string) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s on this platform: %v", addr, err)
	}
	f := &front{
		ln: ln, conns: make(chan net.Conn), done: make(chan struct{}),
		rule: rule, seen: map[uint16]int{},
	}
	go f.loop()

	srv := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	srv.Listener.Close()
	srv.Listener = f
	srv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{certFor(t, name)},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
		MaxVersion:       maxVersion,
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)

	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return f, port
}

func scannerFor(name string, timeout time.Duration) *Scanner {
	return &Scanner{Timeout: timeout, DNS: &stubDNS{
		answers: map[string]DNSAnswer{name: {Addrs: []string{"127.0.0.1"}}},
	}}
}

// ---- the fake itself ----

// The fake decides what every test below concludes, so it is checked against
// the real probe first.
func TestTheScriptedServerAnswersAsScripted(t *testing.T) {
	f, port := probedServer(t, "site.example", 0, func(g uint16, nth int) string {
		switch g {
		case mlkem768:
			return "accept"
		case 0x11EB:
			return "drop"
		case 0x11ED:
			return "alert"
		}
		return ""
	})
	addr := net.JoinHostPort("127.0.0.1", port)

	for _, c := range []struct {
		group                 uint16
		supported, definitive bool
	}{
		{mlkem768, true, true}, // scripted HelloRetryRequest
		{0x11EB, false, false}, // closed without a word
		{0x11ED, false, true},  // scripted alert
		{0x6399, false, true},  // the real server's own alert
		{0x001D, true, true},   // the real server's own HelloRetryRequest
		{0x0018, false, true},  // a classical group the real server was not given
	} {
		res := probeGroup(addr, "site.example", c.group, 3*time.Second)
		if res.Supported != c.supported || res.Definitive != c.definitive {
			t.Errorf("group 0x%04x: supported %v, definitive %v (%s); want %v, %v",
				c.group, res.Supported, res.Definitive, res.Note, c.supported, c.definitive)
		}
	}
	if f.probes(mlkem768) != 1 || f.total() != 6 {
		t.Errorf("the front counted %d probes, %d for ML-KEM; want 6 and 1", f.total(), f.probes(mlkem768))
	}

	// An ordinary handshake is not a probe and goes straight through.
	hs, err := FetchChain(addr, "site.example", 3*time.Second)
	if err != nil || !hs.TLS13 || !hs.NameOK {
		t.Errorf("ordinary handshake through the front: %+v, %v", hs, err)
	}
	if f.total() != 6 {
		t.Error("an ordinary handshake was counted as a probe")
	}
}

// ---- what a verdict rests on ----

// The rule this file enforces. Every case that ends without a hybrid group
// must say what the negative rests on, and a server that told the probe
// nothing must not be recorded as a negative at all.
func TestANegativeHasToBeEarned(t *testing.T) {
	cases := []struct {
		name       string
		maxVersion uint16
		rule       func(group uint16, nth int) string
		browser    func(nth int) string

		pq    bool
		basis string
		err   string

		// asked is how many probes for X25519MLKEM768 the verdict should have
		// taken; 0 means not checked.
		asked int
	}{
		{
			name: "a hybrid group is accepted",
			rule: func(g uint16, nth int) string {
				if g == mlkem768 {
					return "accept"
				}
				return ""
			},
			pq: true, basis: BasisAccepted, asked: 1,
		},
		{
			name:  "every hybrid group is refused, and the control is accepted",
			rule:  nil,
			basis: BasisRefused, asked: 1,
		},
		{
			name:       "nothing newer than TLS 1.2",
			maxVersion: tls.VersionTLS12,
			basis:      BasisTLS12,
		},
		{
			// A lossy moment, not a property of the server. The earlier version
			// recorded this as "no hybrid group".
			name: "the first probe for the group it offers is lost",
			rule: func(g uint16, nth int) string {
				switch {
				case g != mlkem768:
					return ""
				case nth < 1:
					return "drop"
				}
				return "accept"
			},
			pq: true, basis: BasisAccepted, asked: 2,
		},
		{
			name: "the first two probes for the group it offers are lost",
			rule: func(g uint16, nth int) string {
				switch {
				case g != mlkem768:
					return ""
				case nth < 2:
					return "drop"
				}
				return "accept"
			},
			pq: true, basis: BasisAccepted, asked: 3,
		},
		{
			// Several machines behind one name, most of which drop the probe.
			// Asked once, the host looks silent. Asked again, it says no.
			name: "the server answers for the group only now and then",
			rule: func(g uint16, nth int) string {
				switch {
				case g != mlkem768:
					return ""
				case nth < 4:
					return "drop"
				}
				return "alert"
			},
			basis: BasisRefused, asked: 5,
		},
		{
			// Silence is not an answer. A browser's hello, which has a group
			// this server knows next to the one it does not, gets one.
			name:  "every hello with only a group the server does not know is dropped",
			rule:  dropsWhatItDoesNotKnow,
			basis: BasisPassedOver, asked: 5,
		},
		{
			// The refusal of the other groups says nothing about this one: the
			// earlier version took any one answer as an answer for all. What
			// settles it is the server's own choice from a browser's hello.
			name: "one hybrid group meets silence while the others are refused",
			rule: func(g uint16, nth int) string {
				if g == mlkem768 {
					return "drop"
				}
				return ""
			},
			basis: BasisPassedOver, asked: 5,
		},
		{
			// Something on the path eats the bare probe, and the server takes
			// the hybrid share from a browser all the same. A browser never
			// sends the bare probe, so this server offers the group.
			name:    "the bare probe is dropped and a browser's hello gets the hybrid share",
			rule:    dropsWhatItDoesNotKnow,
			browser: takesTheHybridShare,
			pq:      true, basis: BasisAccepted, asked: 5,
		},
		{
			name:    "neither the bare probe nor a browser's hello is answered",
			rule:    dropsWhatItDoesNotKnow,
			browser: func(nth int) string { return "drop" },
			err:     "probe", asked: 5,
		},
		{
			// It completes an ordinary TLS 1.3 handshake, so it is up; it tells
			// the probe nothing, so nothing is known about its key exchange.
			name: "no probe is answered at all",
			rule: func(g uint16, nth int) string { return "drop" },
			err:  "probe",
		},
		{
			// Refusals with no control behind them. A server that turns away
			// every unusual hello, classical ones included, has not said
			// anything about hybrid groups in particular.
			name: "every probe is refused, the control included",
			rule: func(g uint16, nth int) string { return "alert" },
			err:  "probe",
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, port := probedServer(t, "site.example", c.maxVersion, c.rule)
			f.browser = c.browser
			row := scannerFor("site.example", 3*time.Second).
				surveyOne(Target{Domain: net.JoinHostPort("site.example", port)})

			if row.Error != c.err {
				t.Fatalf("row error = %q, want %q (row %+v)", row.Error, c.err, row)
			}
			if row.PQ != c.pq || row.Basis != c.basis {
				t.Errorf("hybrid %v on basis %q, want %v on basis %q", row.PQ, row.Basis, c.pq, c.basis)
			}
			if c.pq && row.PQName != "X25519MLKEM768" {
				t.Errorf("group = %q, want X25519MLKEM768", row.PQName)
			}
			if c.asked != 0 && f.probes(mlkem768) != c.asked {
				t.Errorf("X25519MLKEM768 was asked about %d times, want %d", f.probes(mlkem768), c.asked)
			}

			switch {
			case c.err != "":
				// Not measured: the row must not read as a negative anywhere.
				if row.PQ || row.Basis != "" || row.Grade != "" || row.Signals != nil || row.Chosen != "" {
					t.Errorf("an unmeasured row carries a verdict: %+v", row)
				}
			case c.basis == BasisTLS12:
				if row.TLS13 {
					t.Error("a TLS 1.2 verdict on a row recorded as TLS 1.3")
				}
			default:
				if !row.TLS13 {
					t.Error("TLS 1.3 was not recorded")
				}
			}
			if c.err == "" && row.Grade == "" {
				t.Error("a measured row has no grade")
			}
		})
	}
}

// A server that never answers looks the same as one that closes the
// connection: silence. This is the slow path, so the deadline is short.
func TestAnUnansweredProbeTimesOutIntoSilence(t *testing.T) {
	f, port := probedServer(t, "site.example", 0, func(g uint16, nth int) string {
		if isHybridID(g) {
			return "hang"
		}
		return ""
	})
	row := scannerFor("site.example", 300*time.Millisecond).
		surveyOne(Target{Domain: net.JoinHostPort("site.example", port)})
	if row.Error != "" || row.PQ || row.Basis != BasisPassedOver {
		t.Errorf("row = %+v; want a negative that rests on the server's own choice", row)
	}
	if f.browserHellos() != 1 {
		t.Errorf("%d browser's hellos sent, want the one that settled it", f.browserHellos())
	}
}

// ---- accepting is not choosing ----

// A server can accept a hybrid group when nothing else is on offer and still
// take the classical key share from a browser, which offers both. The row
// records it, and nothing calls such an endpoint protected.
func TestAcceptingIsNotChoosing(t *testing.T) {
	t.Run("it takes the hybrid share", func(t *testing.T) {
		f, port := probedServer(t, "site.example", 0, acceptsTheHybrid)
		f.browser = takesTheHybridShare
		row := scannerFor("site.example", 3*time.Second).
			surveyOne(Target{Domain: net.JoinHostPort("site.example", port)})
		if !row.PQ || row.Chosen != ChoseHybrid {
			t.Fatalf("row = %+v; want the hybrid group accepted and chosen", row)
		}
		if f.browserHellos() != 1 {
			t.Errorf("%d browser's hellos sent, want 1", f.browserHellos())
		}
	})

	t.Run("it takes the classical share", func(t *testing.T) {
		// The real server behind the front has no hybrid group, so a browser's
		// hello passed through to it comes back with x25519.
		_, port := probedServer(t, "site.example", 0, acceptsTheHybrid)
		sc := scannerFor("site.example", 3*time.Second)
		row := sc.surveyOne(Target{Domain: net.JoinHostPort("site.example", port)})
		if !row.PQ || row.Basis != BasisAccepted || row.Chosen != ChoseClassical {
			t.Fatalf("row = %+v; want the group accepted and the classical share chosen", row)
		}
		if row.Grade == "A" || row.Grade == "B" {
			t.Errorf("grade %s for an endpoint no browser gets a hybrid exchange from", row.Grade)
		}

		a := sc.Scan(net.JoinHostPort("site.example", port), 10)
		if a.Chosen != ChoseClassical || a.ExposureYears != 10 || a.Grade == "A" || a.Grade == "B" {
			t.Errorf("scan: chosen %q, exposure %v, grade %s", a.Chosen, a.ExposureYears, a.Grade)
		}
		said := false
		for _, f := range a.Findings {
			if f.Title == "Post-quantum key exchange available" {
				t.Error("the scan still reports post-quantum key exchange as available")
			}
			if f.Title == "Accepts a hybrid group, then chooses a classical one" && f.Risk == RiskCritical {
				said = true
			}
		}
		if !said {
			t.Errorf("the reader is not told the group is passed over: %+v", a.Findings)
		}
	})
}

// The hello has to be one a server accepts as a browser's, or the answer says
// nothing about browsers.
func TestTheBrowsersHelloIsWellFormed(t *testing.T) {
	offered, shares, ok := helloOffer(browserHello("site.example"))
	if !ok {
		t.Fatal("not a ClientHello with a key_share extension")
	}
	if len(offered) != 4 || offered[0] != 0x11EC || offered[1] != 0x001D {
		t.Errorf("groups offered = %#04x; want the hybrid first, then x25519", offered)
	}
	if len(shares) != 2 || shares[0] != [2]int{0x11EC, 1216} || shares[1] != [2]int{0x001D, 32} {
		t.Errorf("key shares = %v; want 1216 bytes for X25519MLKEM768 and 32 for x25519", shares)
	}

	// Pull the hybrid share back out and check what a server checks on
	// receipt: every twelve-bit coefficient is below the modulus.
	hello := browserHello("site.example")
	var share, after []byte
	for i := 0; i+4+hybridShareBytes <= len(hello); i++ {
		if hello[i] == 0x11 && hello[i+1] == 0xEC && int(binary.BigEndian.Uint16(hello[i+2:])) == hybridShareBytes {
			share, after = hello[i+4:i+4+hybridShareBytes], hello[i+4+hybridShareBytes:]
		}
	}
	if share == nil {
		t.Fatal("could not find the hybrid key share in the hello")
	}
	nonzero := 0
	for i := 0; i < mlkemCoefficientBytes; i += 3 {
		a := int(share[i]) | int(share[i+1]&0x0f)<<8
		b := int(share[i+1]>>4) | int(share[i+2])<<4
		if a >= mlkemModulus || b >= mlkemModulus {
			t.Fatalf("coefficient out of range at byte %d: %d, %d", i, a, b)
		}
		if a != 0 {
			nonzero++
		}
	}
	if nonzero < 300 {
		t.Errorf("only %d of 384 sampled coefficients are non-zero; the share should look like a key", nonzero)
	}
	if bytes.Equal(share[:64], browserHello("site.example")[len(hello)-len(share):][:64]) {
		t.Error("two hellos carry the same share")
	}

	// The x25519 values have to be ones a client could have made. A stack that
	// checks a share is a point on the curve turns away half of all 32-byte
	// strings, and an earlier version of the hello sent random ones.
	// The x25519 share is the next entry of the key_share list.
	if len(after) < 36 || !bytes.Equal(after[:4], []byte{0x00, 0x1D, 0x00, 0x20}) {
		t.Fatal("the x25519 key share does not follow the hybrid one")
	}
	for name, u := range map[string][]byte{
		"the x25519 half of the hybrid share": share[mlkemCoefficientBytes+32:],
		"the x25519 share":                    after[4:36],
	} {
		if !onCurve25519(u) {
			t.Errorf("%s is not a point on the curve: %x", name, u)
		}
	}
	// And the check itself can tell: u = 2 is on the twist, u = 9 on the curve.
	if two := append([]byte{2}, make([]byte, 31)...); onCurve25519(two) {
		t.Error("u = 2 passed as a point on the curve")
	}
	if nine := append([]byte{9}, make([]byte, 31)...); !onCurve25519(nine) {
		t.Error("the base point did not pass as a point on the curve")
	}
}

// onCurve25519 reports whether a little-endian u-coordinate is canonical and
// belongs to a point of Curve25519, v^2 = u^3 + 486662u^2 + u, as opposed to
// its twist.
func onCurve25519(u []byte) bool {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	be := make([]byte, len(u))
	for i, b := range u {
		be[len(u)-1-i] = b
	}
	x := new(big.Int).SetBytes(be)
	if x.Cmp(p) >= 0 {
		return false
	}
	rhs := new(big.Int).Mul(x, x)
	rhs.Mul(rhs, x)
	rhs.Add(rhs, new(big.Int).Mul(big.NewInt(486662), new(big.Int).Mul(x, x)))
	rhs.Add(rhs, x)
	rhs.Mod(rhs, p)
	return big.Jacobi(rhs, p) >= 0
}

func TestReadingTheServersChoice(t *testing.T) {
	inner := func(rec []byte) []byte { return rec[9:] } // past the record and handshake headers

	if got := readHelloAnswer(inner(serverHelloTaking(mlkem768, 1120))); !got.Named || got.Group != mlkem768 || got.Below {
		t.Errorf("ServerHello taking the hybrid share: %+v", got)
	}
	if got := readHelloAnswer(inner(serverHelloTaking(0x001D, 32))); !got.Named || got.Group != 0x001D {
		t.Errorf("ServerHello taking x25519: %+v", got)
	}
	// A HelloRetryRequest names the group it wants a share for.
	if got := readHelloAnswer(inner(helloRetry(0x0018))); !got.Named || got.Group != 0x0018 {
		t.Errorf("HelloRetryRequest for P-384: %+v", got)
	}
	// Below TLS 1.3 there is no key_share, and there may be no extensions.
	var random [32]byte
	if got := readHelloAnswer(serverHello(random, nil)); got.Named || !got.Below {
		t.Errorf("a TLS 1.2 ServerHello: %+v", got)
	}
	whole := inner(serverHelloTaking(mlkem768, 1120))
	for _, n := range []int{0, 10, 34, 36} {
		if got := readHelloAnswer(whole[:n]); got != (helloAnswer{}) {
			t.Errorf("a ServerHello cut off after %d bytes was read as %+v", n, got)
		}
	}
}

// ---- one name, several addresses ----

// The verdict is about the address that was measured. When the name has
// others, they are asked, and a name whose addresses disagree is recorded as
// such whichever of them the survey happened to be given.
func TestTheOtherAddressesAreAsked(t *testing.T) {
	with, port := probedServer(t, "site.example", 0, acceptsTheHybrid)
	with.browser = takesTheHybridShare
	without, _ := probedServerOn(t, net.JoinHostPort("127.0.0.2", port), "site.example", 0, nil)

	scanner := func(addrs ...string) *Scanner {
		return &Scanner{Timeout: 3 * time.Second, DNS: &stubDNS{
			answers: map[string]DNSAnswer{"site.example": {Addrs: addrs}},
		}}
	}
	target := Target{Domain: net.JoinHostPort("site.example", port)}

	t.Run("measured at an address that offers it", func(t *testing.T) {
		row := scanner("127.0.0.1", "127.0.0.2").surveyOne(target)
		if !row.PQ || row.Addrs != 2 || row.AddrsPQ != 1 || !row.Mixed() {
			t.Fatalf("row = %+v; want a hybrid group at one of two addresses", row)
		}
		if row.Grade == "A" || row.Grade == "B" {
			t.Errorf("grade %s for a name only some of whose addresses are protected", row.Grade)
		}
	})

	t.Run("measured at an address that does not", func(t *testing.T) {
		before := without.browserHellos()
		row := scanner("127.0.0.2", "127.0.0.1").surveyOne(target)
		if row.PQ || row.Basis != BasisRefused || row.Addrs != 2 || row.AddrsPQ != 1 || !row.Mixed() {
			t.Fatalf("row = %+v; want no hybrid group here, and one at the other address", row)
		}
		if without.browserHellos() != before {
			t.Error("the measured address was sent a browser's hello although it had already refused")
		}
	})

	t.Run("an address that does not answer is not counted", func(t *testing.T) {
		row := scanner("127.0.0.1", "127.0.0.3").surveyOne(target)
		if !row.PQ || row.Addrs != 0 || row.AddrsPQ != 0 || row.Mixed() {
			t.Errorf("row = %+v; one address answered, so there is nothing to compare", row)
		}
	})

	t.Run("the same from the command line", func(t *testing.T) {
		a := scanner("127.0.0.1", "127.0.0.2").Scan(target.Domain, 10)
		if !a.PQKeyExchange || a.Addresses != 2 || a.AddressesPQ != 1 || a.Grade != "C" {
			t.Fatalf("addresses %d, offering %d, grade %s", a.Addresses, a.AddressesPQ, a.Grade)
		}
		said := false
		for _, f := range a.Findings {
			if f.Title == "The addresses for this name disagree" {
				said = true
			}
		}
		if !said {
			t.Errorf("the reader is not told the addresses disagree: %+v", a.Findings)
		}
	})

}

// The pre-standard Kyber draft is recorded by name but is not a hybrid group
// for the purposes of the verdict, and it does not stand in for the control.
func TestTheKyberDraftAloneIsNotPostQuantum(t *testing.T) {
	_, port := probedServer(t, "site.example", 0, func(g uint16, nth int) string {
		if g == 0x6399 {
			return "accept"
		}
		return ""
	})
	row := scannerFor("site.example", 3*time.Second).
		surveyOne(Target{Domain: net.JoinHostPort("site.example", port)})
	if row.Error != "" || row.PQ {
		t.Fatalf("row = %+v; the draft group must not count as post-quantum", row)
	}
	if row.PQName != "X25519Kyber768Draft00" || row.Basis != BasisRefused {
		t.Errorf("group %q on basis %q; want the draft named, and the standard groups refused",
			row.PQName, row.Basis)
	}
}

// ---- the same rule, from the command line ----

func TestScanReachesAVerdictTheSameWay(t *testing.T) {
	scan := func(rule func(uint16, int) string) Assessment {
		_, port := probedServer(t, "site.example", 0, rule)
		return scannerFor("site.example", 3*time.Second).Scan(net.JoinHostPort("site.example", port), 10)
	}

	t.Run("accepted", func(t *testing.T) {
		f, port := probedServer(t, "site.example", 0, acceptsTheHybrid)
		f.browser = takesTheHybridShare
		a := scannerFor("site.example", 3*time.Second).Scan(net.JoinHostPort("site.example", port), 10)
		if !a.PQKeyExchange || a.Basis != BasisAccepted || a.Chosen != ChoseHybrid || a.ExposureYears != 0 {
			t.Errorf("assessment = %+v", a)
		}
		// A scan enumerates the classical groups as well.
		for _, want := range []string{"X25519MLKEM768", "x25519", "secp256r1 (P-256)"} {
			if !slices.Contains(a.Offered, want) {
				t.Errorf("offered = %v, missing %s", a.Offered, want)
			}
		}
		if slices.Contains(a.Offered, "secp384r1 (P-384)") {
			t.Errorf("offered = %v; the server was not given P-384", a.Offered)
		}
		if a.Offered[0] != "X25519MLKEM768" {
			t.Errorf("offered = %v, want the strongest group first", a.Offered)
		}
	})

	t.Run("refused", func(t *testing.T) {
		a := scan(nil)
		if a.PQKeyExchange || a.Basis != BasisRefused || a.ExposureYears != 10 || a.Grade != "D" {
			t.Errorf("grade %s, basis %q, exposure %v; want D, refused, 10", a.Grade, a.Basis, a.ExposureYears)
		}
		for _, f := range a.Findings {
			if strings.Contains(f.Detail, "silence") {
				t.Error("a refusal was described as silence")
			}
		}
	})

	t.Run("passed over", func(t *testing.T) {
		a := scan(dropsWhatItDoesNotKnow)
		if a.PQKeyExchange || a.Basis != BasisPassedOver {
			t.Fatalf("basis %q, want passed-over", a.Basis)
		}
		said := false
		for _, f := range a.Findings {
			if f.Surface == "key-exchange" && strings.Contains(f.Detail, "took the classical one") {
				said = true
			}
		}
		if !said {
			t.Errorf("the reader is not told what the verdict rests on: %+v", a.Findings)
		}
	})

	t.Run("not measured", func(t *testing.T) {
		a := scan(func(g uint16, nth int) string { return "drop" })
		if a.Grade != "?" || a.Basis != "" || a.PQKeyExchange || a.ExposureYears != 0 {
			t.Errorf("assessment = %+v; want no verdict", a)
		}
		if len(a.Findings) != 1 || a.Findings[0].Title != "Key exchange could not be enumerated" {
			t.Errorf("findings = %+v", a.Findings)
		}
		if !a.TLS13 || len(a.Chain) == 0 {
			t.Error("what the ordinary handshake did show, TLS 1.3 and the chain, should still be reported")
		}
	})
}

// ---- and for an edge in another region ----

// A statement that a site behaves differently elsewhere needs an answer from
// the edge there. Silence is "unknown", never "no".
func TestAnEdgeIsANegativeOnlyOnAnAnswer(t *testing.T) {
	accept := func(g uint16, nth int) string {
		if g == mlkem768 {
			return "accept"
		}
		return ""
	}
	cases := []struct {
		name       string
		maxVersion uint16
		rule       func(uint16, int) string
		hint       uint16
		want       string
		probes     int // total probes expected; 0 means not checked
	}{
		{name: "the hinted group is accepted", rule: accept, hint: mlkem768, want: EdgePQ, probes: 1},
		{name: "accepted without a hint", rule: accept, want: EdgePQ, probes: 3},
		{name: "refused, control accepted", want: EdgeNoPQ},
		{name: "nothing newer than TLS 1.2", maxVersion: tls.VersionTLS12, want: EdgeNoPQ},
		{
			name: "one hybrid group gets no answer",
			rule: func(g uint16, nth int) string {
				if g == mlkem768 {
					return "drop"
				}
				return ""
			},
			want: edgeUnknown,
		},
		{
			name: "no probe is answered",
			rule: func(g uint16, nth int) string { return "drop" },
			want: edgeUnknown,
		},
		{
			name: "every probe is refused, the control included",
			rule: func(g uint16, nth int) string { return "alert" },
			want: edgeUnknown,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, port := probedServer(t, "site.example", c.maxVersion, c.rule)
			got := probeEdge(net.JoinHostPort("127.0.0.1", port), "site.example", c.hint, 3*time.Second)
			if got != c.want {
				t.Errorf("probeEdge = %q, want %q", got, c.want)
			}
			if c.probes != 0 && f.total() != c.probes {
				t.Errorf("%d probes sent, want %d", f.total(), c.probes)
			}
		})
	}
}

// ---- trying again ----

// flakyDNS fails to answer the first few times it is asked about a name, the
// way a resolver does when this machine's own connection has a bad second.
type flakyDNS struct {
	*stubDNS
	fmu   sync.Mutex
	fails map[string]int
	calls map[string]int
}

func (f *flakyDNS) Lookup(host string) (DNSAnswer, error) {
	f.fmu.Lock()
	f.calls[host]++
	n := f.fails[host]
	if n > 0 {
		f.fails[host] = n - 1
	}
	f.fmu.Unlock()
	if n > 0 {
		return DNSAnswer{}, errResolver
	}
	return f.stubDNS.Lookup(host)
}

// A target that fails during the main pass gets one more attempt. In one real
// run, four well-known sites that answer instantly on their own were recorded
// as unreachable because two dozen others were being assessed at that moment.
func TestAFailedTargetIsTriedAgain(t *testing.T) {
	srv := tlsServerOn(t, "127.0.0.1:0", certFor(t, "steady.example", "flaky.example", "dead.example"),
		http.HandlerFunc(ok))
	port := portOf(t, srv)

	dns := &flakyDNS{
		stubDNS: &stubDNS{answers: map[string]DNSAnswer{
			"steady.example": {Addrs: []string{"127.0.0.1"}},
			"flaky.example":  {Addrs: []string{"127.0.0.1"}},
			"dead.example":   {Addrs: []string{"127.0.0.1"}},
		}},
		fails: map[string]int{"flaky.example": 1, "dead.example": 100},
		calls: map[string]int{},
	}
	sc := &Scanner{DNS: dns, Timeout: 3 * time.Second}

	var targets []Target
	for _, name := range []string{"steady.example", "flaky.example", "dead.example", "nope.example"} {
		targets = append(targets, Target{Domain: net.JoinHostPort(name, port)})
	}
	rows, st := sc.RunTargets("test", targets, 4)
	if st.Tried != 3 || st.Answered != 1 {
		t.Errorf("second attempt = %+v; three targets failed and one of them should have answered", st)
	}

	if len(rows) != len(targets) {
		t.Fatalf("%d rows for %d targets", len(rows), len(targets))
	}
	for i, want := range []string{"", "", "dns", "dns"} {
		if rows[i].Domain != strings.Split(targets[i].Domain, ":")[0] {
			t.Errorf("row %d is for %q; rows must stay in target order", i, rows[i].Domain)
		}
		if rows[i].Error != want {
			t.Errorf("%s: error %q, want %q", rows[i].Domain, rows[i].Error, want)
		}
	}
	if dns.calls["steady.example"] != 1 {
		t.Errorf("a target that answered was assessed %d times", dns.calls["steady.example"])
	}
	if dns.calls["flaky.example"] != 2 || dns.calls["dead.example"] != 2 {
		t.Errorf("flaky asked %d times, dead %d; a failed target gets exactly one more attempt",
			dns.calls["flaky.example"], dns.calls["dead.example"])
	}
}
