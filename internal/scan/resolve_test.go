package scan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---- helpers ----

// stubDNS is a resolver that says whatever a test tells it to. The honest one
// and the lying one in the tests below are both instances of it.
type stubDNS struct {
	mu      sync.Mutex
	answers map[string]DNSAnswer
	ptr     map[string][]string
	asked   []string
}

func (s *stubDNS) Lookup(host string) (DNSAnswer, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, host)
	a, ok := s.answers[strings.ToLower(host)]
	if !ok || len(a.Addrs) == 0 {
		return DNSAnswer{}, ErrNoAddress
	}
	return a, nil
}

func (s *stubDNS) Reverse(ip string) []string { return s.ptr[ip] }
func (s *stubDNS) Label() string              { return "a test resolver" }

// certFor makes a self-signed certificate covering exactly the given names.
func certFor(t *testing.T, names ...string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: names[0], Organization: []string{"Test Issuer"}},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     names,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsServerOn starts an HTTPS server on a specific loopback address. Tests
// that need two servers on one port use two loopback addresses, which is how
// they stand in for "the same name resolving to different machines". Where the
// platform does not route the second address, the test is skipped.
func tlsServerOn(t *testing.T, addr string, cert tls.Certificate, h http.Handler) *httptest.Server {
	t.Helper()
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s on this platform: %v", addr, err)
	}
	srv := httptest.NewUnstartedServer(h)
	srv.Listener.Close()
	srv.Listener = l
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	// The probes abandon handshakes on purpose; the server need not narrate it.
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func portOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return port
}

func ok(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }

// ---- the public resolver ----

// jsonDNS is a public resolver's JSON API, as far as this tool uses it.
type jsonDNS struct {
	t       *testing.T
	records map[string][]record // "name type" -> answer
	queries int64
	subnets int64 // queries that carried a client subnet
	failing int64 // this many queries, from the first, get HTTP 503
}

func (j *jsonDNS) serve(w http.ResponseWriter, r *http.Request) {
	if atomic.AddInt64(&j.queries, 1) <= atomic.LoadInt64(&j.failing) {
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	q := r.URL.Query()
	if q.Get("edns_client_subnet") != "" {
		atomic.AddInt64(&j.subnets, 1)
	}
	if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "kemspotter/") {
		j.t.Errorf("User-Agent = %q; want the neutral client identifier", ua)
	}
	recs, found := j.records[q.Get("name")+" "+q.Get("type")]
	status := 0
	if !found {
		status = 3
	}
	json.NewEncoder(w).Encode(map[string]any{"Status": status, "Answer": recs})
}

func newJSONDNS(t *testing.T, records map[string][]record) (*jsonDNS, *PublicResolver) {
	j := &jsonDNS{t: t, records: records}
	srv := httptest.NewServer(http.HandlerFunc(j.serve))
	t.Cleanup(srv.Close)
	r := NewPublicResolver(srv.URL, 5*time.Second)
	r.api.backoff = time.Millisecond
	return j, r
}

func TestPublicResolverLookup(t *testing.T) {
	j, r := newJSONDNS(t, map[string][]record{
		"www.example.com A": {
			{Type: typeCNAME, Data: "www.example.com.edgekey.net."},
			{Type: typeCNAME, Data: "E1.a.akamaiedge.net."},
			{Type: typeA, Data: "198.51.100.9"},
			{Type: typeA, Data: "198.51.100.2"},
		},
	})

	ans, err := r.Lookup("WWW.Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(ans.Addrs, ",") != "198.51.100.2,198.51.100.9" {
		t.Errorf("Addrs = %v", ans.Addrs)
	}
	if strings.Join(ans.CNAMEs, " ") != "www.example.com.edgekey.net e1.a.akamaiedge.net" {
		t.Errorf("CNAMEs = %v, want the chain in order", ans.CNAMEs)
	}

	// The resolver is someone else's service, and a survey asks about the same
	// host several times: once per name per run is enough.
	for i := 0; i < 5; i++ {
		r.Lookup("www.example.com")
	}
	if j.queries != 1 {
		t.Errorf("%d queries for one name, want 1", j.queries)
	}
	// It asks as itself. Naming a subnet is for the regional check, which
	// wants another region's answer; here the ordinary answer is the point.
	if j.subnets != 0 {
		t.Error("a plain lookup carried a client subnet")
	}
}

// A name that does not exist is a "dns" failure, the same category the row
// would have had before, and is not asked about twice.
func TestPublicResolverNoSuchName(t *testing.T) {
	j, r := newJSONDNS(t, nil)
	for i := 0; i < 3; i++ {
		_, err := r.Lookup("nope.example")
		if err == nil {
			t.Fatal("a name with no address resolved")
		}
		if got := errClass(err); got != "dns" {
			t.Errorf("error class = %q, want dns", got)
		}
	}
	if j.queries != 1 {
		t.Errorf("%d queries, want 1: a definite answer is remembered", j.queries)
	}
}

// A resolver that could not be reached has not said the name does not exist.
// The failure is reported, as a failure to resolve, and is not remembered: an
// earlier draft cached it, so one bad second marked a site unresolvable for
// the rest of the run and the second attempt could never succeed.
func TestPublicResolverAsksAgainAfterAFailure(t *testing.T) {
	j, r := newJSONDNS(t, map[string][]record{
		"www.example.com A": {{Type: typeA, Data: "198.51.100.9"}},
	})
	atomic.StoreInt64(&j.failing, 3) // exactly the three tries one lookup makes

	if _, err := r.Lookup("www.example.com"); errClass(err) != "dns" {
		t.Fatalf("lookup against a failing resolver: error class %q, want dns", errClass(err))
	}
	ans, err := r.Lookup("www.example.com")
	if err != nil || len(ans.Addrs) != 1 {
		t.Fatalf("second lookup = %+v, %v; the earlier failure must not have been remembered", ans, err)
	}
	if got := atomic.LoadInt64(&j.queries); got != 4 {
		t.Errorf("%d queries, want 4: three failed tries and one answer", got)
	}
	// The answer, once given, is remembered.
	r.Lookup("www.example.com")
	if got := atomic.LoadInt64(&j.queries); got != 4 {
		t.Errorf("%d queries after a successful lookup, want still 4", got)
	}
}

func TestPublicResolverReverse(t *testing.T) {
	_, r := newJSONDNS(t, map[string][]record{
		"7.113.0.203.in-addr.arpa PTR": {
			{Type: typePTR, Data: "Server-203-0-113-7.qqq50.r.cloudfront.net."},
			{Type: typeA, Data: "198.51.100.1"}, // not a name; ignored
		},
	})
	names := r.Reverse("203.0.113.7")
	if len(names) != 1 || names[0] != "server-203-0-113-7.qqq50.r.cloudfront.net" {
		t.Errorf("reverse = %v", names)
	}
	if got := r.Reverse("203.0.113.8"); len(got) != 0 {
		t.Errorf("an address with no reverse name gave %v", got)
	}
	if got := r.Reverse("not an address"); got != nil {
		t.Errorf("reverse of nonsense gave %v", got)
	}
}

func TestReverseName(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.7": "7.113.0.203.in-addr.arpa",
		"10.0.0.1":    "1.0.0.10.in-addr.arpa",
		"2001:db8::1": "", // the public path is IPv4 only
		"":            "",
	} {
		if got := reverseName(in); got != want {
			t.Errorf("reverseName(%q) = %q, want %q", in, got, want)
		}
	}
}

// What a report calls the resolver must never describe the local network.
func TestResolverLabels(t *testing.T) {
	if got := (SystemResolver{}).Label(); got != "the system resolver" {
		t.Errorf("system resolver label = %q", got)
	}
	if got := NewPublicResolver("", time.Second).Label(); got != "dns.google" {
		t.Errorf("default public resolver label = %q, want dns.google", got)
	}
	if got := hostOf("https://resolver.example/dns-query"); got != "resolver.example" {
		t.Errorf("hostOf = %q", got)
	}
}

// ---- pinning ----

func TestPinSkipsAnAddressThatDoesNotAnswer(t *testing.T) {
	live := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com"), http.HandlerFunc(ok))
	port := portOf(t, live)

	// Nothing listens on the second loopback address at that port.
	dns := &stubDNS{answers: map[string]DNSAnswer{
		"example.com": {Addrs: []string{"127.0.0.2", "127.0.0.1"}, CNAMEs: []string{"edge.example.net"}},
	}}
	sc := &Scanner{DNS: dns, Timeout: 2 * time.Second}

	p, err := sc.pin("example.com", port)
	if err != nil {
		t.Fatalf("pin: %v", err)
	}
	if p.IP != "127.0.0.1" {
		t.Errorf("pinned to %s, want the address that answers", p.IP)
	}
	if p.addr() != net.JoinHostPort("127.0.0.1", port) {
		t.Errorf("addr = %s", p.addr())
	}
	if len(p.CNAMEs) != 1 || p.CNAMEs[0] != "edge.example.net" {
		t.Errorf("CNAMEs = %v, want the chain the resolver followed", p.CNAMEs)
	}
}

func TestPinReportsWhyAHostIsUnreachable(t *testing.T) {
	// A port that was open a moment ago and is now closed.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, _ := net.SplitHostPort(l.Addr().String())
	l.Close()

	sc := &Scanner{Timeout: time.Second, DNS: &stubDNS{answers: map[string]DNSAnswer{
		"down.example": {Addrs: []string{"127.0.0.1"}},
	}}}
	p, err := sc.pin("down.example", port)
	if err == nil {
		t.Fatal("pin succeeded with nothing listening")
	}
	if got := errClass(err); got != "refused" && got != "timeout" {
		t.Errorf("error class = %q, want refused or timeout", got)
	}
	if p.IP == "" {
		t.Error("the address is kept even on failure, so later steps fail the same way")
	}

	// A name the resolver does not know.
	if _, err := sc.pin("nope.example", port); errClass(err) != "dns" {
		t.Errorf("unresolvable name: error class %q, want dns", errClass(err))
	}

	// A literal address is not looked up at all.
	dns := sc.DNS.(*stubDNS)
	before := len(dns.asked)
	if p, err := sc.pin("192.0.2.1", "443"); err != nil || p.IP != "192.0.2.1" {
		t.Errorf("literal address: %+v, %v", p, err)
	}
	if len(dns.asked) != before {
		t.Error("a literal address was sent to the resolver")
	}
}

// Every connection goes to the pinned address, whatever the URL says, and the
// name still travels as the Host header.
func TestPinnedTransportIgnoresTheName(t *testing.T) {
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHost = r.Host
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())

	p := Pinned{Host: "name-that-does-not-resolve.invalid", Port: port, IP: "127.0.0.1"}
	tr := PinnedTransport(p)
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, err := cl.Get("http://" + net.JoinHostPort(p.Host, port) + "/")
	if err != nil {
		t.Fatalf("request through a pinned transport: %v", err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(gotHost, p.Host) {
		t.Errorf("Host header = %q, want the name", gotHost)
	}
}

// A request has to look like a browser's where servers can tell the
// difference. The Host header is one such place: it carries the port only
// when the port is unusual.
func TestOriginOmitsTheUsualPort(t *testing.T) {
	for _, c := range []struct {
		host, port, scheme, want string
	}{
		{"example.com", "443", "https", "https://example.com/"},
		{"example.com", "", "https", "https://example.com/"},
		{"example.com", "8443", "https", "https://example.com:8443/"},
		{"example.com", "80", "http", "http://example.com/"},
		{"example.com", "80", "https", "https://example.com:80/"},
		{"example.com", "443", "http", "http://example.com:443/"},
		{"2001:db8::1", "443", "https", "https://[2001:db8::1]/"},
		{"2001:db8::1", "8443", "https", "https://[2001:db8::1]:8443/"},
	} {
		got := Pinned{Host: c.host, Port: c.port, IP: "192.0.2.1"}.origin(c.scheme)
		if got != c.want {
			t.Errorf("origin(%s) for %s port %q = %q, want %q", c.scheme, c.host, c.port, got, c.want)
		}
	}
}

// The Host header a server receives is the name alone on the usual port. The
// transport is told which address and port to dial separately, so a test
// server on an unusual port can still be reached as if it were on 443.
func TestRequestsCarryABareHostHeader(t *testing.T) {
	var gotHost string
	srv := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { gotHost = r.Host }))
	port := portOf(t, srv)

	// Pinned as port 443 for the purposes of the URL; dialled on the test port.
	p := Pinned{Host: "example.com", Port: "443", IP: "127.0.0.1"}
	tr := PinnedTransport(p)
	inner := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if !strings.HasSuffix(addr, ":443") {
			t.Errorf("the transport was asked to dial %q; want the usual port", addr)
		}
		return inner(ctx, network, net.JoinHostPort("example.com", port))
	}
	defer tr.CloseIdleConnections()
	cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}

	resp, err := request(cl, p.origin("https"), p.Host)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	resp.Body.Close()
	if gotHost != "example.com" {
		t.Errorf("Host header = %q, want the bare name a browser sends", gotHost)
	}
}

// ---- proving the name ----

func TestFetchChainSaysWhetherTheCertificateCoversTheName(t *testing.T) {
	srv := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com", "*.example.org"), http.HandlerFunc(ok))
	addr := srv.Listener.Addr().String()

	for name, want := range map[string]bool{
		"example.com":     true,
		"EXAMPLE.com":     true,
		"www.example.org": true,  // by the wildcard
		"www.example.com": false, // the certificate names the apex only
		"other.example":   false,
	} {
		hs, err := FetchChain(addr, name, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if hs.NameOK != want {
			t.Errorf("fetchChain(%q).NameOK = %v, want %v", name, hs.NameOK, want)
		}
		if !hs.TLS13 || len(hs.Chain) != 1 {
			t.Errorf("%s: TLS13 %v, %d certificates", name, hs.TLS13, len(hs.Chain))
		}
	}
}

// ---- the failure this file exists to prevent ----

// A resolver that answers for a site with the address of a notice page, the
// way an access network blocks a domain. An earlier version asked that
// resolver and measured what it was pointed at, and so reported the notice
// page's cryptography under the site's name and stored the provider's name as
// evidence.
func TestSurveyDoesNotMistakeAnotherServerForTheSite(t *testing.T) {
	site := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.24.0")
		}))
	port := portOf(t, site)
	// The notice page: its own certificate, on another machine, same port.
	tlsServerOn(t, net.JoinHostPort("127.0.0.2", port), certFor(t, "notice.access-provider.example"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "nginx/1.18.0")
		}))

	honest := &stubDNS{
		answers: map[string]DNSAnswer{"example.com": {Addrs: []string{"127.0.0.1"}}},
		ptr:     map[string][]string{"127.0.0.1": {"web-7.example-hosting.test."}},
	}
	lying := &stubDNS{
		answers: map[string]DNSAnswer{"example.com": {
			Addrs:  []string{"127.0.0.2"},
			CNAMEs: []string{"domain.block.access-provider.example"},
		}},
		ptr: map[string][]string{"127.0.0.2": {"notice.access-provider.example."}},
	}
	target := Target{Domain: net.JoinHostPort("example.com", port)}

	// Asked honestly, the site is measured and proves its name.
	row := (&Scanner{DNS: honest, Timeout: 5 * time.Second}).surveyOne(target)
	if row.Error != "" {
		t.Fatalf("honest resolver: row error %q", row.Error)
	}
	if row.NameMismatch {
		t.Error("the real site was flagged as not covering its own name")
	}
	if !row.TLS13 {
		t.Error("the real site negotiates TLS 1.3 and was recorded as not doing so")
	}
	if row.Signals == nil || len(row.Signals.PTR) != 1 || row.Signals.PTR[0] != "*.example-hosting.test" {
		t.Errorf("signals = %+v; a proven server's reverse name is kept in reduced form", row.Signals)
	}

	// Asked through the lying resolver, the row is still produced, because
	// something did answer. It must say that what answered is not the site,
	// and must not carry the name of whoever it was.
	row = (&Scanner{DNS: lying, Timeout: 5 * time.Second}).surveyOne(target)
	if row.Error != "" {
		t.Fatalf("lying resolver: row error %q", row.Error)
	}
	if !row.NameMismatch {
		t.Error("a server presenting someone else's certificate was accepted as the site")
	}
	buf, _ := json.Marshal(row)
	if strings.Contains(string(buf), "access-provider") {
		t.Errorf("the row names whoever answered in the site's place:\n%s", buf)
	}
	if ipv4Pattern.Match(buf) {
		t.Errorf("the row contains an address:\n%s", buf)
	}
}

// The same situation from the command line, where the system resolver is the
// default: the person running the scan is told, before anything else.
func TestScanSaysWhenTheAnswerIsNotTheSite(t *testing.T) {
	srv := tlsServerOn(t, "127.0.0.1:0", certFor(t, "notice.access-provider.example"), http.HandlerFunc(ok))
	port := portOf(t, srv)
	sc := &Scanner{Timeout: 5 * time.Second, DNS: &stubDNS{
		answers: map[string]DNSAnswer{"example.com": {Addrs: []string{"127.0.0.1"}}},
	}}

	a := sc.Scan(net.JoinHostPort("example.com", port), 10)
	if len(a.Findings) == 0 || a.Findings[0].Title != "The certificate does not cover this name" {
		t.Fatalf("first finding = %+v; want the name mismatch ahead of everything else", a.Findings)
	}
	if !strings.Contains(a.Findings[0].Detail, "notice.access-provider.example") {
		t.Errorf("the finding should say whose certificate was presented: %q", a.Findings[0].Detail)
	}

	// A server that does cover the name gets no such finding.
	good := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com"), http.HandlerFunc(ok))
	a = sc.Scan(net.JoinHostPort("example.com", portOf(t, good)), 10)
	for _, f := range a.Findings {
		if f.Title == "The certificate does not cover this name" {
			t.Error("a correctly named server was flagged")
		}
	}
}

// ---- redirects ----

func TestCanonicalPinsEachHop(t *testing.T) {
	var port string
	apex := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+net.JoinHostPort("www.example.com", port)+"/", http.StatusMovedPermanently)
		}))
	port = portOf(t, apex)
	tlsServerOn(t, net.JoinHostPort("127.0.0.2", port), certFor(t, "www.example.com"), http.HandlerFunc(ok))

	dns := &stubDNS{answers: map[string]DNSAnswer{
		"example.com":     {Addrs: []string{"127.0.0.1"}},
		"www.example.com": {Addrs: []string{"127.0.0.2"}, CNAMEs: []string{"www.example.com.edgekey.net"}},
	}}
	sc := &Scanner{DNS: dns, Timeout: 5 * time.Second}

	can, err := sc.canonical("example.com", port)
	if err != nil {
		t.Fatalf("canonical: %v", err)
	}
	if can.Host != "www.example.com" || !can.Redirected {
		t.Errorf("landed on %q (redirected %v), want www.example.com", can.Host, can.Redirected)
	}
	if strings.Join(can.Chain, " -> ") != "example.com -> www.example.com" {
		t.Errorf("chain = %v", can.Chain)
	}
	if can.apex.IP != "127.0.0.1" || can.pin.IP != "127.0.0.2" {
		t.Errorf("apex pinned to %s, destination to %s; each hop has its own address", can.apex.IP, can.pin.IP)
	}
	if len(can.pin.CNAMEs) != 1 {
		t.Errorf("the destination's CNAME chain was lost: %v", can.pin.CNAMEs)
	}

	// The addresses are for connecting, not for publishing.
	buf, _ := json.Marshal(can)
	if ipv4Pattern.Match(buf) {
		t.Errorf("a stored Canonical contains an address: %s", buf)
	}
}

func TestCanonicalStopsWhereABrowserWould(t *testing.T) {
	var port string
	next := "https://gone.example.com/"
	apex := tlsServerOn(t, "127.0.0.1:0", certFor(t, "example.com"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, next, http.StatusFound)
		}))
	port = portOf(t, apex)
	dns := &stubDNS{answers: map[string]DNSAnswer{"example.com": {Addrs: []string{"127.0.0.1"}}}}
	sc := &Scanner{DNS: dns, Timeout: 5 * time.Second}

	// A redirect to a name that does not resolve: the chain records it, and the
	// assessment fails there, as a visit would.
	can, err := sc.canonical("example.com", port)
	if errClass(err) != "dns" {
		t.Errorf("error class = %q, want dns", errClass(err))
	}
	if can.Host != "gone.example.com" || len(can.Chain) != 2 {
		t.Errorf("host %q, chain %v; the failed hop should still be on record", can.Host, can.Chain)
	}

	// A redirect to another organisation is not followed, and not looked up.
	next = "https://elsewhere.example.net/"
	asked := len(dns.asked)
	can, err = sc.canonical("example.com", port)
	if err != nil || can.Host != "example.com" || !can.OffSite {
		t.Errorf("off-site redirect: host %q, offsite %v, err %v", can.Host, can.OffSite, err)
	}
	for _, h := range dns.asked[asked:] {
		if h == "elsewhere.example.net" {
			t.Error("the other organisation's host was resolved")
		}
	}

	// The starting host itself unreachable.
	if _, err := sc.canonical("nope.example", port); errClass(err) != "dns" {
		t.Errorf("unresolvable start: error class %q, want dns", errClass(err))
	}
}

// A host that cannot be reached is not a host without TLS 1.3. An earlier
// version graded it F and told the reader it could never be made
// quantum-resistant.
func TestScanMakesNoClaimAboutAHostItCouldNotReach(t *testing.T) {
	sc := &Scanner{Timeout: time.Second, DNS: &stubDNS{}}
	a := sc.Scan("nope.example", 10)
	if a.Grade != "?" {
		t.Errorf("grade = %q, want ? for a host nothing was learned about", a.Grade)
	}
	if len(a.Findings) != 1 || !strings.HasPrefix(a.Findings[0].Title, "Could not reach") {
		t.Fatalf("findings = %+v, want exactly one saying it could not be reached", a.Findings)
	}
	if a.TLS13 || a.PQKeyExchange || a.ExposureYears != 0 {
		t.Errorf("an unreachable host carries measurements: %+v", a)
	}
	// The hint about the resolver is only for the resolver it applies to.
	if a.Findings[0].Fix != "" {
		t.Errorf("fix = %q; the --dns public hint is for the system resolver only", a.Findings[0].Fix)
	}
	sys := unreachable(Canonical{Host: "nope.example", Port: "443"}, ErrNoAddress, true)
	if !strings.Contains(sys.Findings[0].Fix, "--dns public") {
		t.Error("with the system resolver, the finding should point at --dns public")
	}
}
