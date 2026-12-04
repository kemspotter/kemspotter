package scan

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

var ipv4Pattern = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

// ---- DNS wire format ----

func TestDNSQueryWireFormat(t *testing.T) {
	q, err := dnsQuery("www.example.com.")
	if err != nil {
		t.Fatal(err)
	}
	want := []byte{
		0, 0, // id zero, so the server can cache identical questions
		0x01, 0x00, // recursion desired
		0, 1, 0, 0, 0, 0, 0, 0, // one question, nothing else
		3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0,
		0, 1, // type A
		0, 1, // class IN
	}
	if !bytes.Equal(q, want) {
		t.Errorf("query =\n% x\nwant\n% x", q, want)
	}

	for _, bad := range []string{"", ".", "a..b", strings.Repeat("a", 64) + ".example", strings.Repeat("a.", 130)} {
		if _, err := dnsQuery(bad); err == nil {
			t.Errorf("dnsQuery(%q) succeeded; it is not a valid name", bad)
		}
	}
}

// dnsReply builds a response to q the way a real server does, with name
// compression: each record's owner name is a pointer, and the CNAME chain is
// linked by pointers into earlier record data.
func dnsReply(q []byte, rcode int, cnames []string, addrs []string) []byte {
	m := append([]byte{}, q...)
	m[2], m[3] = 0x81, 0x80|byte(rcode)
	binary.BigEndian.PutUint16(m[6:], uint16(len(cnames)+len(addrs)))

	owner := 12 // offset of the name the next record belongs to
	rr := func(typ uint16, rdata []byte) int {
		m = append(m, 0xC0|byte(owner>>8), byte(owner))
		m = binary.BigEndian.AppendUint16(m, typ)
		m = binary.BigEndian.AppendUint16(m, 1)
		m = binary.BigEndian.AppendUint32(m, 60)
		m = binary.BigEndian.AppendUint16(m, uint16(len(rdata)))
		at := len(m)
		m = append(m, rdata...)
		return at
	}
	for _, c := range cnames {
		var rd []byte
		for _, label := range strings.Split(strings.TrimSuffix(c, "."), ".") {
			rd = append(rd, byte(len(label)))
			rd = append(rd, label...)
		}
		owner = rr(typeCNAME, append(rd, 0))
	}
	for _, a := range addrs {
		rr(typeA, net.ParseIP(a).To4())
	}
	return m
}

func TestParseDNSAnswer(t *testing.T) {
	q, _ := dnsQuery("www.example.com")
	msg := dnsReply(q, 0,
		[]string{"www.example.com.edgekey.net.", "e1.a.akamaiedge.net."},
		[]string{"198.51.100.7", "198.51.100.9"})

	addrs, cnames, rcode, err := parseDNSAnswer(msg)
	if err != nil {
		t.Fatal(err)
	}
	if rcode != 0 {
		t.Errorf("rcode = %d, want 0", rcode)
	}
	if strings.Join(addrs, ",") != "198.51.100.7,198.51.100.9" {
		t.Errorf("addrs = %v", addrs)
	}
	if strings.Join(cnames, " -> ") != "www.example.com.edgekey.net -> e1.a.akamaiedge.net" {
		t.Errorf("cnames = %v", cnames)
	}

	// NXDOMAIN is carried in the header and is not a parse failure.
	if _, _, rcode, err := parseDNSAnswer(dnsReply(q, 3, nil, nil)); err != nil || rcode != 3 {
		t.Errorf("NXDOMAIN parsed as rcode %d, err %v", rcode, err)
	}
}

// The response comes from the network. Every truncation must be an error, not
// a panic, and a compression loop must not hang a scan.
func TestParseDNSAnswerRejectsMalformedInput(t *testing.T) {
	q, _ := dnsQuery("www.example.com")
	good := dnsReply(q, 0, []string{"e1.a.akamaiedge.net."}, []string{"198.51.100.7"})

	for n := 0; n < len(good); n++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic on a message truncated to %d bytes: %v", n, r)
				}
			}()
			if n < 12 {
				if _, _, _, err := parseDNSAnswer(good[:n]); err == nil {
					t.Errorf("a %d-byte message was accepted", n)
				}
				return
			}
			parseDNSAnswer(good[:n]) // must not panic; error or partial are both fine
		}()
	}

	// A name that points at itself.
	loop := append([]byte{}, q[:12]...)
	loop[5] = 1
	loop = append(loop, 0xC0, 12, 0, 1, 0, 1)
	done := make(chan error, 1)
	go func() { _, _, _, err := parseDNSAnswer(loop); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("a compression loop was accepted")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a compression loop hung the parser")
	}

	// A record whose data runs past the end of the message.
	over := append([]byte{}, good...)
	binary.BigEndian.PutUint16(over[len(over)-6:], 400) // the A record's rdlength
	if _, _, _, err := parseDNSAnswer(over); err == nil {
		t.Error("a record longer than the message was accepted")
	}
}

// ---- fake resolvers ----

type answer struct {
	rcode  int
	cnames []string
	addrs  []string
}

// fakeWorld stands in for both kinds of resolver: one that accepts a client
// subnet, and a set that are each located somewhere.
type fakeWorld struct {
	t          *testing.T
	bySubnet   func(name, subnet string) answer
	byLocation func(name, code string) answer

	subnetQueries   int64
	locationQueries int64
	mu              sync.Mutex
	locationsAsked  map[string]int
}

func (f *fakeWorld) subnetHandler(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(&f.subnetQueries, 1)
	q := r.URL.Query()
	if q.Get("type") != "A" {
		f.t.Errorf("query type = %q, want A", q.Get("type"))
	}
	if ua := r.Header.Get("User-Agent"); !strings.HasPrefix(ua, "kemspotter/") {
		f.t.Errorf("User-Agent = %q; want the neutral client identifier", ua)
	}
	a := f.bySubnet(q.Get("name"), q.Get("edns_client_subnet"))
	type rr struct {
		Type int    `json:"type"`
		Data string `json:"data"`
	}
	var ans []rr
	for _, c := range a.cnames {
		ans = append(ans, rr{typeCNAME, c})
	}
	for _, ip := range a.addrs {
		ans = append(ans, rr{typeA, ip})
	}
	// A real resolver also echoes the subnet with a scope. The scope is set
	// to look "specific to this client" on purpose: the check must not
	// believe it.
	json.NewEncoder(w).Encode(map[string]any{
		"Status": a.rcode, "Answer": ans, "edns_client_subnet": q.Get("edns_client_subnet"),
	})
}

func (f *fakeWorld) locationHandler(w http.ResponseWriter, r *http.Request) {
	atomic.AddInt64(&f.locationQueries, 1)
	code := strings.Trim(r.URL.Path, "/")
	raw, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	if err != nil || len(raw) < 12 {
		f.t.Errorf("resolver %s was sent an undecodable query", code)
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if r.Header.Get("Accept") != "application/dns-message" {
		f.t.Errorf("Accept = %q, want application/dns-message", r.Header.Get("Accept"))
	}
	name, _, err := dnsName(raw, 12)
	if err != nil {
		f.t.Errorf("resolver %s: %v", code, err)
	}
	f.mu.Lock()
	if f.locationsAsked == nil {
		f.locationsAsked = map[string]int{}
	}
	f.locationsAsked[code]++
	f.mu.Unlock()

	a := f.byLocation(name, code)
	w.Header().Set("Content-Type", "application/dns-message")
	w.Write(dnsReply(raw, a.rcode, a.cnames, a.addrs))
}

// recordingProber answers from a table and remembers what it was asked.
type recordingProber struct {
	mu       sync.Mutex
	outcome  map[string]string // address -> outcome
	fallback string
	calls    []string
	sni      map[string]bool
	hints    map[uint16]bool
}

func (p *recordingProber) probe(addr, sni string, hint uint16, _ time.Duration) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	host := addr[:strings.LastIndexByte(addr, ':')]
	p.calls = append(p.calls, host)
	if p.sni == nil {
		p.sni, p.hints = map[string]bool{}, map[uint16]bool{}
	}
	p.sni[sni] = true
	p.hints[hint] = true
	if o, ok := p.outcome[host]; ok {
		return o
	}
	if p.fallback != "" {
		return p.fallback
	}
	return edgeUnknown
}

// world wires a vantage to the fakes, with the real region tables.
func world(t *testing.T, f *fakeWorld, p *recordingProber) *Vantage {
	t.Helper()
	f.t = t
	mux := http.NewServeMux()
	mux.HandleFunc("/resolve", f.subnetHandler)
	mux.HandleFunc("/", f.locationHandler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	v := NewVantage(srv.URL+"/resolve", 5*time.Second)
	v.bySubnet.backoff, v.byLocation.backoff = time.Millisecond, time.Millisecond
	v.resolvers = make([]Region, len(ResolverRegions))
	for i, rg := range ResolverRegions {
		rg.Resolver = srv.URL + "/" + rg.Code
		v.resolvers[i] = rg
	}
	v.probe = p.probe
	return v
}

func same(addrs ...string) func(string, string) answer {
	return func(string, string) answer { return answer{addrs: addrs} }
}

// ---- the resolvers ----

func TestResolveFromParsesAnswer(t *testing.T) {
	f := &fakeWorld{bySubnet: func(name, subnet string) answer {
		if name != "www.example.com" || subnet != "3.80.0.0/24" {
			t.Errorf("asked for %q on behalf of %q", name, subnet)
		}
		return answer{
			cnames: []string{"www.example.com.edgekey.net.", "E1234.dsca.akamaiedge.net."},
			addrs:  []string{"198.51.100.9", "198.51.100.2"},
		}
	}}
	v := world(t, f, &recordingProber{})

	ans, err := v.bySubnet.resolveFrom("www.example.com", "3.80.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if ans.signature() != "198.51.100.2,198.51.100.9" {
		t.Errorf("addresses = %v, want both, sorted", ans.Addrs)
	}
	if len(ans.CNAMEs) != 2 || ans.CNAMEs[1] != "e1234.dsca.akamaiedge.net" {
		t.Errorf("CNAMEs = %v, want the chain in order, lower-cased, without trailing dots", ans.CNAMEs)
	}
}

func TestResolveAtParsesAnswer(t *testing.T) {
	f := &fakeWorld{byLocation: func(name, code string) answer {
		if name != "www.example.com" || code != "de-fra" {
			t.Errorf("resolver %q was asked for %q", code, name)
		}
		return answer{cnames: []string{"d111111abcdef8.cloudfront.net."}, addrs: []string{"198.51.100.20", "198.51.100.4"}}
	}}
	v := world(t, f, &recordingProber{})

	ans, err := v.byLocation.resolveAt(v.resolvers[1].Resolver, "www.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if ans.signature() != "198.51.100.20,198.51.100.4" {
		t.Errorf("addresses = %v, want both, sorted", ans.Addrs)
	}
	if len(ans.CNAMEs) != 1 || ans.CNAMEs[0] != "d111111abcdef8.cloudfront.net" {
		t.Errorf("CNAMEs = %v", ans.CNAMEs)
	}
}

// A name that does not exist is an answer, not a failure, and is not retried.
func TestResolversTreatNXDOMAINAsAnAnswer(t *testing.T) {
	f := &fakeWorld{
		bySubnet:   func(string, string) answer { return answer{rcode: 3} },
		byLocation: func(string, string) answer { return answer{rcode: 3} },
	}
	v := world(t, f, &recordingProber{})

	if ans, err := v.bySubnet.resolveFrom("nope.example", "3.80.0.0/24"); err != nil || len(ans.Addrs) != 0 {
		t.Errorf("subnet resolver: %v, %v; want an empty answer and no error", ans, err)
	}
	if ans, err := v.byLocation.resolveAt(v.resolvers[0].Resolver, "nope.example"); err != nil || len(ans.Addrs) != 0 {
		t.Errorf("located resolver: %v, %v; want an empty answer and no error", ans, err)
	}
	if f.subnetQueries != 1 || f.locationQueries != 1 {
		t.Errorf("%d and %d queries sent, want 1 each: a definite answer needs no retry",
			f.subnetQueries, f.locationQueries)
	}
}

// Transient failures are retried, a bounded number of times: a public
// resolver under load should not turn into missing data, and should not be
// hammered either.
func TestResolversRetryTransientFailures(t *testing.T) {
	var n int64
	q, _ := dnsQuery("example.com")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wire := r.URL.Query().Get("dns") != ""
		switch atomic.AddInt64(&n, 1) {
		case 1:
			w.WriteHeader(http.StatusTooManyRequests)
		case 2: // SERVFAIL
			if wire {
				w.Write(dnsReply(q, rcodeServFail, nil, nil))
			} else {
				fmt.Fprint(w, `{"Status":2}`)
			}
		default:
			if wire {
				w.Write(dnsReply(q, 0, nil, []string{"198.51.100.7"}))
			} else {
				fmt.Fprint(w, `{"Status":0,"Answer":[{"type":1,"data":"198.51.100.7"}]}`)
			}
		}
	}))
	defer srv.Close()

	sub := newSubnetResolver(srv.URL, 4, 5*time.Second)
	sub.backoff = time.Millisecond
	if ans, err := sub.resolveFrom("example.com", "3.80.0.0/24"); err != nil || len(ans.Addrs) != 1 {
		t.Errorf("subnet resolver gave up after transient failures: %v, %v", ans, err)
	}
	if n != 3 {
		t.Errorf("%d attempts, want 3", n)
	}

	n = 0
	loc := newLocalResolver(2, 5*time.Second)
	loc.backoff = time.Millisecond
	if ans, err := loc.resolveAt(srv.URL, "example.com"); err != nil || len(ans.Addrs) != 1 {
		t.Errorf("located resolver gave up after transient failures: %v, %v", ans, err)
	}
	if n != 3 {
		t.Errorf("%d attempts, want 3", n)
	}
}

func TestResolversGiveUp(t *testing.T) {
	var n int64
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()

	sub := newSubnetResolver(down.URL, 4, 5*time.Second)
	sub.backoff = time.Millisecond
	if _, err := sub.resolveFrom("example.com", "3.80.0.0/24"); err == nil {
		t.Error("a resolver that never answers must produce an error")
	}
	if n != 3 {
		t.Errorf("%d attempts, want exactly 3: bounded retries against someone else's service", n)
	}

	// Garbage is not transient and is not retried.
	n = 0
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&n, 1)
		fmt.Fprint(w, `<html>not a DNS answer</html>`)
	}))
	defer bad.Close()
	sub = newSubnetResolver(bad.URL, 4, 5*time.Second)
	if _, err := sub.resolveFrom("example.com", "3.80.0.0/24"); err == nil {
		t.Error("malformed JSON must produce an error")
	}
	loc := newLocalResolver(2, 5*time.Second)
	if _, err := loc.resolveAt(bad.URL, "example.com"); err == nil {
		t.Error("a malformed DNS message must produce an error")
	}
	if n != 2 {
		t.Errorf("%d attempts on garbage, want 1 per resolver", n)
	}
}

// ---- the check ----

// Steered by client subnet, as CloudFront is: each subnet is handed its own
// edge, and one of them answers differently from the rest.
func TestCheckSteeredBySubnet(t *testing.T) {
	edge := map[string]string{}
	for i, rg := range SubnetRegions {
		edge[rg.Subnet] = fmt.Sprintf("198.51.100.%d", 10+i)
	}
	// Two regions share an edge, as neighbouring regions often do.
	edge[SubnetRegions[1].Subnet] = edge[SubnetRegions[0].Subnet]

	f := &fakeWorld{
		bySubnet: func(name, subnet string) answer {
			return answer{cnames: []string{"d111111abcdef8.cloudfront.net."}, addrs: []string{edge[subnet]}}
		},
		byLocation: func(name, code string) answer {
			return answer{cnames: []string{"d111111abcdef8.cloudfront.net."}, addrs: []string{"198.51.100.200"}}
		},
	}
	p := &recordingProber{fallback: EdgePQ, outcome: map[string]string{edge[SubnetRegions[4].Subnet]: EdgeNoPQ}}
	rc := world(t, f, p).Check("www.example.com", "443", 0x11EC, time.Second)

	if !rc.Varies {
		t.Fatal("Varies = false; the subnets were handed different addresses")
	}
	if rc.Regions != len(SubnetRegions)+ScoutCount {
		t.Errorf("Regions = %d, want %d", rc.Regions, len(SubnetRegions)+ScoutCount)
	}
	// The subnets already differ, so only the scouts are asked: nine regional
	// views are in hand and the other resolvers are spared.
	if int(f.locationQueries) != ScoutCount {
		t.Errorf("%d located resolvers asked, want only the %d scouts", f.locationQueries, ScoutCount)
	}
	wantEdges := len(SubnetRegions) - 1 + 1 // one shared; plus the scouts' common edge
	if rc.Edges != wantEdges || len(p.calls) != wantEdges {
		t.Errorf("Edges = %d with %d probes, want %d: a shared edge is probed once",
			rc.Edges, len(p.calls), wantEdges)
	}
	if rc.PQ != wantEdges-1 || rc.NoPQ != 1 || rc.Unknown != 0 {
		t.Errorf("PQ/NoPQ/Unknown = %d/%d/%d, want %d/1/0", rc.PQ, rc.NoPQ, rc.Unknown, wantEdges-1)
	}
	if rc.ByRegion[SubnetRegions[4].Code] != EdgeNoPQ {
		t.Errorf("region %s = %q, want no-pq", SubnetRegions[4].Code, rc.ByRegion[SubnetRegions[4].Code])
	}
	if rc.ByRegion[SubnetRegions[0].Code] != EdgePQ || rc.ByRegion[SubnetRegions[1].Code] != EdgePQ {
		t.Error("regions sharing an edge must both carry its outcome")
	}
	if len(rc.ByRegion) != rc.Regions {
		t.Errorf("ByRegion has %d entries for %d regions", len(rc.ByRegion), rc.Regions)
	}
	if strings.Join(rc.Providers, ",") != "AWS CloudFront" {
		t.Errorf("Providers = %v, want [AWS CloudFront] from the CNAME chain", rc.Providers)
	}

	// The probe goes to the regional address but asks for the site by name,
	// starting with the group the original measurement found.
	if !p.sni["www.example.com"] || len(p.sni) != 1 {
		t.Errorf("SNI used: %v, want only the hostname", p.sni)
	}
	if !p.hints[0x11EC] || len(p.hints) != 1 {
		t.Errorf("hints used: %v, want the original group", p.hints)
	}

	// No address may reach the stored result.
	buf, _ := json.Marshal(rc)
	if ipv4Pattern.Match(buf) {
		t.Errorf("stored regional result contains an address: %s", buf)
	}
}

// Steered by resolver location, as Akamai is. The name server ignores the
// subnet, so all nine subnet answers are one answer repeated; only resolvers
// that are somewhere else are told something else.
func TestCheckSteeredByResolverLocation(t *testing.T) {
	f := &fakeWorld{
		bySubnet: same("198.51.100.1"),
		byLocation: func(name, code string) answer {
			for i, rg := range ResolverRegions {
				if rg.Code == code {
					return answer{
						cnames: []string{"www.example.com.edgekey.net.", "e1.a.akamaiedge.net."},
						addrs:  []string{fmt.Sprintf("198.51.100.%d", 50+i)},
					}
				}
			}
			return answer{}
		},
	}
	p := &recordingProber{fallback: EdgeNoPQ}
	rc := world(t, f, p).Check("www.example.com", "443", 0, time.Second)

	if !rc.Varies {
		t.Fatal("Varies = false; resolvers in different places were handed different addresses")
	}
	// Once the scouts disagree, every located resolver is asked.
	if int(f.locationQueries) != len(ResolverRegions) {
		t.Errorf("%d located resolvers asked, want all %d", f.locationQueries, len(ResolverRegions))
	}
	// The subnet answers are set aside: one answer under nine region names
	// would claim nine regional observations that were never made.
	if rc.Regions != len(ResolverRegions) {
		t.Errorf("Regions = %d, want %d: only the located resolvers are regional evidence here",
			rc.Regions, len(ResolverRegions))
	}
	for _, rg := range SubnetRegions {
		if _, ok := rc.ByRegion[rg.Code]; ok {
			t.Errorf("subnet region %s is recorded although the name server ignored the subnet", rg.Code)
		}
	}
	for _, a := range p.calls {
		if a == "198.51.100.1" {
			t.Error("the subnet resolver's own answer was probed and counted as a regional edge")
		}
	}
	if rc.Edges != len(ResolverRegions) || rc.NoPQ != len(ResolverRegions) {
		t.Errorf("Edges/NoPQ = %d/%d, want %d of each", rc.Edges, rc.NoPQ, len(ResolverRegions))
	}
	if strings.Join(rc.Providers, ",") != "Akamai" {
		t.Errorf("Providers = %v, want [Akamai]", rc.Providers)
	}
}

// Anycast, as Cloudflare is: one address for everyone, even though the name
// server marks its answer as specific to the client subnet. Believing that
// mark was a real bug in the first version of this check: it counted one
// address nine times and reported nine regions in agreement.
func TestCheckAnycastIsNotRegionalEvidence(t *testing.T) {
	f := &fakeWorld{bySubnet: same("198.51.100.1", "198.51.100.2"), byLocation: same("198.51.100.2", "198.51.100.1")}
	p := &recordingProber{fallback: EdgePQ}
	rc := world(t, f, p).Check("example.com", "443", 0, time.Second)

	if rc.Varies {
		t.Error("Varies = true although every region was handed the same addresses")
	}
	if rc.Regions != len(SubnetRegions)+ScoutCount {
		t.Errorf("Regions = %d, want %d", rc.Regions, len(SubnetRegions)+ScoutCount)
	}
	if len(p.calls) != 0 || rc.Edges != 0 || rc.ByRegion != nil {
		t.Errorf("probed %d addresses for an endpoint with nothing regional about it", len(p.calls))
	}
	// And it cost the located resolvers three queries, not thirteen.
	if int(f.locationQueries) != ScoutCount {
		t.Errorf("%d located resolvers asked, want only the %d scouts", f.locationQueries, ScoutCount)
	}
}

// However many addresses the name servers hand out, the number probed for one
// endpoint is bounded.
func TestCheckBoundsEdgesProbed(t *testing.T) {
	var n int64
	unique := func(string, string) answer {
		return answer{addrs: []string{fmt.Sprintf("198.51.100.%d", atomic.AddInt64(&n, 1))}}
	}
	f := &fakeWorld{bySubnet: unique, byLocation: unique}
	p := &recordingProber{fallback: EdgePQ}
	v := world(t, f, p)

	// With the built-in tables an endpoint has at most thirteen views, so the
	// bound cannot be reached today. It is there for the day the tables grow,
	// and the test grows them.
	v.subnets = nil
	for i := 0; i < maxEdges+8; i++ {
		v.subnets = append(v.subnets, Region{
			Code: fmt.Sprintf("r%d", i), Name: "invented", Subnet: fmt.Sprintf("203.0.113.%d/32", i),
		})
	}
	rc := v.Check("example.com", "443", 0, time.Second)

	if rc.Regions != maxEdges+8+ScoutCount {
		t.Errorf("Regions = %d, want %d: every region that answered is counted", rc.Regions, maxEdges+8+ScoutCount)
	}
	if rc.Edges != maxEdges || len(p.calls) != maxEdges {
		t.Errorf("Edges = %d with %d probes, want the bound of %d", rc.Edges, len(p.calls), maxEdges)
	}
	if rc.PQ+rc.NoPQ+rc.Unknown != rc.Edges {
		t.Error("edge outcomes do not add up to the edges probed")
	}
	// A region whose edge was not probed has no outcome, rather than a guess.
	if len(rc.ByRegion) != maxEdges {
		t.Errorf("ByRegion has %d entries, want %d: only probed edges have an outcome", len(rc.ByRegion), maxEdges)
	}
}

// The built-in tables stay under the bound, so in practice no region is
// silently left unprobed.
func TestBuiltInTablesFitTheEdgeBound(t *testing.T) {
	if n := len(SubnetRegions) + ScoutCount; n > maxEdges {
		t.Errorf("%d views when the subnets decide, but only %d edges are probed", n, maxEdges)
	}
	if n := len(ResolverRegions); n > maxEdges {
		t.Errorf("%d views when the resolver's location decides, but only %d edges are probed", n, maxEdges)
	}
}

// A site served by one company in some regions and another elsewhere.
func TestCheckMultipleProviders(t *testing.T) {
	f := &fakeWorld{
		bySubnet: func(name, subnet string) answer {
			if subnet == SubnetRegions[0].Subnet || subnet == SubnetRegions[1].Subnet {
				return answer{cnames: []string{"www.example.com.edgekey.net."}, addrs: []string{"198.51.100.1"}}
			}
			return answer{cnames: []string{"d111111abcdef8.cloudfront.net."}, addrs: []string{"198.51.100.2"}}
		},
		byLocation: same("198.51.100.2"),
	}
	p := &recordingProber{fallback: EdgePQ}
	rc := world(t, f, p).Check("www.example.com", "443", 0, time.Second)
	if strings.Join(rc.Providers, ",") != "AWS CloudFront,Akamai" {
		t.Errorf("Providers = %v, want both, sorted", rc.Providers)
	}
	if !rc.Varies || rc.Edges != 2 {
		t.Errorf("Varies/Edges = %v/%d, want true/2", rc.Varies, rc.Edges)
	}
}

// Resolvers that cannot be reached yield an empty check: not a crash, and not
// a claim.
func TestCheckNoAnswer(t *testing.T) {
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer down.Close()

	v := NewVantage(down.URL, 5*time.Second)
	v.bySubnet.backoff, v.byLocation.backoff = time.Millisecond, time.Millisecond
	v.resolvers = []Region{{Code: "x", Name: "x", Resolver: down.URL}}
	p := &recordingProber{}
	v.probe = p.probe

	rc := v.Check("example.com", "443", 0, time.Second)
	if rc.Regions != 0 || rc.Varies || len(p.calls) != 0 {
		t.Errorf("got %+v after every resolver failed, want an empty result", rc)
	}
}

// One region failing must not hide what the others said.
func TestCheckSurvivesPartialFailure(t *testing.T) {
	f := &fakeWorld{
		bySubnet: func(name, subnet string) answer {
			if subnet == SubnetRegions[2].Subnet {
				return answer{rcode: 3} // nothing for this region
			}
			if subnet == SubnetRegions[0].Subnet {
				return answer{addrs: []string{"198.51.100.1"}}
			}
			return answer{addrs: []string{"198.51.100.2"}}
		},
		byLocation: same("198.51.100.2"),
	}
	p := &recordingProber{fallback: EdgePQ}
	rc := world(t, f, p).Check("example.com", "443", 0, time.Second)
	if rc.Regions != len(SubnetRegions)+ScoutCount-1 {
		t.Errorf("Regions = %d, want %d", rc.Regions, len(SubnetRegions)+ScoutCount-1)
	}
	if _, ok := rc.ByRegion[SubnetRegions[2].Code]; ok {
		t.Error("a region that returned no address was given an outcome")
	}
	if !rc.Varies || rc.Edges != 2 || rc.PQ != 2 {
		t.Errorf("Varies/Edges/PQ = %v/%d/%d, want true/2/2", rc.Varies, rc.Edges, rc.PQ)
	}
}

func TestProviderOf(t *testing.T) {
	for want, chain := range map[string][]string{
		"Akamai":           {"www.example.com.edgekey.net", "e1.a.akamaiedge.net"},
		"Azure Front Door": {"example.trafficmanager.net", "example.azurefd.net"},
		"AWS CloudFront":   {"d111111abcdef8.cloudfront.net"},
		// The far end is unknown, so the nearest known name decides.
		"Fastly": {"example.map.fastly.net", "lb-7.example-hosting.test"},
		"":       {"lb-7.example-hosting.test"},
	} {
		if got := providerOf(chain); got != want {
			t.Errorf("providerOf(%v) = %q, want %q", chain, got, want)
		}
	}
	if got := providerOf(nil); got != "" {
		t.Errorf("providerOf(nil) = %q, want empty", got)
	}
}

func TestGroupID(t *testing.T) {
	if got := GroupID("X25519MLKEM768"); got != 0x11EC {
		t.Errorf("groupID(X25519MLKEM768) = %#x, want 0x11EC", got)
	}
	if got := GroupID(""); got != 0 {
		t.Errorf("groupID of nothing = %#x, want 0", got)
	}
}

// Region codes are written into published data, so they must be unique across
// both tables and each region must be reachable exactly one way.
func TestRegionTables(t *testing.T) {
	seen := map[string]bool{}
	for _, rg := range append(append([]Region{}, SubnetRegions...), ResolverRegions...) {
		if seen[rg.Code] {
			t.Errorf("region code %q is used twice", rg.Code)
		}
		seen[rg.Code] = true
		if rg.Name == "" {
			t.Errorf("region %q has no name", rg.Code)
		}
		if (rg.Subnet == "") == (rg.Resolver == "") {
			t.Errorf("region %q must have a subnet or a resolver, and not both", rg.Code)
		}
	}
	for _, rg := range SubnetRegions {
		if !regexp.MustCompile(`^\d+\.\d+\.\d+\.0/24$`).MatchString(rg.Subnet) {
			t.Errorf("region %q: subnet %q is not a /24", rg.Code, rg.Subnet)
		}
	}
	for _, rg := range ResolverRegions {
		if !strings.HasPrefix(rg.Resolver, "https://") {
			t.Errorf("region %q: resolver %q is not an https URL", rg.Code, rg.Resolver)
		}
	}
	if ScoutCount > len(ResolverRegions) || ScoutCount < 2 {
		t.Errorf("scoutCount = %d with %d resolvers: at least two scouts are needed to disagree",
			ScoutCount, len(ResolverRegions))
	}

	info := NewVantage("", time.Second).Info()
	if info.Resolver != "dns.google" || len(info.Regions) != len(SubnetRegions)+len(ResolverRegions) {
		t.Errorf("vantage info = %+v", info)
	}
}
