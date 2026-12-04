package scan

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// Regional consistency check.
//
// Every measurement in a survey is taken from one network, and a large
// provider answers each client from an edge near that client. Whether the
// result would have been the same from somewhere else is a fair question, and
// "we only had one vantage point" is a weaker answer than it needs to be.
//
// A provider chooses the edge in one of three ways. They differ in what a
// single observer can do about them, and the first version of this check got
// two of them wrong, so they are spelled out:
//
//   - By the client's subnet. The name server is told which network the
//     question is on behalf of (EDNS Client Subnet, RFC 7871) and answers
//     with a nearby edge. A resolver that accepts a caller-supplied subnet
//     lets the observer ask as Frankfurt or Sao Paulo from anywhere.
//     CloudFront and most geo-aware DNS services work this way.
//
//   - By the resolver's location. The name server ignores any subnet it is
//     handed and answers according to where the *resolver* is. Akamai does
//     this: it disregards the client-subnet option both through a public
//     resolver and when sent directly. The only way to see another region's
//     answer is to ask a resolver that is in that region.
//
//   - Anycast. Every edge announces the same address and the network
//     delivers each client to the nearest one. No question, asked of anyone,
//     returns a second address, so one observer can only ever reach one
//     location. Cloudflare and Fastly work this way. This check can say
//     nothing about their other locations, and the report says so rather
//     than counting them as consistent.
//
// So the check asks both ways - on behalf of nine subnets, and of resolvers
// in other regions - and then looks at what came back rather than at what the
// answers claim about themselves. A name server can mark an answer as
// specific to the client subnet and still hand out the same anycast address
// to everyone; Cloudflare's does. Only regions that were actually handed
// different addresses count as different.
//
// Every address handed out is then probed directly, with the hostname as SNI,
// because which groups an edge server will negotiate does not depend on who
// connects to it.
//
// What is stored is the outcome per region and nothing else. No addresses are
// kept: the ones a provider hands a distant region are of no lasting interest,
// and the ones it hands the observer describe the observer.

// Region is a part of the world to ask on behalf of. It is reached either by
// naming a subnet there to a resolver that accepts one, or by asking a
// resolver that is located there.
type Region struct {
	Code     string `json:"code"`
	Name     string `json:"name"`
	Subnet   string `json:"subnet,omitempty"`
	Resolver string `json:"resolver,omitempty"`
}

// SubnetRegions are /24s inside public cloud regions. Cloud ranges are used
// because they are published, stable, and located unambiguously. All of them
// are always asked: the set does not depend on, and so says nothing about,
// where the survey runs.
var SubnetRegions = []Region{
	{Code: "na-east", Name: "North America, east (N. Virginia)", Subnet: "3.80.0.0/24"},
	{Code: "na-west", Name: "North America, west (Oregon)", Subnet: "34.208.0.0/24"},
	{Code: "eu-west", Name: "Europe, west (Ireland)", Subnet: "34.240.0.0/24"},
	{Code: "eu-central", Name: "Europe, central (Frankfurt)", Subnet: "3.120.0.0/24"},
	{Code: "ap-northeast", Name: "Asia Pacific, north-east (Tokyo)", Subnet: "13.112.0.0/24"},
	{Code: "ap-south", Name: "Asia Pacific, south (Mumbai)", Subnet: "13.232.0.0/24"},
	{Code: "ap-southeast", Name: "Asia Pacific, south-east (Sydney)", Subnet: "13.210.0.0/24"},
	{Code: "sa-east", Name: "South America (Sao Paulo)", Subnet: "18.228.0.0/24"},
	{Code: "af-south", Name: "Africa (Cape Town)", Subnet: "13.244.0.0/24"},
}

// ResolverRegions are public DNS-over-HTTPS resolvers that answer from one
// named city each, as published by their operator (https://dns.sb/doh/). The
// first ScoutCount are far apart and are asked first; the rest are asked only
// if those disagree, so an endpoint that is the same everywhere costs the
// operator three queries rather than thirteen.
var ResolverRegions = []Region{
	{Code: "us-nyc", Name: "New York", Resolver: "https://us-nyc.doh.sb/dns-query"},
	{Code: "de-fra", Name: "Frankfurt", Resolver: "https://de-fra.doh.sb/dns-query"},
	{Code: "jp-nrt", Name: "Tokyo", Resolver: "https://jp-nrt.doh.sb/dns-query"},

	{Code: "us-chi", Name: "Chicago", Resolver: "https://us-chi.doh.sb/dns-query"},
	{Code: "us-sjc", Name: "San Jose", Resolver: "https://us-sjc.doh.sb/dns-query"},
	{Code: "ca-yyz", Name: "Toronto", Resolver: "https://ca-yyz.doh.sb/dns-query"},
	{Code: "uk-lon", Name: "London", Resolver: "https://uk-lon.doh.sb/dns-query"},
	{Code: "nl-ams", Name: "Amsterdam", Resolver: "https://nl-ams.doh.sb/dns-query"},
	{Code: "sg-sin", Name: "Singapore", Resolver: "https://sg-sin.doh.sb/dns-query"},
	{Code: "au-syd", Name: "Sydney", Resolver: "https://au-syd.doh.sb/dns-query"},
	{Code: "in-blr", Name: "Bengaluru", Resolver: "https://in-blr.doh.sb/dns-query"},
	{Code: "kr-sel", Name: "Seoul", Resolver: "https://kr-sel.doh.sb/dns-query"},
	{Code: "hk-hkg", Name: "Hong Kong", Resolver: "https://hk-hkg.doh.sb/dns-query"},
}

const (
	ScoutCount = 3

	// maxEdges bounds how many distinct addresses are probed for one
	// endpoint, whatever the name servers hand out.
	maxEdges = 16
)

// VantageInfo records how a regional check was made, so it can be repeated.
type VantageInfo struct {
	Resolver  string   `json:"resolver"`
	Regions   []Region `json:"regions"`
	CheckedAt string   `json:"checked_at"`
}

// RegionalCheck is the outcome for one endpoint.
type RegionalCheck struct {
	// Regions is how many regions an address was obtained for.
	Regions int `json:"regions"`

	// Varies is true when the regions were not all handed the same
	// addresses. When it is false the endpoint is anycast or hosted in one
	// place, there is nothing regional to probe, and nothing below is set.
	Varies bool `json:"varies"`

	// Edges is the number of distinct addresses probed, and the three
	// counters say how they answered.
	Edges   int `json:"edges,omitempty"`
	PQ      int `json:"pq,omitempty"`
	NoPQ    int `json:"no_pq,omitempty"`
	Unknown int `json:"unknown,omitempty"`

	// ByRegion maps a region code to "pq", "no-pq" or "unknown".
	ByRegion map[string]string `json:"by_region,omitempty"`

	// Providers lists the providers named by the CNAME chains the regions
	// were given. More than one means the site is served by different
	// companies in different places, so even the attribution depends on
	// where you stand.
	Providers []string `json:"providers,omitempty"`
}

const (
	EdgePQ      = "pq"
	EdgeNoPQ    = "no-pq"
	edgeUnknown = "unknown"
)

// DNSAnswer is what a resolver said about one name.
type DNSAnswer struct {
	Addrs  []string // A records, sorted
	CNAMEs []string // the CNAME chain, in order
}

// signature identifies the set of addresses in an answer.
func (a DNSAnswer) signature() string { return strings.Join(a.Addrs, ",") }

var errResolver = errors.New("resolver did not answer")

const (
	rcodeServFail = 2
	typeA         = 1
	typeCNAME     = 5
	typePTR       = 12
)

// retry runs once up to three times, backing off between attempts. The
// resolvers are someone else's service: the retries are bounded and spaced.
func retry[T any](backoff time.Duration, once func() (T, bool, error)) (T, error) {
	var zero T
	var lastErr error = errResolver
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(backoff * time.Duration(1<<uint(attempt-1)))
		}
		ans, again, err := once()
		if err == nil {
			return ans, nil
		}
		lastErr = err
		if !again {
			break
		}
	}
	return zero, lastErr
}

func transient(status int) bool {
	return status == http.StatusTooManyRequests || status >= 500
}

// ---- asking on behalf of a subnet ----

// subnetResolver asks a public resolver's JSON API for the answer a client in
// a given subnet would receive.
type subnetResolver struct {
	endpoint string
	client   *http.Client
	sem      chan struct{} // bounds queries in flight
	backoff  time.Duration
}

const DefaultResolver = "https://dns.google/resolve"

func newSubnetResolver(endpoint string, inFlight int, timeout time.Duration) *subnetResolver {
	return &subnetResolver{
		endpoint: endpoint,
		client:   &http.Client{Timeout: timeout},
		sem:      make(chan struct{}, inFlight),
		backoff:  400 * time.Millisecond,
	}
}

// record is one resource record in a JSON DNS answer.
type record struct {
	Type int    `json:"type"`
	Data string `json:"data"`
}

// query asks for one record type. With a subnet, the resolver answers as it
// would for a client in that subnet; without one, as it would for the caller.
func (r *subnetResolver) query(name, qtype, subnet string) ([]record, error) {
	u := r.endpoint + "?name=" + url.QueryEscape(name) + "&type=" + qtype
	if subnet != "" {
		u += "&edns_client_subnet=" + url.QueryEscape(subnet)
	}
	r.sem <- struct{}{}
	defer func() { <-r.sem }()
	return retry(r.backoff, func() ([]record, bool, error) { return r.once(u) })
}

// resolveFrom returns the A records for host as seen from subnet. A name that
// does not exist is an empty answer, not an error.
func (r *subnetResolver) resolveFrom(host, subnet string) (DNSAnswer, error) {
	recs, err := r.query(host, "A", subnet)
	if err != nil {
		return DNSAnswer{}, err
	}
	return answerOf(recs), nil
}

// answerOf collects the addresses and the CNAME chain from a set of records.
func answerOf(recs []record) DNSAnswer {
	var ans DNSAnswer
	for _, a := range recs {
		switch a.Type {
		case typeA:
			if ip := net.ParseIP(strings.TrimSpace(a.Data)); ip != nil && ip.To4() != nil {
				ans.Addrs = append(ans.Addrs, ip.String())
			}
		case typeCNAME:
			ans.CNAMEs = append(ans.CNAMEs, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a.Data)), "."))
		}
	}
	sort.Strings(ans.Addrs)
	return ans
}

func (r *subnetResolver) once(u string) (recs []record, again bool, err error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/dns-json")

	resp, err := r.client.Do(req)
	if err != nil {
		return nil, true, errResolver
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, transient(resp.StatusCode), fmt.Errorf("resolver returned HTTP %d", resp.StatusCode)
	}

	var body struct {
		Status int      `json:"Status"`
		Answer []record `json:"Answer"`
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, true, errResolver
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, false, errors.New("resolver returned malformed JSON")
	}
	if body.Status == rcodeServFail {
		return nil, true, errors.New("resolver returned SERVFAIL")
	}
	return body.Answer, false, nil
}

// ---- asking a resolver that is located in the region ----

// localResolver asks DNS-over-HTTPS resolvers in the standard wire format
// (RFC 8484), which is what regional public resolvers speak.
type localResolver struct {
	client   *http.Client
	backoff  time.Duration
	inFlight int

	mu   sync.Mutex
	sems map[string]chan struct{} // one per endpoint
}

func newLocalResolver(inFlightPerEndpoint int, timeout time.Duration) *localResolver {
	return &localResolver{
		client:   &http.Client{Timeout: timeout},
		backoff:  400 * time.Millisecond,
		inFlight: inFlightPerEndpoint,
		sems:     map[string]chan struct{}{},
	}
}

func (r *localResolver) sem(endpoint string) chan struct{} {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.sems[endpoint]
	if s == nil {
		s = make(chan struct{}, r.inFlight)
		r.sems[endpoint] = s
	}
	return s
}

// resolveAt returns the A records for host as the resolver at endpoint sees
// them.
func (r *localResolver) resolveAt(endpoint, host string) (DNSAnswer, error) {
	q, err := dnsQuery(host)
	if err != nil {
		return DNSAnswer{}, err
	}
	u := endpoint + "?dns=" + base64.RawURLEncoding.EncodeToString(q)

	s := r.sem(endpoint)
	s <- struct{}{}
	defer func() { <-s }()
	return retry(r.backoff, func() (DNSAnswer, bool, error) { return r.once(u) })
}

func (r *localResolver) once(u string) (ans DNSAnswer, again bool, err error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return ans, false, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/dns-message")

	resp, err := r.client.Do(req)
	if err != nil {
		return ans, true, errResolver
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ans, transient(resp.StatusCode), fmt.Errorf("resolver returned HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return ans, true, errResolver
	}
	addrs, cnames, rcode, err := parseDNSAnswer(raw)
	if err != nil {
		return ans, false, err
	}
	if rcode == rcodeServFail {
		return ans, true, errors.New("resolver returned SERVFAIL")
	}
	sort.Strings(addrs)
	return DNSAnswer{Addrs: addrs, CNAMEs: cnames}, false, nil
}

// dnsQuery builds a query for the A records of name. The id is zero, as
// RFC 8484 recommends, so identical questions are cacheable by the server.
func dnsQuery(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return nil, errors.New("invalid DNS name")
	}
	q := make([]byte, 12, 12+len(name)+6)
	q[2] = 0x01 // recursion desired
	q[5] = 1    // one question
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return nil, errors.New("invalid DNS label")
		}
		q = append(q, byte(len(label)))
		q = append(q, label...)
	}
	q = append(q, 0)
	q = binary.BigEndian.AppendUint16(q, typeA)
	q = binary.BigEndian.AppendUint16(q, 1) // class IN
	return q, nil
}

var errDNS = errors.New("malformed DNS message")

// dnsName reads a possibly compressed name starting at off and returns it
// with the offset just past it in the original position. The message is
// untrusted: every read is bounds-checked and compression pointers are
// followed a bounded number of times, so a crafted loop cannot hang a scan.
func dnsName(msg []byte, off int) (string, int, error) {
	var labels []string
	next := -1 // where reading resumes after the first pointer
	for hops := 0; ; {
		if off >= len(msg) {
			return "", 0, errDNS
		}
		l := int(msg[off])
		switch {
		case l == 0:
			if next < 0 {
				next = off + 1
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		case l&0xC0 == 0xC0:
			if off+1 >= len(msg) {
				return "", 0, errDNS
			}
			if next < 0 {
				next = off + 2
			}
			if hops++; hops > 16 {
				return "", 0, errDNS
			}
			off = (l&0x3F)<<8 | int(msg[off+1])
		case l&0xC0 != 0:
			return "", 0, errDNS // reserved label types
		default:
			if off+1+l > len(msg) {
				return "", 0, errDNS
			}
			labels = append(labels, string(msg[off+1:off+1+l]))
			if len(labels) > 127 {
				return "", 0, errDNS
			}
			off += 1 + l
		}
	}
}

// parseDNSAnswer extracts the A records and CNAME chain from a response.
func parseDNSAnswer(msg []byte) (addrs, cnames []string, rcode int, err error) {
	if len(msg) < 12 {
		return nil, nil, 0, errDNS
	}
	rcode = int(msg[3] & 0x0F)
	qd := int(binary.BigEndian.Uint16(msg[4:]))
	an := int(binary.BigEndian.Uint16(msg[6:]))

	off := 12
	for i := 0; i < qd; i++ {
		_, n, err := dnsName(msg, off)
		if err != nil || n+4 > len(msg) {
			return nil, nil, rcode, errDNS
		}
		off = n + 4
	}
	for i := 0; i < an; i++ {
		_, n, err := dnsName(msg, off)
		if err != nil || n+10 > len(msg) {
			return nil, nil, rcode, errDNS
		}
		typ := binary.BigEndian.Uint16(msg[n:])
		rdlen := int(binary.BigEndian.Uint16(msg[n+8:]))
		rdata := n + 10
		if rdata+rdlen > len(msg) {
			return nil, nil, rcode, errDNS
		}
		switch typ {
		case typeA:
			if rdlen == 4 {
				addrs = append(addrs, net.IP(msg[rdata:rdata+4]).String())
			}
		case typeCNAME:
			target, _, err := dnsName(msg, rdata)
			if err != nil {
				return nil, nil, rcode, errDNS
			}
			cnames = append(cnames, target)
		}
		off = rdata + rdlen
	}
	return addrs, cnames, rcode, nil
}

// ---- probing ----

// edgeProber reports whether the edge at addr offers a hybrid group when asked
// for the site sni. It is a parameter so tests can stand in for the network.
type edgeProber func(addr, sni string, hint uint16, timeout time.Duration) string

// probeEdge is the real prober. The group the original measurement found is
// tried first, which settles the common case in one connection.
//
// An edge is reported as offering no hybrid group only on the strength of an
// answer: every hybrid group refused, at an edge that either accepts the same
// probe for a classical group or completes a handshake below TLS 1.3. Anything
// less is "unknown". The original measurement can settle for a weaker reading
// and say so; a claim that a site behaves differently in another region
// cannot.
func probeEdge(addr, sni string, hint uint16, timeout time.Duration) string {
	if hint != 0 && probeGroup(addr, sni, hint, timeout).Supported {
		return EdgePQ
	}
	found, silent := enumerate(addr, sni, surveyGroups[:3], timeout)
	switch {
	case len(found) > 0:
		return EdgePQ
	case len(silent) > 0:
		return edgeUnknown
	}
	if controlAccepted(addr, sni, timeout) {
		return EdgeNoPQ
	}
	if hs, err := FetchChain(addr, sni, timeout); err == nil && !hs.TLS13 {
		return EdgeNoPQ // nothing newer than TLS 1.2 at this edge
	}
	return edgeUnknown
}

// limited bounds how many edges are probed at once across the whole pass.
func limited(p edgeProber, n int) edgeProber {
	sem := make(chan struct{}, n)
	return func(addr, sni string, hint uint16, timeout time.Duration) string {
		sem <- struct{}{}
		defer func() { <-sem }()
		return p(addr, sni, hint, timeout)
	}
}

// providerOf names the provider a CNAME chain points at, if any rule knows it.
// The chain is read from the far end, since that is the name actually served.
func providerOf(cnames []string) string {
	for i := len(cnames) - 1; i >= 0; i-- {
		red := ReduceDNSName(cnames[i])
		if red == "" {
			continue
		}
		if a := Identify(&StoredSignals{CNAME: red}); a.Edge != "" {
			return a.Edge
		}
	}
	return ""
}

// ---- the check ----

// Vantage is everything needed to ask as other regions.
type Vantage struct {
	bySubnet   *subnetResolver
	byLocation *localResolver
	subnets    []Region
	resolvers  []Region
	scouts     int
	probe      edgeProber
}

func NewVantage(subnetEndpoint string, timeout time.Duration) *Vantage {
	if subnetEndpoint == "" {
		subnetEndpoint = DefaultResolver
	}
	return &Vantage{
		bySubnet:   newSubnetResolver(subnetEndpoint, 12, timeout),
		byLocation: newLocalResolver(3, timeout),
		subnets:    SubnetRegions,
		resolvers:  ResolverRegions,
		scouts:     ScoutCount,
		probe:      limited(probeEdge, 48),
	}
}

func (v *Vantage) Info() *VantageInfo {
	all := append(append([]Region{}, v.subnets...), v.resolvers...)
	return &VantageInfo{
		Resolver: hostOf(v.bySubnet.endpoint), Regions: all,
		CheckedAt: time.Now().UTC().Format("2006-01-02"),
	}
}

type view struct {
	code string
	ans  DNSAnswer
	ok   bool
}

// ask collects one answer per region, concurrently.
func (v *Vantage) ask(host string, rs []Region) []view {
	out := make([]view, len(rs))
	var wg sync.WaitGroup
	for i, rg := range rs {
		wg.Add(1)
		go func(i int, rg Region) {
			defer wg.Done()
			var ans DNSAnswer
			var err error
			if rg.Subnet != "" {
				ans, err = v.bySubnet.resolveFrom(host, rg.Subnet)
			} else {
				ans, err = v.byLocation.resolveAt(rg.Resolver, host)
			}
			out[i] = view{rg.Code, ans, err == nil && len(ans.Addrs) > 0}
		}(i, rg)
	}
	wg.Wait()
	return out
}

func distinctAnswers(views []view) int {
	seen := map[string]bool{}
	for _, w := range views {
		if w.ok {
			seen[w.ans.signature()] = true
		}
	}
	return len(seen)
}

// Check asks for host as every region and, if the regions are handed
// different addresses, probes each of those addresses.
func (v *Vantage) Check(host, port string, hint uint16, timeout time.Duration) *RegionalCheck {
	scouts := v.scouts
	if scouts > len(v.resolvers) {
		scouts = len(v.resolvers)
	}
	first := append(append([]Region{}, v.subnets...), v.resolvers[:scouts]...)
	all := v.ask(host, first)
	views := all

	// Where the subnets all agree and the scouts do not, the resolver's
	// location is what decides the answer. Two things follow. The remaining
	// resolvers are worth asking. And the subnet answers are set aside: they
	// are one answer repeated, the one for wherever the subnet resolver
	// itself happens to sit, and listing it under nine region names would
	// claim nine regional observations that were never made.
	if distinctAnswers(all[:len(v.subnets)]) <= 1 && distinctAnswers(all) > 1 {
		rest := v.ask(host, v.resolvers[scouts:])
		views = append(append([]view{}, all[len(v.subnets):]...), rest...)
		all = append(all, rest...)
	}

	out := &RegionalCheck{}
	providers := map[string]bool{}
	for _, w := range all {
		if w.ok {
			if p := providerOf(w.ans.CNAMEs); p != "" {
				providers[p] = true
			}
		}
	}
	for _, w := range views {
		if w.ok {
			out.Regions++
		}
	}
	for p := range providers {
		out.Providers = append(out.Providers, p)
	}
	sort.Strings(out.Providers)

	// Judged on what came back, never on what an answer says about itself.
	out.Varies = distinctAnswers(views) > 1
	if !out.Varies {
		return out
	}

	// One address per region. Answers are sorted, so regions handed the same
	// set share a representative and are probed once.
	addrOf := map[string]string{}
	var distinct []string
	for _, w := range views {
		if !w.ok {
			continue
		}
		a := w.ans.Addrs[0]
		if !containsString(distinct, a) {
			if len(distinct) >= maxEdges {
				continue // bounded, whatever the name servers hand out
			}
			distinct = append(distinct, a)
		}
		addrOf[w.code] = a
	}

	outcome := make([]string, len(distinct))
	var wg sync.WaitGroup
	for i, a := range distinct {
		wg.Add(1)
		go func(i int, a string) {
			defer wg.Done()
			outcome[i] = v.probe(net.JoinHostPort(a, port), host, hint, timeout)
		}(i, a)
	}
	wg.Wait()

	byAddr := map[string]string{}
	out.Edges = len(distinct)
	for i, a := range distinct {
		byAddr[a] = outcome[i]
		switch outcome[i] {
		case EdgePQ:
			out.PQ++
		case EdgeNoPQ:
			out.NoPQ++
		default:
			out.Unknown++
		}
	}
	out.ByRegion = map[string]string{}
	for code, a := range addrOf {
		out.ByRegion[code] = byAddr[a]
	}
	return out
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// GroupID returns the codepoint for a stored group name, or 0.
func GroupID(name string) uint16 {
	for _, g := range Groups {
		if g.Name == name {
			return g.ID
		}
	}
	return 0
}
