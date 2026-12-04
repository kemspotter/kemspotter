package scan

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Where names are resolved, and why every connection is pinned.
//
// A measurement is of a server. Which server answers for a name is decided by
// a resolver, and the resolver a machine is handed by its access network does
// not always tell the truth: it answers for blocked sites with the address of
// a notice page, for mistyped names with a search page, and behind a captive
// portal for everything. A scanner that asks that resolver and then measures
// whatever it is pointed at will, some of the time, measure the access
// network and file the result under the site's name.
//
// That is not hypothetical. An earlier run of this survey did it to two
// domains: the provider's notice page answered in their place, speaks nothing
// newer than TLS 1.2, and so one of them, a large exchange that negotiates a
// hybrid group for everybody else, was reported as unable to migrate at all.
// The stored evidence for both rows also named the provider, which is to say
// it published where the survey had been run from.
//
// Two rules follow, and the rest of this file implements them.
//
//  1. In a survey, names are resolved by a public resolver over HTTPS, never by
//     the access network's. The local resolver is still the default when one
//     host is scanned by hand, because that is how names inside a private
//     network are reached.
//
//  2. A name is resolved once and every connection made while assessing it is
//     pinned to that address. The probe, the certificate, the HTTP fingerprint
//     and the redirect all describe the same server, and none of them can be
//     quietly re-pointed halfway through.
//
// A third check costs nothing once those are in place: the certificate the
// server presents either covers the name it was asked for or it does not, and
// that is recorded. A notice page cannot present a certificate for someone
// else's site.
//
// What this does not catch is interference on the path rather than in the
// resolver: a network that resets connections by server name simply makes the
// site unreachable from there, and a proxy that re-signs TLS with its own
// authority defeats any measurement taken from behind it.

// NameResolver turns names into addresses and back.
type NameResolver interface {
	// lookup returns the addresses for host and the CNAME chain behind them.
	Lookup(host string) (DNSAnswer, error)
	// reverse returns the names an address resolves back to.
	Reverse(ip string) []string
	// label names the resolver in a report. It never identifies the local
	// network: the system resolver is called exactly that.
	Label() string
}

// ErrNoAddress is worded so that CoarseErr files it under "dns".
const ErrNoAddress = ConstErr("no such host")

// ---- the access network's resolver ----

type SystemResolver struct{ Timeout time.Duration }

func (r SystemResolver) Lookup(host string) (DNSAnswer, error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()

	ips, err := net.DefaultResolver.LookupIP(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return DNSAnswer{}, ErrNoAddress
	}
	var ans DNSAnswer
	var v6 []string
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			ans.Addrs = append(ans.Addrs, v4.String())
		} else {
			v6 = append(v6, ip.String())
		}
	}
	// IPv4 first, to match the public path, which asks for A records only.
	ans.Addrs = append(ans.Addrs, v6...)

	if cn, err := net.DefaultResolver.LookupCNAME(ctx, host); err == nil {
		cn = strings.ToLower(strings.TrimSuffix(cn, "."))
		if cn != "" && !strings.EqualFold(cn, strings.TrimSuffix(host, ".")) {
			ans.CNAMEs = []string{cn}
		}
	}
	return ans, nil
}

func (r SystemResolver) Reverse(ip string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), r.Timeout)
	defer cancel()
	names, _ := net.DefaultResolver.LookupAddr(ctx, ip)
	return names
}

func (SystemResolver) Label() string { return "the system resolver" }

// ---- a public resolver ----

// PublicResolver asks a public resolver's JSON API, as itself: no client subnet
// is supplied, so the answer is the one this network would ordinarily be
// given, minus anything the access network would have substituted.
type PublicResolver struct {
	api *subnetResolver

	mu    sync.Mutex
	cache map[string]*cachedAnswer
}

type cachedAnswer struct {
	once sync.Once
	ans  DNSAnswer
	err  error
}

func NewPublicResolver(endpoint string, timeout time.Duration) *PublicResolver {
	if endpoint == "" {
		endpoint = DefaultResolver
	}
	return &PublicResolver{
		api:   newSubnetResolver(endpoint, 12, timeout),
		cache: map[string]*cachedAnswer{},
	}
}

// Lookup asks once per name per run. A survey asks about the same host several
// times over - the apex, the redirect back to it, the second sample - and the
// resolver is someone else's service.
//
// What is remembered is an answer: addresses, or that the name has none. A
// resolver that could not be reached, or could not say, has not answered, and
// the next lookup asks again. Otherwise one bad second on this machine's
// connection would mark a site unresolvable for the whole run.
func (r *PublicResolver) Lookup(host string) (DNSAnswer, error) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	r.mu.Lock()
	c := r.cache[host]
	if c == nil {
		c = &cachedAnswer{}
		r.cache[host] = c
	}
	r.mu.Unlock()

	c.once.Do(func() {
		c.ans, c.err = r.api.resolveFrom(host, "")
		switch {
		case c.err != nil:
			r.mu.Lock()
			if r.cache[host] == c {
				delete(r.cache, host)
			}
			r.mu.Unlock()
		case len(c.ans.Addrs) == 0:
			c.err = ErrNoAddress
		}
	})
	return c.ans, c.err
}

func (r *PublicResolver) Reverse(ip string) []string {
	arpa := reverseName(ip)
	if arpa == "" {
		return nil
	}
	recs, err := r.api.query(arpa, "PTR", "")
	if err != nil {
		return nil
	}
	var names []string
	for _, rec := range recs {
		if rec.Type == typePTR {
			names = append(names, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rec.Data)), "."))
		}
	}
	return names
}

func (r *PublicResolver) Label() string { return hostOf(r.api.endpoint) }

// reverseName returns the in-addr.arpa name for an IPv4 address, or "".
func reverseName(ip string) string {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return ""
	}
	return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", v4[3], v4[2], v4[1], v4[0])
}

// hostOf returns the host part of a URL, or the string itself if it has none.
func hostOf(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Host
	}
	return rawURL
}

// ---- pinning ----

// Pinned is a name tied to the one address every connection for it will use.
type Pinned struct {
	Host   string
	Port   string
	IP     string   // empty only when the name could not be resolved
	CNAMEs []string // the chain the resolver followed to reach IP

	// Others are the rest of the addresses in the resolver's answer. Nothing
	// is pinned to them; they are asked one question each, in basis.go.
	Others []string
}

// addr is where to connect. An unresolved name falls back to the name itself,
// so that what follows fails the way it always did rather than panicking.
func (p Pinned) addr() string {
	if p.IP == "" {
		return net.JoinHostPort(p.Host, p.Port)
	}
	return net.JoinHostPort(p.IP, p.Port)
}

// origin is the URL of the pinned host's front page, written the way a browser
// writes it: without the port when it is the scheme's default.
//
// The port in a URL becomes the port in the Host header, and no browser sends
// "example.com:443". Some front ends route on an exact match of that header.
// An earlier version of this tool sent the port, and was answered by their
// fallback for hosts they do not know: one government apex redirected it to a
// maintenance page that visitors are never sent to, and the survey recorded
// the agency as unreachable in one run and as unable to migrate in the next.
func (p Pinned) origin(scheme string) string {
	host := p.Host
	if strings.Contains(host, ":") {
		host = "[" + host + "]" // an IPv6 literal
	}
	usual := "443"
	if scheme == "http" {
		usual = "80"
	}
	if p.Port == "" || p.Port == usual {
		return scheme + "://" + host + "/"
	}
	return scheme + "://" + host + ":" + p.Port + "/"
}

// Scanner carries what every assessment needs: who to ask for addresses, and
// how long to wait.
type Scanner struct {
	DNS     NameResolver
	Timeout time.Duration

	// details asks a scan for what the web page shows and the grade does not
	// use: what the server does with older protocol versions. See protocol.go.
	Details bool
}

// pinCandidates bounds how many of a name's addresses are tried before the
// host is declared unreachable. A browser moves on from a dead address too.
const pinCandidates = 2

// pin resolves host and settles on the first address that accepts a
// connection.
func (sc *Scanner) pin(host, port string) (Pinned, error) {
	p := Pinned{Host: host, Port: port}
	if ip := net.ParseIP(host); ip != nil {
		p.IP = ip.String()
		return p, nil
	}

	ans, err := sc.DNS.Lookup(host)
	if err != nil {
		return p, err
	}
	if len(ans.Addrs) == 0 {
		return p, ErrNoAddress
	}
	p.CNAMEs = ans.CNAMEs

	var last error
	for i, ip := range ans.Addrs {
		if i >= pinCandidates {
			break
		}
		c, err := DialTimeout("tcp", net.JoinHostPort(ip, port), sc.Timeout)
		if err == nil {
			c.Close()
			p.IP = ip
			p.Others = without(ans.Addrs, ip)
			return p, nil
		}
		last = err
	}
	p.IP = ans.Addrs[0]
	return p, last
}

// without returns addrs with every copy of one address removed.
func without(addrs []string, one string) []string {
	var out []string
	for _, a := range addrs {
		if a != one {
			out = append(out, a)
		}
	}
	return out
}

// PinnedTransport returns an HTTP transport whose every connection goes to the
// pinned address, whatever name or port the request URL carries. The name is
// still what is sent as SNI and as the Host header.
func PinnedTransport(p Pinned) *http.Transport {
	tr := &http.Transport{
		TLSClientConfig:   &tls.Config{InsecureSkipVerify: true, ServerName: p.Host},
		DisableKeepAlives: true,
		Proxy:             nil,
	}
	// An unresolved name is dialled as it is, through the same dialer, so
	// that whatever rule is in force applies to it as well.
	tr.DialContext = newDialer(0).DialContext
	if p.IP != "" {
		ip := p.IP
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return newDialer(0).DialContext(ctx, network, net.JoinHostPort(ip, port))
		}
	}
	return tr
}

// attributableCNAME picks the name in a CNAME chain that says most about who
// serves the host: the furthest one a rule recognises, or failing that the far
// end, which is the name actually served.
func attributableCNAME(chain []string) string {
	for i := len(chain) - 1; i >= 0; i-- {
		if _, known := ReduceDNS(chain[i]); known {
			return chain[i]
		}
	}
	if len(chain) == 0 {
		return ""
	}
	return chain[len(chain)-1]
}
