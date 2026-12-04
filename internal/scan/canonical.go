package scan

import (
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/kemspotter/kemspotter/internal/version"
)

// Canonical endpoint resolution.
//
// Measuring a bare apex domain understates readiness, badly. Many
// organisations park the apex on a legacy redirector and serve the real site
// from another host: when this was written the apex of several large
// government, banking, university and news sites answered TLS 1.2 while the
// host it redirects to negotiated TLS 1.3. Reporting that one of them cannot
// deploy post-quantum cryptography on the strength of its redirector would be
// wrong.
//
// Nor is it safe to assume the target is www: a university's apex may redirect
// to a host called web.
// The only correct move is to follow the redirect chain the way a browser does
// and assess where it lands.

// Which names belong to one organisation.
//
// A registrable domain is what an organisation registers: example.com, or
// example.co.uk where the registry sells names under co.uk. Telling the two
// apart properly takes the Public Suffix List, which this tool does not carry.
// It approximates in two steps.
//
// The first is a rule of thumb: under a two-letter country code, a
// second-level label that names a kind of registrant (com, co, gov, ac, edu,
// bank and so on) is a registry suffix. The second is a short list of the
// suffixes that rule misses.
//
// A suffix that both miss is taken for one registrable domain, so every name
// under it looks like a single site. That is the unsafe direction: a redirect
// from one registrant to another would be followed as though it stayed inside
// one organisation. An earlier comment here called the failure conservative,
// and it is not. The rule of thumb exists to make that case rare. A suffix
// recognised wrongly costs much less: a redirect is not followed, and the name
// that was asked for is measured.
var genericSecondLevel = map[string]bool{
	"com": true, "co": true, "net": true, "org": true, "or": true, "ne": true,
	"gov": true, "gouv": true, "gob": true, "govt": true, "gv": true, "go": true,
	"edu": true, "ac": true, "sch": true, "res": true, "mil": true, "nic": true,
	"bank": true, "fin": true, "firm": true, "gen": true, "ind": true, "nom": true,
	"int": true, "ltd": true, "plc": true, "me": true, "info": true, "biz": true,
	"web": true, "name": true, "pro": true,
}

var listedSuffixes = map[string]bool{
	"nhs.uk": true, "police.uk": true, "mod.uk": true,
	"ad.jp": true, "ed.jp": true, "gr.jp": true, "lg.jp": true,
	"id.au": true, "asn.au": true, "school.nz": true,
	"re.kr": true, "pe.kr": true, "k12.il": true, "muni.il": true,
	"jus.br": true, "leg.br": true, "mp.br": true,
	"gc.ca": true, "on.ca": true, "qc.ca": true, "bc.ca": true, "ab.ca": true,
}

// isSuffix reports whether name is a registry suffix: a name under which
// other organisations register theirs.
func isSuffix(name string) bool {
	if listedSuffixes[name] {
		return true
	}
	second, top, ok := strings.Cut(name, ".")
	return ok && len(top) == 2 && genericSecondLevel[second]
}

// registrable reduces a hostname to the domain an organisation registers, so
// that a redirect can be judged same-site or not.
func registrable(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return host
	}
	last2 := strings.Join(labels[len(labels)-2:], ".")
	if isSuffix(last2) && len(labels) >= 3 {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return last2
}

// siteOf names the site a host belongs to. For nearly every host that is its
// registrable domain. A few registry suffixes are websites in their own right
// (gov.uk, nhs.uk, gov.sg). Asked for one of those, the site is its www host,
// which is where each of them sends a browser and what registrable makes of
// www.gov.uk. Nothing else under the suffix is taken to be the same site.
//
// An earlier version compared registrable domains only. It would not follow
// such a suffix to its own www host, and judged the site by its redirector
// while a browser sent to the same name was being served by the www host.
func siteOf(host string) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if isSuffix(host) {
		return "www." + host
	}
	return registrable(host)
}

// sameSite reports whether b belongs to the same organisation as a. Being
// wrong here means attributing one operator's cryptography to another, so the
// test is equality of sites rather than a suffix match: a suffix match would
// treat evil-example.com as part of example.com.
func sameSite(a, b string) bool {
	return siteOf(a) == siteOf(b) && siteOf(a) != ""
}

// Canonical is the outcome of following a domain's redirects.
type Canonical struct {
	Host       string   // the host to assess
	Port       string   // the port to assess
	Chain      []string // each hop, for auditability
	Redirected bool     // the assessed host differs from the one asked for
	Downgrade  bool     // some hop sent the browser to plaintext http://
	OffSite    bool     // the chain left the site; it was not followed there

	// Where the two ends of the chain were pinned. Unexported, so the
	// addresses never reach stored output.
	pin  Pinned // the host to assess
	apex Pinned // the host that was asked for
}

// canonical follows up to maxHops same-site redirects from https://host/ and
// reports where a browser would end up, with that host pinned to an address.
//
// Redirects are deliberately not followed by the http.Client: each hop is
// taken by hand so the chain can be recorded, a plaintext downgrade can be
// noticed, and an off-site hop can be refused rather than silently followed.
//
// A redirect that leaves the site is where this stops, on purpose. A browser
// would go on, but the destination may be another organisation's host, and for
// some sites it depends on the country the request comes from. Following it
// would attribute one operator's cryptography to another and write where the
// survey was run from into its own results. The host that was asked for is
// measured, and the fact that it sends visitors elsewhere is counted.
//
// The error, if any, is why the host to assess could not be reached. The
// Canonical is still filled in as far as the chain got.
func (sc *Scanner) canonical(host, port string) (Canonical, error) {
	const maxHops = 4
	out := Canonical{Host: host, Port: port, Chain: []string{host}}

	cur, err := sc.pin(host, port)
	out.pin, out.apex = cur, cur
	if err != nil {
		return out, err
	}
	scheme := "https"

	for hop := 0; hop < maxHops; hop++ {
		loc, ok := redirectTarget(scheme, cur, sc.Timeout)
		if !ok {
			break
		}
		u, err := url.Parse(loc)
		if err != nil {
			break
		}
		// A relative redirect keeps the same host: nothing to resolve.
		if u.Host == "" {
			break
		}
		nextHost := u.Hostname()
		nextPort := u.Port()
		if nextPort == "" {
			nextPort = "443"
			if u.Scheme == "http" {
				nextPort = "80"
			}
		}
		if u.Scheme == "http" {
			out.Downgrade = true
		}
		if !sameSite(host, nextHost) {
			out.OffSite = true
			break
		}
		if strings.EqualFold(nextHost, cur.Host) {
			break // a loop, or only a path change
		}

		// Always assess TLS, even when the redirect pointed at plaintext: the
		// question is what cryptography the host offers, not which scheme this
		// particular redirect named.
		curPort := "443"
		if nextPort != "80" {
			curPort = nextPort
		}
		next, err := sc.pin(nextHost, curPort)
		out.Chain = append(out.Chain, nextHost)
		out.Host, out.Port = nextHost, curPort
		out.Redirected = !strings.EqualFold(nextHost, host)
		out.pin = next
		if err != nil {
			// The redirect names a host that cannot be reached. A browser
			// stops here too.
			return out, err
		}
		cur = next
		scheme = "https"
	}
	return out, nil
}

// redirectTarget returns the Location header of a single request to a pinned
// host, if the response is a redirect.
func redirectTarget(scheme string, p Pinned, timeout time.Duration) (string, bool) {
	tr := PinnedTransport(p)
	defer tr.CloseIdleConnections()

	cl := &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	resp, err := request(cl, p.origin(scheme), p.Host)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 300 || resp.StatusCode > 399 {
		return "", false
	}
	loc := resp.Header.Get("Location")
	return loc, loc != ""
}

// request issues a HEAD and falls back to GET, because a surprising number of
// production edges answer HEAD with 405 or drop it at the WAF while serving
// GET normally. Without the fallback those hosts yield no headers at all,
// which is a large part of why an earlier version of this tool could not
// identify 20% of its sample.
func request(cl *http.Client, rawURL, sni string) (*http.Response, error) {
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		req, err := http.NewRequest(method, rawURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "*/*")

		resp, err := cl.Do(req)
		if err != nil {
			if method == http.MethodGet {
				return nil, err
			}
			continue
		}
		if method == http.MethodHead && (resp.StatusCode == http.StatusMethodNotAllowed ||
			resp.StatusCode == http.StatusNotImplemented || resp.StatusCode == http.StatusForbidden) {
			resp.Body.Close()
			continue
		}
		return resp, nil
	}
	return nil, errNoResponse
}

// userAgent is how every request this tool makes identifies itself: what it
// is and what it is for, so that an operator who sees it in a log can tell.
// Nothing about the person running it or their network belongs in an outbound
// header.
const userAgent = "kemspotter/" + version.Version + " (post-quantum readiness survey)"

type ConstErr string

func (e ConstErr) Error() string { return string(e) }

const errNoResponse = ConstErr("no response to HEAD or GET")
