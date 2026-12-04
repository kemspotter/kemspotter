package scan

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// TLS terminator fingerprinting.
//
// Post-quantum readiness is overwhelmingly a property of whatever terminates
// TLS rather than of the site behind it: an edge that enables a hybrid group
// covers every customer at once, while a self-hosted server has to be upgraded
// by hand. Attributing the terminator correctly is therefore most of the
// analysis, not decoration on it.
//
// The first version of this read one header, Server, and could not identify
// 20% of its sample, because stripping or rewriting Server is routine. This
// version gathers independent signals and ranks them, which matters because
// they are not equally trustworthy:
//
//	tierDNS     - CNAME and reverse DNS. An operator cannot strip the delegation
//	              that routes traffic to them, so this is near-conclusive.
//	tierVendor  - vendor-specific headers and cookie names (cf-ray, AWSALB,
//	              BIGipServer). Present by function rather than by choice.
//	tierServer  - the Server header. Honest by default, trivially changed.
//
// PRIVACY INVARIANT. Attribution is computed only from *reduced* signals, and
// the reduced signals are exactly what gets stored and published. Raw
// observations are never kept, because they describe the observer as well as
// the observed: a CDN request id ends in the code of the edge location that
// answered, reverse DNS names embed the same code, latency-routed CNAMEs name
// the region nearest the client, and a few Server headers carry it too. A
// survey that published those would be publishing roughly where it was run
// from. An earlier version of this tool did exactly that, which is why the
// reduction below exists and why rules can only ever see what survives it.
//
// The same reduction drops version numbers from Server. A banner such as
// "Apache/2.2.15" attached to a named host is the start of a target list, and
// this project publishes adoption status, never that.
const (
	tierServer = iota + 1
	tierVendor
	tierDNS
)

// Signals is the raw observation of one endpoint. It lives only long enough
// to be reduced.
type Signals struct {
	CNAME       string
	PTR         []string
	CertIssuer  string
	Headers     http.Header
	CookieNames []string
	Status      int

	// NameOK is true when the server presented a certificate covering the
	// name it was asked for. Until a server has shown that much, a DNS name
	// seen on the way to it may belong to whoever answered in the site's
	// place, so the reduction keeps only names a rule already knows.
	NameOK bool
}

// StoredSignals is the location-free reduction of Signals: the only form that
// rules consult and the only form written to disk. Because attribution is a
// pure function of this struct, a published dataset can be re-attributed with
// improved rules without scanning anyone again.
type StoredSignals struct {
	// CNAME and PTR keep only the suffix a rule matched ("*.edgekey.net"), or
	// failing that the registrable domain. The left-hand labels are where
	// edge-location codes live, so they are never kept. A registrable domain
	// no rule knows is kept only for a server that proved its name, and at
	// most MaxPTR reverse names are kept for any endpoint.
	CNAME string   `json:"cname,omitempty"`
	PTR   []string `json:"ptr,omitempty"`

	// Server keeps product names only: no versions, no parenthesised parts,
	// nothing from the first digit-bearing segment onward.
	Server string `json:"server,omitempty"`

	// Headers lists the *names* of vendor headers that were present. Values
	// are request ids and are never kept.
	Headers []string `json:"headers,omitempty"`

	// Via lists which known proxy products the Via header named. The header
	// itself often contains the hostname of the answering edge.
	Via []string `json:"via,omitempty"`

	// Cookies lists matched load-balancer cookie prefixes ("BIGipServer*").
	// Application cookies are not recorded at all.
	Cookies []string `json:"cookies,omitempty"`

	Issuer string `json:"issuer,omitempty"`
	Status int    `json:"status,omitempty"`
}

// Attribution separates the two layers that matter, because a site can be
// Cloudflare in front of nginx and only the outer one terminates TLS.
type Attribution struct {
	Terminator string   `json:"terminator"`
	Edge       string   `json:"edge,omitempty"`
	Software   string   `json:"software,omitempty"`
	Confidence string   `json:"confidence"`
	Evidence   []string `json:"evidence,omitempty"`
}

type rule struct {
	stack string
	tier  int
	match func(*StoredSignals) (bool, string)
}

// The rule constructors register what they look for, so that the reduction
// knows which suffixes, header names, Via products and cookie prefixes are
// worth keeping. A signal no rule consults is not stored.
var (
	dnsSuffixes    []string
	vendorHeaders  []string
	viaProducts    []string
	cookiePrefixes []string
	serverSubs     []string
)

// dnsRule matches a CNAME or PTR suffix, the most reliable signal available.
func dnsRule(stack string, suffixes ...string) rule {
	dnsSuffixes = append(dnsSuffixes, suffixes...)
	return rule{stack, tierDNS, func(s *StoredSignals) (bool, string) {
		for _, suf := range suffixes {
			if s.CNAME != "" && strings.HasSuffix(s.CNAME, suf) {
				return true, "CNAME *" + suf
			}
			for _, p := range s.PTR {
				if strings.HasSuffix(p, suf) {
					return true, "PTR *" + suf
				}
			}
		}
		return false, ""
	}}
}

// hdrRule matches the presence of any of several vendor-specific headers.
func hdrRule(stack string, headers ...string) rule {
	for i, h := range headers {
		headers[i] = http.CanonicalHeaderKey(h)
	}
	vendorHeaders = append(vendorHeaders, headers...)
	return rule{stack, tierVendor, func(s *StoredSignals) (bool, string) {
		for _, h := range headers {
			for _, have := range s.Headers {
				if have == h {
					return true, "header " + h
				}
			}
		}
		return false, ""
	}}
}

// viaRule matches a product named in the Via header. A proxy adds Via because
// the HTTP specification tells it to, which makes it a signal present by
// function, like a vendor header.
func viaRule(stack string, products ...string) rule {
	viaProducts = append(viaProducts, products...)
	return rule{stack, tierVendor, func(s *StoredSignals) (bool, string) {
		for _, p := range products {
			for _, have := range s.Via {
				if have == p {
					return true, "Via " + p
				}
			}
		}
		return false, ""
	}}
}

// cookieRule matches a cookie name prefix, which survives header scrubbing
// because the cookie is load-bearing for the device that sets it.
func cookieRule(stack string, prefixes ...string) rule {
	cookiePrefixes = append(cookiePrefixes, prefixes...)
	return rule{stack, tierVendor, func(s *StoredSignals) (bool, string) {
		for _, c := range s.Cookies {
			for _, p := range prefixes {
				if c == p+"*" {
					return true, "cookie " + p + "*"
				}
			}
		}
		return false, ""
	}}
}

// serverRule matches a substring of the Server header.
func serverRule(stack string, subs ...string) rule {
	serverSubs = append(serverSubs, subs...)
	return rule{stack, tierServer, func(s *StoredSignals) (bool, string) {
		sv := strings.ToLower(s.Server)
		if sv == "" {
			return false, ""
		}
		for _, sub := range subs {
			if strings.Contains(sv, sub) {
				return true, "Server: " + s.Server
			}
		}
		return false, ""
	}}
}

// serverWordRule matches a whole word of the Server header, for product names
// too short to be safe as substrings ("ATS" would otherwise match "stats").
func serverWordRule(stack string, words ...string) rule {
	return rule{stack, tierServer, func(s *StoredSignals) (bool, string) {
		for _, have := range strings.Fields(strings.ToLower(s.Server)) {
			for _, w := range words {
				if have == w {
					return true, "Server: " + s.Server
				}
			}
		}
		return false, ""
	}}
}

// edgeRules identify the outermost device terminating TLS.
var edgeRules = []rule{
	// --- DNS: delegation cannot be faked away ---
	dnsRule("Cloudflare", ".cloudflare.net", ".cloudflare.com"),
	dnsRule("Akamai", ".akamaiedge.net", ".akamai.net", ".edgekey.net", ".edgesuite.net",
		".akamaitechnologies.com", ".akamaized.net", ".akadns.net", ".edgekey-staging.net"),
	dnsRule("AWS CloudFront", ".cloudfront.net"),
	dnsRule("AWS ELB", ".elb.amazonaws.com", ".awsglobalaccelerator.com"),
	dnsRule("Fastly", ".fastly.net", ".fastlylb.net"),
	// Azure is several products with different answers to "who sets the TLS
	// policy", so they are kept apart. A customer VM (cloudapp.azure.com) and
	// Traffic Manager (DNS steering only) say nothing about the terminator and
	// are deliberately not rules.
	dnsRule("Azure Front Door", ".azurefd.net", ".azureedge.net", ".t-msedge.net"),
	dnsRule("Azure App Service", ".azurewebsites.net"),
	dnsRule("Azure API Management", ".azure-api.net"),
	// Reverse DNS under googleusercontent.com says only "an address in Google
	// Cloud": it is the same for a load balancer and for a customer's own VM,
	// so, like cloudapp.azure.com, it is not a rule. Google's load balancers
	// are recognised by the Via header they add instead.
	dnsRule("Google", ".googlehosted.com", ".ghs.google.com", ".1e100.net", ".googlesyndication.com"),
	dnsRule("Vercel", ".vercel-dns.com", ".vercel.app", ".vercel-dns-017.com"),
	dnsRule("Netlify", ".netlify.app", ".netlifyglobalcdn.com", ".netlify.com"),
	dnsRule("Imperva", ".incapdns.net", ".impervadns.net", ".incapsula.com"),
	dnsRule("Sucuri", ".sucuri.net"),
	dnsRule("Edgio", ".llnwd.net", ".edgecastcdn.net", ".edgio.net", ".airee.international"),
	dnsRule("Alibaba", ".alikunlun.com", ".aliyuncs.com", ".kunlunar.com", ".kunlunsl.com",
		".alicdn.com", ".aliyun.com"),
	dnsRule("Tencent", ".cdntip.com", ".myqcloud.com", ".qcloudcdn.cn", ".edgeone.ai", ".eo.dnse1.com"),
	dnsRule("Baidu", ".bdydns.com", ".bcebos.com"),
	dnsRule("ChinaCache", ".chinacache.net", ".ccgslb.com", ".ccgslb.net"),
	dnsRule("CDN77", ".cdn77.org", ".cdn77.net"),
	dnsRule("BunnyCDN", ".b-cdn.net"),
	dnsRule("Gcore", ".gcdn.co", ".gcore.lu"),
	dnsRule("StackPath", ".stackpathdns.com", ".stackpathcdn.com"),
	dnsRule("KeyCDN", ".kxcdn.com"),
	dnsRule("DDoS-Guard", ".ddos-guard.net"),
	dnsRule("Qrator", ".qrator.net"),
	dnsRule("ArvanCloud", ".arvancdn.ir", ".arvancdn.com"),
	dnsRule("GitHub Pages", ".github.io"),
	dnsRule("Shopify", ".myshopify.com", ".shopifycloud.com"),
	dnsRule("Squarespace", ".squarespace.com"),
	dnsRule("Automattic", ".wordpress.com", ".wp.com"),
	dnsRule("Wix", ".wixdns.net", ".wixsite.com"),
	dnsRule("Heroku", ".herokudns.com", ".herokuapp.com"),
	dnsRule("Fly.io", ".fly.dev"),
	dnsRule("Render", ".onrender.com"),
	dnsRule("Salesforce", ".salesforce.com", ".force.com", ".exacttarget.com"),

	// --- Vendor headers: present because the device needs them ---
	hdrRule("Cloudflare", "Cf-Ray", "Cf-Cache-Status", "Cf-Apo-Via"),
	hdrRule("AWS CloudFront", "X-Amz-Cf-Id", "X-Amz-Cf-Pop"),
	hdrRule("Akamai", "X-Akamai-Request-Id", "X-Akamai-Transformed", "Akamai-Grn",
		"X-Akamai-Staging", "Akamai-Request-Bc"),
	hdrRule("Fastly", "X-Fastly-Request-Id", "Fastly-Restarts", "X-Timer"),
	hdrRule("Azure Front Door", "X-Azure-Ref", "X-Msedge-Ref", "X-Azure-Fdid"),
	hdrRule("Vercel", "X-Vercel-Id", "X-Vercel-Cache"),
	hdrRule("Netlify", "X-Nf-Request-Id"),
	hdrRule("Fly.io", "Fly-Request-Id"),
	hdrRule("Render", "X-Render-Origin-Server"),
	hdrRule("GitHub", "X-Github-Request-Id"),
	hdrRule("Imperva", "X-Iinfo", "X-Cdn-Provider"),
	hdrRule("Sucuri", "X-Sucuri-Id", "X-Sucuri-Cache"),
	hdrRule("Alibaba", "Eagleid", "X-Swift-Savetime", "X-Swift-Cachetime"),
	hdrRule("Tencent", "X-Nws-Log-Uuid", "X-Daa-Tunnel", "Eo-Log-Uuid", "Eo-Cache-Status"),
	hdrRule("Oracle HTTP Server", "X-Oracle-Dms-Ecid", "X-Oracle-Dms-Rid"),
	hdrRule("Google", "X-Guploader-Uploadid", "X-Goog-Generation"),
	hdrRule("Varnish", "X-Varnish"),
	hdrRule("Kong", "X-Kong-Upstream-Latency", "X-Kong-Proxy-Latency"),
	hdrRule("Envoy", "X-Envoy-Upstream-Service-Time"),

	// --- Via: proxies that name themselves because the protocol asks them to ---
	viaRule("Google Cloud Load Balancing", "google"),
	viaRule("AWS CloudFront", "cloudfront"),
	viaRule("Heroku", "vegur"),

	// --- Cookies set by load balancers and WAFs ---
	cookieRule("F5 BIG-IP", "BIGipServer", "TS01", "f5avr"),
	cookieRule("AWS ELB", "AWSALB", "AWSELB"),
	cookieRule("Imperva", "visid_incap_", "incap_ses_", "nlbi_"),
	cookieRule("Cloudflare", "__cf_bm", "__cfduid", "cf_clearance", "__cfwaitingroom"),
	cookieRule("Akamai", "ak_bmsc", "bm_sz", "_abck", "bm_sv", "akavpau_"),
	cookieRule("Citrix NetScaler", "citrix_ns_id", "NSC_"),
	cookieRule("HAProxy", "X-Mapping-", "SERVERID"),
	cookieRule("Barracuda", "barra_counter_session"),
	cookieRule("Azure Application Gateway", "ApplicationGatewayAffinity"),
	cookieRule("Azure App Service", "ARRAffinity"),
	cookieRule("DDoS-Guard", "__ddg"),

	// --- Server header, for devices that announce themselves ---
	serverRule("Cloudflare", "cloudflare"),
	serverRule("AWS CloudFront", "cloudfront"),
	serverRule("AWS ELB", "awselb"),
	serverRule("AWS S3", "amazons3"),
	serverRule("Akamai", "akamai"),
	serverRule("Fastly", "fastly"),
	serverRule("Azure Front Door", "azurefd"),
	serverRule("Azure Application Gateway", "microsoft-azure-application-gateway"),
	serverRule("Azure Storage", "windows-azure-blob", "windows-azure-web"),
	serverRule("Edgio", "ecacc"),
	serverRule("F5 BIG-IP", "bigip", "big-ip"),
	serverRule("F5 Distributed Cloud", "volt-adc"),
	serverRule("Citrix NetScaler", "netscaler"),
	serverRule("Imperva", "imperva", "incapsula"),
	serverRule("Sucuri", "sucuri"),
	serverRule("Google", "sffe", "esf", "gse"),
	serverRule("Wix", "pepyaka"),
	// Managed edges that announce themselves only here. Leaving them out does
	// not make them unknown: an unrecognised Server name defaults to "a server
	// the operator runs", which is the opposite of what these are.
	serverRule("DDoS-Guard", "ddos-guard"),
	serverRule("Qrator", "qrator"),
	serverRule("ArvanCloud", "arvancloud"),
	serverRule("Tencent", "tencentedgeone", "tencent-cos"),
	serverRule("BunnyCDN", "bunnycdn"),
	serverRule("Myra", "myracloud"),
	serverRule("Hostinger CDN", "hcdn"),
	serverRule("Framer", "framer"),
	serverRule("Atlassian", "atlassianedge"),
}

// softwareRules name the origin or server software, a different question from
// which edge terminates TLS.
var softwareRules = []rule{
	serverRule("OpenResty", "openresty"),
	serverRule("Tengine", "tengine"),
	serverRule("Angie", "angie"),
	serverRule("nginx", "nginx"),
	serverRule("Apache Traffic Server", "trafficserver"),
	serverWordRule("Apache Traffic Server", "ats"),
	serverRule("Tomcat", "tomcat", "coyote"),
	serverRule("Apache", "apache"),
	serverRule("Microsoft IIS", "microsoft-iis"),
	serverRule("LiteSpeed", "litespeed"),
	serverRule("Caddy", "caddy"),
	serverRule("Envoy", "envoy"),
	serverRule("Jetty", "jetty"),
	serverRule("Gunicorn", "gunicorn"),
	serverRule("Kestrel", "kestrel"),
	serverRule("Cowboy", "cowboy"),
	serverRule("Node.js", "express"),
	serverRule("Werkzeug", "werkzeug"),
	serverRule("Google Web Server", "gws"),
	serverRule("Phusion Passenger", "passenger"),
	serverRule("Lighttpd", "lighttpd"),
	serverRule("Varnish", "varnish"),
	serverRule("Squid", "squid"),
}

// StackClasses says who, in practice, decides the TLS configuration. This is
// the distinction the headline rests on, so it is drawn explicitly rather than
// inferred from whether a terminator was identified at all.
//
//	cdn       - a third party terminates TLS and its default moves without the
//	            customer doing anything. Operators of these sites were, or
//	            could be, migrated by someone else's change.
//	appliance - managed or vendor infrastructure whose TLS policy the customer
//	            pins: a load balancer, WAF or reverse proxy. Someone has to
//	            make a decision.
//	software  - a server the operator runs and must upgrade themselves.
//
// The line between the first two is the policy model, not the product
// category. An AWS load balancer keeps the named security policy it was
// created with until somebody changes it; Google's load balancers follow a
// platform default. The first needs a decision and the second does not, so
// they land in different classes although both are "a cloud load balancer".
//
// Varnish, Envoy, Kong, Squid and Tengine are deliberately *not* CDNs: they
// are software an operator runs. Counting them as managed would inflate the
// managed bucket with precisely the endpoints that are not.
//
// "GitHub" and "Atlassian" are the edges those companies run for their own
// properties. A site hosted *on* GitHub Pages shows Fastly's signals as well
// and is attributed there; the company's own site is its own to configure, so
// it counts as operator-run.
var StackClasses = map[string]string{
	"Cloudflare": "cdn", "AWS CloudFront": "cdn", "Akamai": "cdn", "Fastly": "cdn",
	"Azure Front Door": "cdn", "Azure App Service": "cdn", "Azure Storage": "cdn",
	"Google": "cdn", "Google Cloud Load Balancing": "cdn", "Vercel": "cdn", "Netlify": "cdn",
	"Imperva": "cdn", "Sucuri": "cdn", "Edgio": "cdn",
	"Alibaba": "cdn", "Tencent": "cdn", "Baidu": "cdn", "ChinaCache": "cdn",
	"CDN77": "cdn", "BunnyCDN": "cdn", "Gcore": "cdn", "StackPath": "cdn",
	"KeyCDN": "cdn", "GitHub Pages": "cdn", "Shopify": "cdn",
	"Squarespace": "cdn", "Automattic": "cdn", "Wix": "cdn", "Heroku": "cdn",
	"Fly.io": "cdn", "Render": "cdn", "Salesforce": "cdn", "AWS S3": "cdn",
	"DDoS-Guard": "cdn", "Qrator": "cdn", "ArvanCloud": "cdn", "Myra": "cdn",
	"Hostinger CDN": "cdn", "Framer": "cdn", "F5 Distributed Cloud": "cdn",

	"AWS ELB": "appliance", "F5 BIG-IP": "appliance", "Citrix NetScaler": "appliance",
	"HAProxy": "appliance", "Barracuda": "appliance", "Envoy": "appliance",
	"Kong": "appliance", "Varnish": "appliance", "Squid": "appliance",
	"Azure Application Gateway": "appliance", "Azure API Management": "appliance",
	"Apache Traffic Server": "appliance",

	"GitHub": "software", "Atlassian": "software", "Oracle HTTP Server": "software",
}

// Classify returns the class of a terminator name, defaulting to software,
// because an unrecognised name is far more often a self-run server announcing
// itself than an unlisted CDN.
func Classify(terminator, edge string) string {
	for _, name := range []string{edge, terminator} {
		if name == "" {
			continue
		}
		if c, ok := StackClasses[name]; ok {
			return c
		}
		// The same product is the same class whether it was recognised by a
		// vendor header or only by its Server header: Varnish is a proxy the
		// operator configures either way.
		if c, ok := StackClasses[strings.TrimSuffix(name, " (self-hosted)")]; ok {
			return c
		}
	}
	if terminator == "" || terminator == "unidentified" {
		return "unknown"
	}
	return "software"
}

// ---- reduction ----

var parenthesised = regexp.MustCompile(`\([^)]*\)`)

func asciiLetters(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !('a' <= c && c <= 'z') && !('A' <= c && c <= 'Z') && c != '+' {
			return false
		}
	}
	return true
}

// knownServerWord reports whether a word of a Server header contains a product
// some rule looks for.
func knownServerWord(w string) bool {
	lw := strings.ToLower(w)
	for _, sub := range serverSubs {
		if strings.Contains(lw, sub) {
			return true
		}
	}
	return false
}

// productName reduces one word of a Server header to the product it names. It
// keeps the leading run of segments that are purely alphabetic and stops at
// the first one that is not, which is where versions, build ids and
// edge-location codes begin ("BunnyCDN-XX1-1234" becomes "BunnyCDN"). For a
// product no rule knows, only the first segment is kept: there is no reason to
// trust what follows it.
func productName(w string) string {
	known := knownServerWord(w)
	end, i := 0, 0
	for i < len(w) {
		j := i
		for j < len(w) && w[j] != '-' && w[j] != '_' && w[j] != '.' {
			j++
		}
		seg := w[i:j]
		// A known product may legitimately contain a digit ("AmazonS3").
		if !asciiLetters(seg) && !(known && knownServerWord(seg)) {
			break
		}
		end = j
		if !known {
			break
		}
		i = j + 1
	}
	return w[:end]
}

// SanitizeServer reduces a Server header to product names: no versions, no
// parenthesised remarks, no build or location codes.
func SanitizeServer(v string) string {
	v = parenthesised.ReplaceAllString(v, " ")
	if i := strings.IndexByte(v, '('); i >= 0 {
		v = v[:i] // an unbalanced remainder
	}
	var words []string
	for _, w := range strings.FieldsFunc(v, func(r rune) bool {
		return r == ' ' || r == '\t' || r == '"' || r == '\'' || r == ',' || r == ';' || r == ':'
	}) {
		if i := strings.IndexByte(w, '/'); i >= 0 {
			w = w[:i]
		}
		if p := productName(w); p != "" {
			words = append(words, p)
		}
		if len(words) == 3 {
			break
		}
	}
	out := strings.Join(words, " ")
	if len(out) > 48 {
		out = out[:48]
	}
	return out
}

// ReduceDNS keeps the suffix of a DNS name that a rule matches, or else its
// registrable domain, and says which of the two it was. Everything to the
// left is discarded: that is where edge-location and region codes are found.
func ReduceDNS(name string) (reduced string, known bool) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if name == "" {
		return "", false
	}
	best := ""
	for _, suf := range dnsSuffixes {
		if strings.HasSuffix(name, suf) && len(suf) > len(best) {
			best = suf
		}
	}
	if best != "" {
		return "*" + best, true
	}
	if reg := registrable(name); strings.Contains(reg, ".") {
		return "*." + reg, false
	}
	return "", false
}

// ReduceDNSName is ReduceDNS for callers that do not care which it was.
func ReduceDNSName(name string) string {
	r, _ := ReduceDNS(name)
	return r
}

// MaxPTR bounds the reverse names kept for one endpoint. A single address can
// reverse-resolve to hundreds of names, and past the first few they say
// nothing more about who operates it.
const MaxPTR = 3

// reduceVia returns which known proxy products a Via header names.
func reduceVia(values []string) []string {
	joined := strings.ToLower(strings.Join(values, ", "))
	if joined == "" {
		return nil
	}
	var out []string
	for _, p := range viaProducts {
		if strings.Contains(joined, p) {
			out = appendUnique(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func IsVendorHeader(name string) bool {
	for _, h := range vendorHeaders {
		if h == name {
			return true
		}
	}
	return false
}

// reduce converts raw observations into the location-free form that is
// stored. Nothing that fails to survive this function can influence an
// attribution or reach disk.
func (s *Signals) reduce() *StoredSignals {
	// A name no rule knows is kept only when the server proved it serves the
	// name it was asked for. Otherwise it may be the name of whatever answered
	// instead, and that can be the access provider of whoever ran the scan.
	keep := func(name string) (string, bool) {
		r, known := ReduceDNS(name)
		if r == "" || (!known && !s.NameOK) {
			return "", false
		}
		return r, known
	}

	st := &StoredSignals{
		Server: SanitizeServer(s.Headers.Get("Server")),
		Via:    reduceVia(s.Headers.Values("Via")),
		Issuer: s.CertIssuer,
		Status: s.Status,
	}
	st.CNAME, _ = keep(s.CNAME)

	// Names a rule recognises first, so the bound never discards the one
	// that identifies the operator in favour of one that does not.
	var knownPTR, otherPTR []string
	for _, p := range s.PTR {
		r, known := keep(p)
		switch {
		case r == "":
		case known:
			knownPTR = appendUnique(knownPTR, r)
		default:
			otherPTR = appendUnique(otherPTR, r)
		}
	}
	sort.Strings(knownPTR)
	sort.Strings(otherPTR)
	for _, r := range append(knownPTR, otherPTR...) {
		if len(st.PTR) < MaxPTR {
			st.PTR = appendUnique(st.PTR, r)
		}
	}
	for _, h := range vendorHeaders {
		if s.Headers.Get(h) != "" {
			st.Headers = appendUnique(st.Headers, h)
		}
	}
	for _, c := range s.CookieNames {
		for _, p := range cookiePrefixes {
			if strings.HasPrefix(c, p) {
				st.Cookies = appendUnique(st.Cookies, p+"*")
			}
		}
	}
	sort.Strings(st.PTR)
	sort.Strings(st.Headers)
	sort.Strings(st.Cookies)
	return st
}

// empty reports whether nothing at all was observed, which distinguishes "this
// endpoint reveals nothing" from "the observation failed".
func (st *StoredSignals) empty() bool {
	return st == nil || (st.CNAME == "" && len(st.PTR) == 0 && st.Server == "" &&
		len(st.Headers) == 0 && len(st.Via) == 0 && len(st.Cookies) == 0 &&
		st.Issuer == "" && st.Status == 0)
}

// collectSignals observes one endpoint at the address it was pinned to. The
// reverse lookup runs on its own goroutine and hands back a finished value, so
// a lookup that outlives the deadline cannot write to a struct the caller has
// already moved on with.
func collectSignals(p Pinned, dns NameResolver, timeout time.Duration) *Signals {
	s := &Signals{Headers: http.Header{}}
	s.CNAME = attributableCNAME(p.CNAMEs)

	if p.IP != "" && dns != nil {
		ch := make(chan []string, 1)
		go func() { ch <- dns.Reverse(p.IP) }()
		select {
		case s.PTR = <-ch:
		case <-time.After(timeout):
		}
	}

	// TLS: the certificate issuer, and whether the certificate is for this name.
	d := newDialer(timeout)
	if c, err := tls.DialWithDialer(d, "tcp", p.addr(), &tls.Config{
		ServerName:         p.Host,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}); err == nil {
		st := c.ConnectionState()
		if len(st.PeerCertificates) > 0 {
			leaf := st.PeerCertificates[0]
			s.NameOK = leaf.VerifyHostname(p.Host) == nil
			if len(leaf.Issuer.Organization) > 0 {
				s.CertIssuer = leaf.Issuer.Organization[0]
			} else {
				s.CertIssuer = leaf.Issuer.CommonName
			}
		}
		c.Close()
	}

	// HTTP headers and cookie names.
	tr := PinnedTransport(p)
	defer tr.CloseIdleConnections()
	cl := &http.Client{
		Transport:     tr,
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	if resp, err := request(cl, p.origin("https"), p.Host); err == nil {
		defer resp.Body.Close()
		s.Headers = resp.Header
		s.Status = resp.StatusCode
		for _, c := range resp.Cookies() {
			s.CookieNames = append(s.CookieNames, c.Name)
		}
	}
	return s
}

// Identify applies every rule to the stored signals and keeps the
// best-supported answer, rather than returning on the first match. Two
// independent mid-tier signals are treated as more trustworthy than one, which
// is what distinguishes "high" from "medium" confidence below.
func Identify(s *StoredSignals) Attribution {
	a := Attribution{Confidence: "none", Terminator: "unidentified"}
	if s == nil {
		return a
	}

	type hit struct {
		stack    string
		tier     int
		evidence string
	}
	var hits []hit
	for _, r := range edgeRules {
		if ok, ev := r.match(s); ok {
			hits = append(hits, hit{r.stack, r.tier, ev})
		}
	}

	// Software is reported separately and never decides the terminator.
	for _, r := range softwareRules {
		if ok, ev := r.match(s); ok {
			a.Software = r.stack
			a.Evidence = append(a.Evidence, ev)
			break
		}
	}

	if len(hits) > 0 {
		// Prefer the highest tier; among equals, prefer the stack with the
		// most independent evidence.
		count := map[string]int{}
		best := map[string]int{}
		for _, h := range hits {
			count[h.stack]++
			if h.tier > best[h.stack] {
				best[h.stack] = h.tier
			}
		}
		stacks := make([]string, 0, len(count))
		for st := range count {
			stacks = append(stacks, st)
		}
		sort.Slice(stacks, func(i, j int) bool {
			if best[stacks[i]] != best[stacks[j]] {
				return best[stacks[i]] > best[stacks[j]]
			}
			if count[stacks[i]] != count[stacks[j]] {
				return count[stacks[i]] > count[stacks[j]]
			}
			return stacks[i] < stacks[j]
		})
		winner := stacks[0]
		a.Edge = winner
		a.Terminator = winner

		for _, h := range hits {
			if h.stack == winner {
				a.Evidence = appendUnique(a.Evidence, h.evidence)
			}
		}
		switch {
		case best[winner] >= tierDNS:
			a.Confidence = "high"
		case best[winner] >= tierVendor && count[winner] >= 2:
			a.Confidence = "high"
		case best[winner] >= tierVendor:
			a.Confidence = "medium"
		default:
			a.Confidence = "low"
		}

		// Record a genuine disagreement rather than hiding it: two different
		// high-tier stacks usually means a CDN in front of another CDN.
		if len(stacks) > 1 && best[stacks[1]] >= tierVendor {
			a.Evidence = append(a.Evidence, "also matched "+stacks[1])
		}
		return a
	}

	// No edge identified. Fall back to the server software, which at least
	// distinguishes self-hosted from managed.
	if a.Software != "" {
		a.Terminator = a.Software + " (self-hosted)"
		a.Confidence = "low"
		return a
	}

	// Last resort: report what little was seen, so the bucket is auditable
	// instead of merely "unknown". A header that is present and names nothing
	// stays on record as evidence but is not promoted to a terminator: one
	// very large retailer answers "Server: Server".
	if s.Server != "" {
		a.Evidence = append(a.Evidence, "Server: "+s.Server)
		if !placeholderServer[strings.ToLower(s.Server)] {
			a.Terminator = s.Server
			a.Confidence = "low"
		}
		return a
	}
	if s.Issuer != "" {
		a.Evidence = append(a.Evidence, "issuer "+s.Issuer)
	}
	if s.CNAME != "" {
		a.Evidence = append(a.Evidence, "CNAME "+s.CNAME)
	}
	for _, p := range s.PTR {
		a.Evidence = append(a.Evidence, "PTR "+p)
	}
	if s.Status != 0 {
		a.Evidence = append(a.Evidence, fmt.Sprintf("HTTP %d, no Server header", s.Status))
	}
	return a
}

// placeholderServer lists Server values that say only that there is a server.
var placeholderServer = map[string]bool{
	"server": true, "web": true, "webserver": true, "web server": true, "website": true,
	"http": true, "https": true, "unknown": true, "undefined": true, "none": true,
	"null": true, "hidden": true, "private": true, "secure": true, "na": true,
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

// fingerprint observes, reduces and attributes one endpoint.
func fingerprint(p Pinned, dns NameResolver, timeout time.Duration) (Attribution, *StoredSignals) {
	st := collectSignals(p, dns, timeout).reduce()
	return Identify(st), st
}
