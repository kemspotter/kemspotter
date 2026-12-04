package scan

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"testing"
)

// The class of a terminator decides which side of the report's headline an
// endpoint lands on, so it is tested directly.
func TestClassifyCDNs(t *testing.T) {
	for _, name := range []string{
		"Cloudflare", "AWS CloudFront", "Akamai", "Fastly", "Azure Front Door",
		"Azure App Service", "Google", "Google Cloud Load Balancing", "Vercel",
		"Netlify", "Imperva", "Shopify", "GitHub Pages", "DDoS-Guard", "Qrator",
		"ArvanCloud", "BunnyCDN",
	} {
		if got := Classify(name, name); got != "cdn" {
			t.Errorf("classify(%q) = %q, want cdn", name, got)
		}
	}
}

// Regression test for a real misclassification: Varnish, Envoy, Kong, Squid
// and Tengine are software an operator runs, not managed edges. Counting them
// as managed inflated the managed bucket with exactly the endpoints that are
// not managed, which flattered the headline.
func TestClassifyDoesNotTreatSelfRunProxiesAsCDNs(t *testing.T) {
	for _, name := range []string{"Varnish", "Envoy", "Kong", "Squid", "Apache Traffic Server"} {
		if got := Classify(name, name); got == "cdn" {
			t.Errorf("classify(%q) = cdn; it is software an operator runs", name)
		}
	}
	// Tengine is nginx-derived server software and must not be an edge at all.
	if got := Classify("Tengine", ""); got != "software" {
		t.Errorf("classify(Tengine) = %q, want software", got)
	}
}

// A load balancer is managed infrastructure whose TLS policy the customer
// still chooses. Lumping it with CDNs would hide that distinction, which the
// report calls out explicitly.
func TestClassifyAppliances(t *testing.T) {
	for _, name := range []string{
		"AWS ELB", "F5 BIG-IP", "Citrix NetScaler", "HAProxy", "Barracuda",
		"Azure Application Gateway", "Azure API Management",
	} {
		if got := Classify(name, name); got != "appliance" {
			t.Errorf("classify(%q) = %q, want appliance", name, got)
		}
	}
}

// The same product must land in the same class however it was recognised.
// Varnish seen through its X-Varnish header is an edge named "Varnish";
// Varnish seen only through its Server header is "Varnish (self-hosted)".
// Both are a proxy the operator configures.
func TestClassifySameProductSameClass(t *testing.T) {
	for _, product := range []string{"Varnish", "Squid", "Envoy", "Apache Traffic Server"} {
		edge := Classify(product, product)
		self := Classify(product+" (self-hosted)", "")
		if edge != self {
			t.Errorf("%s: class %q as an edge but %q as self-hosted software", product, edge, self)
		}
	}
	if got := Classify("nginx (self-hosted)", ""); got != "software" {
		t.Errorf("classify(nginx self-hosted) = %q, want software", got)
	}
}

// A company's own edge serving its own properties is operator-run: there is
// no third party whose default could have migrated them.
func TestClassifyFirstPartyEdges(t *testing.T) {
	for _, name := range []string{"GitHub", "Atlassian"} {
		if got := Classify(name, name); got != "software" {
			t.Errorf("classify(%q) = %q, want software", name, got)
		}
	}
}

func TestClassifyDefaultsAndUnknown(t *testing.T) {
	// An unrecognised name is far more often a self-run server announcing
	// itself than an unlisted CDN, so software is the safe default.
	if got := Classify("some-obscure-httpd", ""); got != "software" {
		t.Errorf("classify of an unknown name = %q, want software", got)
	}
	for _, name := range []string{"", "unidentified"} {
		if got := Classify(name, ""); got != "unknown" {
			t.Errorf("classify(%q) = %q, want unknown", name, got)
		}
	}
	// The edge is consulted first: a CDN in front of nginx is a CDN.
	if got := Classify("Cloudflare", "Cloudflare"); got != "cdn" {
		t.Errorf("classify with a CDN edge = %q, want cdn", got)
	}
}

// observe builds a raw observation and reduces it, so tests exercise the same
// path a real scan takes: nothing reaches identify() except through reduce().
// It models the ordinary case, a server that presented a certificate for the
// name it was asked for.
func observe(headers map[string]string, cookies []string, cname string, ptr ...string) *StoredSignals {
	h := http.Header{}
	for k, v := range headers {
		h.Set(k, v)
	}
	raw := &Signals{Headers: h, CookieNames: cookies, CNAME: cname, PTR: ptr, Status: 200, NameOK: true}
	return raw.reduce()
}

// DNS delegation cannot be stripped, so it must outrank a Server header that
// says something else. Otherwise an operator could hide behind a rewritten
// header, which is the failure the first version of this tool suffered from.
func TestIdentifyPrefersDNSOverServerHeader(t *testing.T) {
	got := Identify(observe(map[string]string{"Server": "nginx/1.24.0"}, nil, "example.com.cdn.cloudflare.net"))
	if got.Edge != "Cloudflare" {
		t.Errorf("Edge = %q, want Cloudflare from the CNAME", got.Edge)
	}
	if got.Confidence != "high" {
		t.Errorf("Confidence = %q, want high for a DNS match", got.Confidence)
	}
	// The origin software is still worth reporting, just not as the terminator.
	if got.Software != "nginx" {
		t.Errorf("Software = %q, want nginx", got.Software)
	}
	if got.Terminator != "Cloudflare" {
		t.Errorf("Terminator = %q, want the outermost layer", got.Terminator)
	}
}

func TestIdentifyConfidenceLevels(t *testing.T) {
	// Two independent vendor signals are trusted as much as DNS.
	two := Identify(observe(map[string]string{"Cf-Ray": "0123456789abcdef-ZZZ"}, []string{"__cf_bm"}, ""))
	if two.Edge != "Cloudflare" || two.Confidence != "high" {
		t.Errorf("two vendor signals gave (%q, %q), want (Cloudflare, high)", two.Edge, two.Confidence)
	}

	// One is suggestive but not conclusive.
	one := Identify(observe(map[string]string{"X-Amz-Cf-Id": "opaque"}, nil, ""))
	if one.Edge != "AWS CloudFront" || one.Confidence != "medium" {
		t.Errorf("one vendor signal gave (%q, %q), want (AWS CloudFront, medium)", one.Edge, one.Confidence)
	}

	// A Server header alone is the weakest basis for naming an edge.
	srv := Identify(observe(map[string]string{"Server": "cloudflare"}, nil, ""))
	if srv.Edge != "Cloudflare" || srv.Confidence != "low" {
		t.Errorf("Server header alone gave (%q, %q), want (Cloudflare, low)", srv.Edge, srv.Confidence)
	}
}

// A load-balancer cookie is the signal that rescues hosts which strip every
// header, and it must still produce an attribution.
func TestIdentifyFromLoadBalancerCookie(t *testing.T) {
	f5 := Identify(observe(nil, []string{"BIGipServerpool_www_443"}, ""))
	if f5.Edge != "F5 BIG-IP" {
		t.Errorf("Edge = %q, want F5 BIG-IP from the BIGipServer cookie", f5.Edge)
	}
	if Classify(f5.Terminator, f5.Edge) != "appliance" {
		t.Errorf("an F5 must classify as appliance, got %q", Classify(f5.Terminator, f5.Edge))
	}

	elb := Identify(observe(nil, []string{"AWSALB", "AWSALBCORS"}, ""))
	if elb.Edge != "AWS ELB" {
		t.Errorf("Edge = %q, want AWS ELB", elb.Edge)
	}
}

// Self-hosted software with no edge in front must not be reported as an edge,
// or the managed bucket absorbs it.
func TestIdentifySelfHosted(t *testing.T) {
	got := Identify(observe(map[string]string{"Server": "nginx/1.18.0"}, nil, ""))
	if got.Edge != "" {
		t.Errorf("Edge = %q, want empty for plain nginx", got.Edge)
	}
	if got.Terminator != "nginx (self-hosted)" {
		t.Errorf("Terminator = %q, want nginx (self-hosted)", got.Terminator)
	}
	if Classify(got.Terminator, got.Edge) != "software" {
		t.Error("plain nginx must classify as software")
	}
}

// An endpoint that reveals nothing must say so, and carry whatever was seen,
// rather than being silently bucketed somewhere.
func TestIdentifyUnidentifiedKeepsEvidence(t *testing.T) {
	got := Identify(&StoredSignals{Issuer: "DigiCert Inc", Status: 200})
	if got.Terminator != "unidentified" {
		t.Errorf("Terminator = %q, want unidentified", got.Terminator)
	}
	if got.Confidence != "none" {
		t.Errorf("Confidence = %q, want none", got.Confidence)
	}
	if len(got.Evidence) == 0 {
		t.Error("no evidence recorded; the bucket would not be auditable")
	}
	if Classify(got.Terminator, got.Edge) != "unknown" {
		t.Error("an unidentified terminator must not be counted in any class")
	}
	// Nil signals are an observation that failed, not a crash.
	if got := Identify(nil); got.Terminator != "unidentified" {
		t.Errorf("identify(nil).Terminator = %q, want unidentified", got.Terminator)
	}
}

// Every stack a rule can emit should have a class, or it silently vanishes
// from the headline breakdown.
func TestEveryEdgeRuleStackHasAClass(t *testing.T) {
	software := map[string]bool{}
	for _, r := range softwareRules {
		software[r.stack] = true
	}
	for _, r := range edgeRules {
		if _, ok := StackClasses[r.stack]; !ok && !software[r.stack] {
			t.Errorf("edge rule stack %q has no entry in stackClasses and is not known "+
				"software, so it would default to software without anyone deciding that", r.stack)
		}
	}
}

// Regression test for a second real misclassification. DDoS-Guard, Qrator,
// ArvanCloud and BunnyCDN announce themselves only in the Server header, and
// an unrecognised Server name defaults to "a server the operator runs". They
// were being counted as self-hosted, which hid the fact that some managed
// edges offer no post-quantum key exchange at all.
func TestManagedEdgesKnownOnlyByServerHeader(t *testing.T) {
	for server, want := range map[string]string{
		"ddos-guard":        "DDoS-Guard",
		"QRATOR":            "Qrator",
		"ArvanCloud":        "ArvanCloud",
		"BunnyCDN-XX1-1234": "BunnyCDN",
		"TencentEdgeOne":    "Tencent",
		"volt-adc":          "F5 Distributed Cloud",
	} {
		got := Identify(observe(map[string]string{"Server": server}, nil, ""))
		if got.Edge != want {
			t.Errorf("Server %q: Edge = %q, want %q", server, got.Edge, want)
		}
		if c := Classify(got.Terminator, got.Edge); c != "cdn" {
			t.Errorf("Server %q: class %q, want cdn", server, c)
		}
	}
}

// Short product names must not be matched as substrings. "ATS" is Apache
// Traffic Server; "stats" is not.
func TestShortProductNamesMatchWholeWords(t *testing.T) {
	ats := Identify(observe(map[string]string{"Server": "ATS/9.2.16"}, nil, ""))
	if ats.Software != "Apache Traffic Server" {
		t.Errorf("Server ATS: Software = %q, want Apache Traffic Server", ats.Software)
	}
	other := Identify(observe(map[string]string{"Server": "stats"}, nil, ""))
	if other.Software == "Apache Traffic Server" {
		t.Error(`Server "stats" was matched as Apache Traffic Server`)
	}
}

// Reverse DNS under googleusercontent.com means "an address in Google Cloud",
// which is equally true of a managed load balancer and of a customer's own
// VM. It must not decide the terminator on its own; the Via header a Google
// load balancer adds is what distinguishes the two.
func TestCloudAddressAloneIsNotATerminator(t *testing.T) {
	vm := Identify(observe(map[string]string{"Server": "nginx"}, nil, "", "7.113.0.203.bc.googleusercontent.com"))
	if vm.Edge != "" {
		t.Errorf("a Google Cloud address alone gave Edge %q; it says nothing about who terminates TLS", vm.Edge)
	}
	if vm.Terminator != "nginx (self-hosted)" {
		t.Errorf("Terminator = %q, want nginx (self-hosted)", vm.Terminator)
	}

	lb := Identify(observe(map[string]string{"Server": "nginx", "Via": "1.1 google"}, nil, "",
		"7.113.0.203.bc.googleusercontent.com"))
	if lb.Edge != "Google Cloud Load Balancing" {
		t.Errorf("Via: 1.1 google gave Edge %q, want Google Cloud Load Balancing", lb.Edge)
	}
}

// ---- the privacy invariant ----

// The values a CDN returns describe the observer as well as the endpoint: a
// request id ends in the code of the edge location that answered, and reverse
// DNS names embed the same code. None of it may survive reduction. The
// location code used here is invented ("qqq"), as are the addresses, which
// come from the documentation ranges.
func TestReductionKeepsNoLocationBearingValues(t *testing.T) {
	raw := &Signals{
		CNAME: "www.example.com.edgekey.net",
		PTR: []string{
			"server-203-0-113-7.qqq50.r.cloudfront.net.",
			"a203-0-113-9.deploy.static.akamaitechnologies.com.",
		},
		CertIssuer:  "Example CA",
		CookieNames: []string{"BIGipServerpool_qqq_443", "sessionid", "__cf_bm"},
		Status:      200,
		Headers: http.Header{
			"Cf-Ray":       {"8a1b2c3d4e5f6071-QQQ"},
			"X-Amz-Cf-Pop": {"QQQ50-P1"},
			"X-Amz-Cf-Id":  {"b3BhcXVlLXJlcXVlc3QtaWQ="},
			"Server":       {"ECAcc (qqq/1A2B)"},
			"Via":          {"1.1 4f8d1e.cloudfront.net (CloudFront), 1.1 qqq-edge-7"},
			"X-Served-By":  {"cache-qqq1234-QQQ"},
			"X-Cache":      {"Hit from cloudfront"},
		},
	}
	st := raw.reduce()
	buf, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	stored := string(buf)
	for _, leak := range []string{
		"qqq", "QQQ", // the edge-location code, in every place it appeared
		"203-0-113", "203.0.113", // addresses embedded in reverse DNS
		"8a1b2c", "b3BhcXVl", "4f8d1e", // request ids and edge hostnames
		"1A2B", "sessionid", "pool_", "www.example.com",
	} {
		if strings.Contains(stored, leak) {
			t.Errorf("reduced signals still contain %q:\n%s", leak, stored)
		}
	}

	// And the reduction must not have cost the attribution anything.
	att := Identify(st)
	if att.Edge == "" || att.Confidence != "high" {
		t.Errorf("after reduction: Edge %q at %q confidence; the signals should still identify the edge",
			att.Edge, att.Confidence)
	}
	for _, e := range att.Evidence {
		for _, leak := range []string{"qqq", "QQQ", "203", "8a1b"} {
			if strings.Contains(e, leak) {
				t.Errorf("evidence %q carries a raw value", e)
			}
		}
	}
}

func TestSanitizeServer(t *testing.T) {
	for in, want := range map[string]string{
		"nginx/1.18.0":           "nginx",
		"Apache/2.4.41 (Ubuntu)": "Apache",
		"Apache/2.4.6 (CentOS) OpenSSL/1.0.2k-fips PHP/7.2.34": "Apache OpenSSL PHP",
		"Microsoft-IIS/10.0":                           "Microsoft-IIS",
		"Microsoft-Azure-Application-Gateway/v2":       "Microsoft-Azure-Application-Gateway",
		"Windows-Azure-Blob/1.0 Microsoft-HTTPAPI/2.0": "Windows-Azure-Blob Microsoft",
		"Apache-Coyote/1.1":                            "Apache-Coyote",
		"openresty/1.21.4.1":                           "openresty",
		"awselb/2.0":                                   "awselb",
		"AmazonS3":                                     "AmazonS3",
		"cloudflare":                                   "cloudflare",
		"gws":                                          "gws",
		"Google Frontend":                              "Google Frontend",
		"istio-envoy":                                  "istio-envoy",
		"Jetty(9.4.30.v20200611)":                      "Jetty",
		"ATS/9.2.16":                                   "ATS",
		"Framer/44d49c4":                               "Framer",
		`"ITWorxx CloudStack 1.0"`:                     "ITWorxx CloudStack",

		// Where location codes hide.
		"ECAcc (qqq/1A2B)":  "ECAcc",
		"BunnyCDN-QQ1-1180": "BunnyCDN",
		// An unknown product keeps its first segment only: nothing after it
		// can be trusted not to be a site or cluster code.
		"edge-qqq": "edge",
		"tsa_b":    "tsa",

		// Not product names at all.
		"203.0.113.7":    "",
		"24h.example.vn": "",
		"1234":           "",
		"":               "",
	} {
		got := SanitizeServer(in)
		if got != want {
			t.Errorf("sanitizeServer(%q) = %q, want %q", in, got, want)
		}
		// Reducing twice must change nothing, or re-rendering stored data
		// would slowly eat it.
		if again := SanitizeServer(got); again != got {
			t.Errorf("sanitizeServer is not idempotent: %q -> %q -> %q", in, got, again)
		}
	}
}

func TestReduceDNSName(t *testing.T) {
	for in, want := range map[string]string{
		"www.example.com.edgekey.net.":                       "*.edgekey.net",
		"e1234.dsca.akamaiedge.net":                          "*.akamaiedge.net",
		"server-203-0-113-7.qqq50.r.cloudfront.net":          "*.cloudfront.net",
		"my-lb-123.zz-example-1.elb.amazonaws.com":           "*.elb.amazonaws.com",
		"ec2-203-0-113-7.zz-example-1.compute.amazonaws.com": "*.amazonaws.com",
		"7.113.0.203.bc.googleusercontent.com":               "*.googleusercontent.com",
		"host.example.co.uk":                                 "*.example.co.uk",
		"EXAMPLE.Cdn.Cloudflare.NET":                         "*.cloudflare.net",
		"localhost":                                          "",
		"":                                                   "",
	} {
		got := ReduceDNSName(in)
		if got != want {
			t.Errorf("reduceDNSName(%q) = %q, want %q", in, got, want)
		}
		if again := ReduceDNSName(got); again != got {
			t.Errorf("reduceDNSName is not idempotent: %q -> %q -> %q", in, got, again)
		}
	}
}

// A name no rule knows is the name of *something* on the way to the server.
// For a server that proved it serves the site, that something is the site's
// own infrastructure and worth keeping. For one that did not, it can be the
// access network of whoever ran the scan: a provider's block page is reached
// through a CNAME into the provider's own domain. An earlier version stored
// that name and so published where the survey had been run from.
func TestUnknownDNSNamesNeedNameProof(t *testing.T) {
	blockPage := &Signals{
		CNAME:   "domain.block.access-provider.example",
		PTR:     []string{"notice.access-provider.example."},
		Headers: http.Header{"Server": {"nginx"}},
		Status:  200,
		NameOK:  false, // it presented a certificate for its own name, not the site's
	}
	st := blockPage.reduce()
	buf, _ := json.Marshal(st)
	if strings.Contains(string(buf), "access-provider") {
		t.Errorf("a name from an unproven server reached the stored signals: %s", buf)
	}
	if st.CNAME != "" || len(st.PTR) != 0 {
		t.Errorf("CNAME %q, PTR %v; want neither kept", st.CNAME, st.PTR)
	}

	// The same names behind a server that proved its name are the site's own.
	blockPage.NameOK = true
	if st := blockPage.reduce(); st.CNAME != "*.access-provider.example" || len(st.PTR) != 1 {
		t.Errorf("with the name proven: CNAME %q, PTR %v; want both kept in reduced form", st.CNAME, st.PTR)
	}

	// A name a rule recognises says who operates the edge and nothing about
	// the observer, so it is kept either way. Without it, a CDN-fronted site
	// with a mismatched certificate would become unidentifiable.
	parked := &Signals{
		CNAME: "www.example.com.edgekey.net", PTR: []string{"a203-0-113-9.deploy.static.akamaitechnologies.com."},
		Headers: http.Header{}, NameOK: false,
	}
	st = parked.reduce()
	if st.CNAME != "*.edgekey.net" || len(st.PTR) != 1 {
		t.Errorf("known suffixes were dropped for an unproven server: CNAME %q, PTR %v", st.CNAME, st.PTR)
	}
	if att := Identify(st); att.Edge != "Akamai" {
		t.Errorf("Edge = %q, want Akamai from the delegation", att.Edge)
	}

	// The zero value is the safe one.
	if (&Signals{CNAME: "x.unknown.example", Headers: http.Header{}}).reduce().CNAME != "" {
		t.Error("an observation that says nothing about the certificate kept an unknown name")
	}
}

// One address can reverse-resolve to hundreds of names. An earlier run stored
// several hundred for a single endpoint.
func TestReverseNamesAreBounded(t *testing.T) {
	raw := &Signals{Headers: http.Header{}, NameOK: true}
	for i := 0; i < 400; i++ {
		raw.PTR = append(raw.PTR, fmt.Sprintf("host.brand-%03d.example.", i))
	}
	// The one name that identifies the operator is last, where a naive bound
	// would cut it off.
	raw.PTR = append(raw.PTR, "server-203-0-113-7.qqq50.r.cloudfront.net.")

	st := raw.reduce()
	if len(st.PTR) != MaxPTR {
		t.Fatalf("%d reverse names stored, want the bound of %d", len(st.PTR), MaxPTR)
	}
	found := false
	for _, p := range st.PTR {
		if p == "*.cloudfront.net" {
			found = true
		}
	}
	if !found {
		t.Errorf("PTR = %v; the name a rule recognises must survive the bound", st.PTR)
	}
	if !sort.StringsAreSorted(st.PTR) {
		t.Errorf("PTR = %v, want sorted so that stored data is stable", st.PTR)
	}
}

func TestAttributableCNAME(t *testing.T) {
	for want, chain := range map[string][]string{
		"":                              nil,
		"lb-7.example-hosting.test":     {"lb-7.example-hosting.test"},
		"e1.a.akamaiedge.net":           {"www.example.com.edgekey.net", "e1.a.akamaiedge.net"},
		"d111111abcdef8.cloudfront.net": {"d111111abcdef8.cloudfront.net"},
		"example.azurewebsites.net":     {"example.azurewebsites.net", "waws-prod-zz1-001.cloudapp.example"},
		"origin.example-hosting.test":   {"alias.example.org", "origin.example-hosting.test"},
		"example.map.fastly.net":        {"example.map.fastly.net", "lb-7.example-hosting.test"},
	} {
		if got := attributableCNAME(chain); got != want {
			t.Errorf("attributableCNAME(%v) = %q, want %q", chain, got, want)
		}
	}
}

// A Server header that is present and names nothing is evidence that there is
// a server, and no more. An earlier run reported a terminator called "Server".
func TestAPlaceholderServerHeaderNamesNothing(t *testing.T) {
	for _, v := range []string{"Server", "server", "WebServer", "unknown"} {
		att := Identify(observe(map[string]string{"Server": v}, nil, ""))
		if att.Terminator != "unidentified" || att.Confidence != "none" {
			t.Errorf("Server: %s gave terminator %q at %s confidence", v, att.Terminator, att.Confidence)
		}
		if len(att.Evidence) != 1 || att.Evidence[0] != "Server: "+v {
			t.Errorf("Server: %s left evidence %v; what was seen should stay on record", v, att.Evidence)
		}
		if Classify(att.Terminator, att.Edge) != "unknown" {
			t.Errorf("Server: %s was classified as %q", v, Classify(att.Terminator, att.Edge))
		}
	}
	// A name nobody has heard of is still a name.
	att := Identify(observe(map[string]string{"Server": "kittenx/2.1"}, nil, ""))
	if att.Terminator != "kittenx" || att.Confidence != "low" {
		t.Errorf("an unfamiliar product gave %q at %s confidence", att.Terminator, att.Confidence)
	}
}
