package scan

import (
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sync/atomic"
	"testing"
	"time"
)

// repo is the top of the repository, where the published files and the
// extension are, as seen from this package's folder.
const repo = "../.."

// How far a verdict reaches: which host it was taken at, where that host sends
// its visitors, and whether a browser pointed at the same hosts agrees.

// ---- a suffix that is also a site ----

// gov.uk is a registry suffix, and it is also a website, whose pages are on
// www.gov.uk. An earlier version took the two for different sites and stopped
// at the suffix's own redirector.
func TestASuffixThatIsASiteIsFollowedToItsWWW(t *testing.T) {
	var to atomic.Value
	to.Store("")
	apex := tlsServerOn(t, "127.0.0.1:0", certFor(t, "gov.uk"),
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, to.Load().(string), http.StatusMovedPermanently)
		}))
	port := portOf(t, apex)
	tlsServerOn(t, net.JoinHostPort("127.0.0.2", port), certFor(t, "www.gov.uk"), http.HandlerFunc(ok))

	dns := &stubDNS{answers: map[string]DNSAnswer{
		"gov.uk":         {Addrs: []string{"127.0.0.1"}},
		"www.gov.uk":     {Addrs: []string{"127.0.0.2"}},
		"service.gov.uk": {Addrs: []string{"127.0.0.2"}},
	}}
	sc := &Scanner{DNS: dns, Timeout: 5 * time.Second}

	to.Store("https://" + net.JoinHostPort("www.gov.uk", port) + "/")
	can, err := sc.canonical("gov.uk", port)
	if err != nil || can.Host != "www.gov.uk" || !can.Redirected || can.OffSite {
		t.Fatalf("landed on %q (redirected %v, off-site %v, err %v); want www.gov.uk, which is the same site",
			can.Host, can.Redirected, can.OffSite, err)
	}

	// Everything else under the suffix belongs to somebody else.
	to.Store("https://" + net.JoinHostPort("service.gov.uk", port) + "/")
	asked := len(dns.asked)
	can, err = sc.canonical("gov.uk", port)
	if err != nil || can.Host != "gov.uk" || can.Redirected || !can.OffSite {
		t.Errorf("landed on %q (redirected %v, off-site %v, err %v); a registrant under the suffix is another site",
			can.Host, can.Redirected, can.OffSite, err)
	}
	for _, h := range dns.asked[asked:] {
		if h == "service.gov.uk" {
			t.Error("the registrant's host was resolved although the redirect was not followed")
		}
	}
}

// The browser check judges "the same site" with its own copy of the rule in
// canonical.go. Two copies drift apart, so this one reads the other.
func TestTheBrowserCheckUsesTheSameSiteRule(t *testing.T) {
	src, err := os.ReadFile(filepath.Join(repo, "validate", "browsercheck.js"))
	if err != nil {
		t.Fatal(err)
	}
	quoted := regexp.MustCompile(`"([^"]+)"`)
	for name, want := range map[string]map[string]bool{
		"GENERIC_SECOND_LEVEL": genericSecondLevel,
		"LISTED_SUFFIXES":      listedSuffixes,
	} {
		list := regexp.MustCompile(`(?s)const ` + name + ` = new Set\(\[(.*?)\]\)`).FindSubmatch(src)
		if list == nil {
			t.Fatalf("validate/browsercheck.js has no %s", name)
		}
		got := map[string]bool{}
		for _, q := range quoted.FindAllSubmatch(list[1], -1) {
			got[string(q[1])] = true
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s in validate/browsercheck.js and its counterpart in canonical.go differ:\n js %v\n go %v",
				name, got, want)
		}
	}
}

func TestRegistrable(t *testing.T) {
	cases := map[string]string{
		"www.example.com":        "example.com",
		"example.com":            "example.com",
		"web.example.edu":        "example.edu",
		"www.example.net":        "example.net",
		"www.example.co.uk":      "example.co.uk",
		"example.co.uk":          "example.co.uk",
		"www.gov.uk":             "www.gov.uk", // gov.uk is the suffix; www is the registration
		"foo.bar.example.com.au": "example.com.au",
		"example.com.sg":         "example.com.sg",
		"a.b.c.example.co.in":    "example.co.in",
		"localhost":              "localhost",
		"WWW.EXAMPLE.COM":        "example.com",
		"example.com.":           "example.com",

		// Suffixes the rule of thumb finds without being told: a label that
		// names a kind of registrant, under a country code.
		"www.example.bank.in":   "example.bank.in",
		"www.example.gouv.fr":   "example.gouv.fr",
		"example.gov.au":        "example.gov.au",
		"portal.example.edu.pe": "example.edu.pe",
		// And ones it has to be told about.
		"www.nhs.uk":          "www.nhs.uk",
		"a.clinic.nhs.uk":     "clinic.nhs.uk",
		"www.example.gc.ca":   "example.gc.ca",
		"group.examplebrand":  "group.examplebrand",
		"www.example.eu":      "example.eu",
		"shop.example.co":     "example.co",
		"docs.example.co.com": "co.com", // a three-letter top level is not a country code
	}
	for in, want := range cases {
		if got := registrable(in); got != want {
			t.Errorf("registrable(%q) = %q, want %q", in, got, want)
		}
	}
}

// Attributing one operator's cryptography to another would be a serious error,
// so same-site uses registrable-domain equality and not a suffix match.
func TestSameSiteRejectsLookalikes(t *testing.T) {
	same := [][2]string{
		{"example.net", "www.example.net"},
		{"example.edu", "web.example.edu"},
		{"example.co.uk", "www.example.co.uk"},
		{"example.gov", "www.example.gov"},
		{"example.bank.in", "www.example.bank.in"},

		// A registry suffix that is a website in its own right is the same
		// site as its www host, in both directions. An earlier version said
		// not.
		{"gov.uk", "www.gov.uk"},
		{"www.gov.uk", "gov.uk"},
		{"nhs.uk", "www.nhs.uk"},
		{"gov.sg", "www.gov.sg"},
	}
	for _, p := range same {
		if !sameSite(p[0], p[1]) {
			t.Errorf("sameSite(%q,%q) = false, want true", p[0], p[1])
		}
	}

	different := [][2]string{
		{"example.com", "evil-example.com"},
		{"example.com", "example.com.attacker.net"},
		{"example.net", "examplebank.net"},
		{"example.com", "example.org"},
		{"example.co.uk", "example-bank.co.uk"},

		// Nothing else under a suffix is the suffix's own site.
		{"gov.uk", "service.gov.uk"},
		{"gov.uk", "www.service.gov.uk"},
		{"nhs.uk", "clinic.nhs.uk"},
		// Two registrants under one suffix are two organisations.
		{"example.bank.in", "another.bank.in"},
		{"www.example.bank.in", "www.another.bank.in"},
		// A move to a new domain leaves the site, whoever owns both.
		{"anotherbank.com", "www.another.bank.in"},
	}
	for _, p := range different {
		if sameSite(p[0], p[1]) {
			t.Errorf("sameSite(%q,%q) = true, want false", p[0], p[1])
		}
	}
}
