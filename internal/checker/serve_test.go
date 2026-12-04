package checker

import (
	"bytes"
	"encoding/json"
	"fmt"
	"image"
	_ "image/jpeg"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kemspotter/kemspotter/internal/scan"
	"github.com/kemspotter/kemspotter/internal/survey"
	"github.com/kemspotter/kemspotter/internal/version"
)

// repo is the top of the repository, where the published files and the
// extension are, as seen from this package's folder.
const repo = "../.."

func TestCleanHost(t *testing.T) {
	good := map[string]string{
		"example.com":                   "example.com",
		"  Example.COM. ":               "example.com",
		"https://www.example.com/a?b":   "www.example.com",
		"http://example.com":            "example.com",
		"example.com/path":              "example.com",
		"example.com:443":               "example.com",
		"https://example.com:443/":      "example.com",
		"xn--bcher-kva.example.org":     "xn--bcher-kva.example.org",
		"a-b.example.co.uk":             "a-b.example.co.uk",
		"1password.example.net":         "1password.example.net",
		"deep.er.sub.domain.example.io": "deep.er.sub.domain.example.io",
	}
	for in, want := range good {
		if got, err := cleanHost(in); err != nil || got != want {
			t.Errorf("cleanHost(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	bad := []string{
		"", "   ", "localhost", "intranet", "example", // no public name
		"127.0.0.1", "10.0.0.8", "[::1]", "::1", "https://[::1]/", "169.254.169.254", "2130706433", "0x7f.1",
		"example.com:8443", "example.com:22", "http://example.com:80/",
		"user@example.com", "https://user:pw@example.com/",
		"printer.local", "db.internal", "router.lan", "a.test", "a.invalid", "x.onion", "4.3.2.1.in-addr.arpa",
		"exa mple.com", "exa_mple.com", "-a.example.com", "a-.example.com", "a..example.com", ".example.com",
		"bücher.example.org", "ftp://example.com", "file:///etc/passwd", "javascript:alert(1)",
		strings.Repeat("a", 64) + ".example.com", strings.Repeat("a.", 150) + "com",
	}
	for _, in := range bad {
		if got, err := cleanHost(in); err == nil {
			t.Errorf("cleanHost(%q) = %q, and should be refused", in, got)
		}
	}
}

func TestPublicOnly(t *testing.T) {
	allowed := []string{"93.184.216.34:443", "93.184.216.34:80", "[2606:2800:220:1:248:1893:25c8:1946]:443", "8.8.8.8:443"}
	for _, a := range allowed {
		if err := scan.PublicOnly("tcp", a, nil); err != nil {
			t.Errorf("publicOnly(%q) = %v, want it allowed", a, err)
		}
	}
	refused := []string{
		"127.0.0.1:443", "127.8.9.1:443", "10.1.2.3:443", "172.16.0.1:443", "172.31.255.255:443", "192.168.1.1:443",
		"169.254.169.254:80", "100.64.0.1:443", "0.0.0.0:443", "224.0.0.1:443", "255.255.255.255:443",
		"192.0.2.1:443", "198.51.100.7:443", "203.0.113.9:443", "198.18.0.1:443", "192.0.0.8:443",
		"[::1]:443", "[::]:443", "[fe80::1]:443", "[fe80::1%lo0]:443", "[fc00::1]:443", "[fd12:3456::1]:443",
		"[ff02::1]:443", "[::ffff:127.0.0.1]:443", "[::ffff:10.0.0.1]:443", "[64:ff9b::7f00:1]:443",
		"[2001:db8::1]:443", "[2002:7f00:1::1]:443", "[2001::1]:443",
		// A public address on a port that is not a website's.
		"93.184.216.34:22", "93.184.216.34:25", "93.184.216.34:8443",
		// Not an address at all.
		"example.com:443", "93.184.216.34", "",
	}
	for _, a := range refused {
		if err := scan.PublicOnly("tcp", a, nil); err == nil {
			t.Errorf("publicOnly(%q) allowed a connection it should refuse", a)
		}
	}
}

// With the guard in place no connection reaches this machine, whichever of the
// program's ways of connecting is used.
func TestTheGuardStopsEveryDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var reached atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			reached.Add(1)
			c.Close()
		}
	}()

	if c, err := scan.DialTimeout("tcp", ln.Addr().String(), time.Second); err != nil {
		t.Fatalf("without the guard a local connection fails: %v", err)
	} else {
		c.Close()
	}
	// The listener counts that connection a moment after it is made.
	for i := 0; i < 100 && reached.Load() == 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	before := reached.Load()
	if before != 1 {
		t.Fatalf("the listener counted %d connections, want 1", before)
	}

	scan.DialGuard = scan.PublicOnly
	defer func() { scan.DialGuard = nil }()

	if c, err := scan.DialTimeout("tcp", ln.Addr().String(), time.Second); err == nil {
		c.Close()
		t.Error("dialTimeout reached this machine through the guard")
	}
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	p := scan.Pinned{Host: "site.example", Port: port, IP: "127.0.0.1"}
	cl := &http.Client{Transport: scan.PinnedTransport(p), Timeout: time.Second}
	if res, err := cl.Get("https://site.example:" + port + "/"); err == nil {
		res.Body.Close()
		t.Error("a pinned request reached this machine through the guard")
	}
	// An unresolved name is dialled by name, and the guard still sees where
	// it leads.
	cl = &http.Client{Transport: scan.PinnedTransport(scan.Pinned{Host: "localhost", Port: port}), Timeout: time.Second}
	if res, err := cl.Get("http://localhost:" + port + "/"); err == nil {
		res.Body.Close()
		t.Error("a request by name reached this machine through the guard")
	}
	if _, err := scan.FetchChain(ln.Addr().String(), "site.example", time.Second); err == nil {
		t.Error("the certificate fetch reached this machine through the guard")
	}
	time.Sleep(50 * time.Millisecond)
	if after := reached.Load(); after != before {
		t.Errorf("%d connections reached this machine with the guard in place", after-before)
	}
}

// fixedNames answers every lookup from a table.
type fixedNames map[string][]string

func (f fixedNames) Lookup(host string) (scan.DNSAnswer, error) {
	if addrs, ok := f[host]; ok {
		return scan.DNSAnswer{Addrs: addrs}, nil
	}
	return scan.DNSAnswer{}, scan.ErrNoAddress
}
func (fixedNames) Reverse(string) []string { return nil }
func (fixedNames) Label() string           { return "a table" }

func testChecker(t *testing.T) (*checker, *atomic.Int32, *time.Time) {
	t.Helper()
	sc := &scan.Scanner{Timeout: time.Second, DNS: fixedNames{
		"public.example.com":  {"93.184.216.34"},
		"private.example.com": {"10.0.0.5", "192.168.1.9"},
		"mixed.example.com":   {"10.0.0.5", "93.184.216.34"},
		"down.example.com":    {"93.184.216.35"},
	}}
	c, err := newChecker(sc, 10, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	scans := &atomic.Int32{}
	c.scan = func(host string) scan.Assessment {
		scans.Add(1)
		if host == "down.example.com" {
			return scan.Assessment{Host: host, Port: "443", Grade: "?"}
		}
		return scan.Assessment{Host: host, Port: "443", Grade: "B", TLS13: true, PQKeyExchange: true}
	}
	clock := time.Date(2026, 12, 4, 9, 0, 0, 0, time.UTC)
	c.now = func() time.Time { return clock }
	return c, scans, &clock
}

func askChecker(c *checker, target, from string, headers ...string) (*httptest.ResponseRecorder, map[string]json.RawMessage) {
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = from
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	c.handler().ServeHTTP(w, r)
	var body map[string]json.RawMessage
	json.Unmarshal(w.Body.Bytes(), &body)
	return w, body
}

func TestCheckerAnswersAndRemembers(t *testing.T) {
	c, scans, clock := testChecker(t)

	w, body := askChecker(c, "/api/check?host=https://Public.Example.com/path", "198.51.100.1:5000")
	if w.Code != 200 || string(body["host"]) != `"public.example.com"` || !strings.Contains(string(body["result"]), `"grade":"B"`) {
		t.Fatalf("first answer = %d %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("an answer may be stored by a browser or a proxy: Cache-Control %q", got)
	}
	if string(body["checked"]) != `"2026-12-04T09:00:00Z"` {
		t.Errorf("checked = %s", body["checked"])
	}

	// Asked again, by anyone, the site is not bothered a second time.
	for i := 0; i < 20; i++ {
		if w, _ := askChecker(c, "/api/check?host=public.example.com", "198.51.100.2:5000"); w.Code != 200 {
			t.Fatalf("answer %d from memory = %d %s", i, w.Code, w.Body)
		}
	}
	if n := scans.Load(); n != 1 {
		t.Errorf("the site was asked %d times in ten minutes, want 1", n)
	}
	// After ten minutes it is asked afresh.
	*clock = clock.Add(checkTTL + time.Second)
	askChecker(c, "/api/check?host=public.example.com", "198.51.100.2:5000")
	if n := scans.Load(); n != 2 {
		t.Errorf("after the answer expired the site was asked %d times in all, want 2", n)
	}

	// A site that gave no answer is remembered for a minute only.
	askChecker(c, "/api/check?host=down.example.com", "198.51.100.3:5000")
	*clock = clock.Add(failTTL + time.Second)
	askChecker(c, "/api/check?host=down.example.com", "198.51.100.3:5000")
	if n := scans.Load(); n != 4 {
		t.Errorf("a site with no answer was not asked again after a minute: %d scans, want 4", n)
	}
}

// The answer says what grade A takes, for the page to list under the result.
// A site that gave no answer has no grade, and no list.
func TestCheckerAnswerListsWhatAnATakes(t *testing.T) {
	c, _, _ := testChecker(t)
	_, body := askChecker(c, "/api/check?host=public.example.com", "198.51.100.1:5000")
	var listed []scan.Need
	if err := json.Unmarshal(body["needs"], &listed); err != nil || len(listed) < 4 || listed[0].Name != "TLS 1.3 is on" || !listed[0].Met {
		t.Errorf("needs = %s (%v)", body["needs"], err)
	}
	if _, down := askChecker(c, "/api/check?host=down.example.com", "198.51.100.1:5000"); down["needs"] != nil {
		t.Errorf("a site that gave no answer has a list of needs: %s", down["needs"])
	}
}

func TestCheckerRefusesWhatIsNotAPublicSite(t *testing.T) {
	c, scans, _ := testChecker(t)
	cases := map[string]int{
		"/api/check":                               400,
		"/api/check?host=":                         400,
		"/api/check?host=127.0.0.1":                400,
		"/api/check?host=localhost":                400,
		"/api/check?host=example.com:22":           400,
		"/api/check?host=private.example.com":      400, // resolves, to private addresses only
		"/api/check?host=nowhere.example.com":      422, // does not resolve
		"/api/check?host=mixed.example.com":        200, // the guard deals with the private one
		"/api/check?host=http%3A%2F%2F10.0.0.1%2F": 400,
		"/api/check?host=metadata.google.internal": 400,
	}
	i := 0
	for target, want := range cases {
		i++
		w, body := askChecker(c, target, "198.51.100."+string(rune('0'+i%10))+":1")
		if w.Code != want {
			t.Errorf("%s = %d %s, want %d", target, w.Code, w.Body, want)
		}
		if want != 200 && len(body["error"]) < 10 {
			t.Errorf("%s: a refusal that does not say why: %s", target, w.Body)
		}
	}
	if n := scans.Load(); n != 1 {
		t.Errorf("%d sites were asked, want only the one with a public address", n)
	}
	if w, _ := askChecker(c, "/api/check?host=public.example.com", "198.51.100.1:1"); w.Code != 200 {
		t.Fatal(w.Code)
	}
	r := httptest.NewRequest("POST", "/api/check?host=public.example.com", nil)
	w := httptest.NewRecorder()
	c.handler().ServeHTTP(w, r)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}
}

func TestCheckerLimitsOneVisitor(t *testing.T) {
	c, scans, clock := testChecker(t)
	names := fixedNames{}
	for i := 0; i < 40; i++ {
		names["site"+string(rune('a'+i%26))+string(rune('a'+i/26))+".example.com"] = []string{"93.184.216.34"}
	}
	c.sc.DNS = names
	i := 0
	next := func(from string) int {
		host := "site" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example.com"
		i++
		w, _ := askChecker(c, "/api/check?host="+host, from)
		if w.Code == http.StatusTooManyRequests && w.Header().Get("Retry-After") == "" {
			t.Error("a refusal for asking too often does not say when to come back")
		}
		return w.Code
	}

	for n := 0; n < int(burst); n++ {
		if code := next("198.51.100.1:1000"); code != 200 {
			t.Fatalf("check %d of the first %d = %d", n+1, int(burst), code)
		}
	}
	if code := next("198.51.100.1:2000"); code != http.StatusTooManyRequests {
		t.Errorf("the check after the allowance = %d, want %d", code, http.StatusTooManyRequests)
	}
	// Somebody else is not held back by it.
	if code := next("198.51.100.2:1000"); code != 200 {
		t.Errorf("another visitor = %d, want 200", code)
	}
	// Ten seconds buys one more at six a minute, and no more than one.
	*clock = clock.Add(10*time.Second + time.Millisecond)
	if code := next("198.51.100.1:1000"); code != 200 {
		t.Errorf("after ten seconds = %d, want 200", code)
	}
	if code := next("198.51.100.1:1000"); code != http.StatusTooManyRequests {
		t.Errorf("straight after that = %d, want %d", code, http.StatusTooManyRequests)
	}
	// An answer already in memory costs the visitor nothing.
	if w, _ := askChecker(c, "/api/check?host=siteaa.example.com", "198.51.100.1:1000"); w.Code != 200 {
		t.Errorf("an answer from memory was refused to a visitor over the limit: %d", w.Code)
	}
	if n := scans.Load(); n != int32(burst)+2 {
		t.Errorf("%d sites were asked, want %d", n, int(burst)+2)
	}
}

func TestCheckerTellsVisitorsApart(t *testing.T) {
	c, _, _ := testChecker(t)
	who := func(remote string, forwarded ...string) string {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = remote
		for _, f := range forwarded {
			r.Header.Add("X-Forwarded-For", f)
		}
		return c.client(r)
	}
	// With no proxy in front, the header is something a visitor wrote.
	if got := who("198.51.100.7:1", "203.0.113.5"); got != "198.51.100.7" {
		t.Errorf("with no proxy, the visitor is %q", got)
	}
	if got := who("[2001:db8:1:2:3:4:5:6]:1"); got != "2001:db8:1:2::/64" {
		t.Errorf("an IPv6 visitor is %q, want the network", got)
	}
	if got := who("[::ffff:198.51.100.7]:1"); got != "198.51.100.7" {
		t.Errorf("an IPv4 visitor arriving over IPv6 is %q", got)
	}
	c.proxies = 1
	if got := who("10.0.0.1:1", "6.6.6.6, 203.0.113.5"); got != "203.0.113.5" {
		t.Errorf("behind one proxy the visitor is %q, want what the proxy saw", got)
	}
	c.proxies = 2
	if got := who("10.0.0.1:1", "6.6.6.6", "203.0.113.5, 10.0.0.2"); got != "203.0.113.5" {
		t.Errorf("behind two proxies the visitor is %q", got)
	}
	// A header shorter than the proxies in front says nothing to go on.
	if got := who("10.0.0.1:1", "203.0.113.5"); got != "10.0.0.1" {
		t.Errorf("with too few hops the visitor is %q", got)
	}
}

func TestCheckerPage(t *testing.T) {
	c, _, _ := testChecker(t)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c.handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}
	page := get("/")
	html := page.Body.String()
	if page.Code != 200 || !strings.Contains(html, `<form id="ask"`) {
		t.Fatalf("the page = %d", page.Code)
	}
	if !strings.Contains(html, "kemspotter "+version.Version) || strings.Contains(html, "{{") {
		t.Error("the page does not carry the program's version")
	}
	csp := page.Header().Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'none'", "script-src 'self'", "style-src 'self'", "connect-src 'self'", "frame-ancestors 'none'"} {
		if !strings.Contains(csp, want) {
			t.Errorf("the page's policy lacks %s: %q", want, csp)
		}
	}
	// The policy forbids these, so a page that had them would be broken.
	if regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+=|<script(?:\s[^>]*)?>[^<]`).MatchString(html) {
		t.Error("the page carries an inline style, script or handler")
	}
	// And nothing is fetched from anywhere else. The page links to the
	// project's repository and to the copyright holder's own pages, which the
	// licence line names, and to nothing else outside itself.
	const holder = "https://linkedin.com/in/n10l"
	own := map[string]bool{holder: true, "https://x.com/os_engineer": true}
	for _, m := range regexp.MustCompile(`(?i)(?:src|href)="([^"]+)"`).FindAllStringSubmatch(html, -1) {
		if strings.Contains(m[1], "//") && !own[m[1]] && !strings.HasPrefix(m[1], "https://github.com/kemspotter/kemspotter") {
			t.Errorf("the page points at %s", m[1])
		}
	}
	if regexp.MustCompile(`(?i)\ssrc="[^"]*//`).MatchString(html) {
		t.Error("the page loads something from another site")
	}
	if !strings.Contains(html, `<a href="`+holder+`" rel="noopener">Nitin Jaiswal</a>`) {
		t.Error("the licence line does not name the copyright holder")
	}
	if !strings.Contains(html, "An AI model assisted") {
		t.Error("the page does not say that an AI model assisted")
	}
	if !strings.Contains(html, `href="https://github.com/kemspotter/kemspotter/issues"`) {
		t.Error("the page does not say where to report a fault")
	}
	// The header leads to the code, and to the extension where the code
	// keeps it.
	top := html[strings.Index(html, `<header class="top dark">`):]
	top = top[:strings.Index(top, "</header>")]
	for _, want := range []string{
		`<a class="with-mark" href="https://github.com/kemspotter/kemspotter" rel="noopener"><svg class="gh-mark"`,
		`</svg>GitHub</a>`,
		`<a href="https://github.com/kemspotter/kemspotter/tree/main/extension" rel="noopener">Chrome extension</a>`,
	} {
		if !strings.Contains(top, want) {
			t.Errorf("the header lacks %s", want)
		}
	}
	if _, err := os.Stat(filepath.Join(repo, "extension", "README.md")); err != nil {
		t.Errorf("the header points at extension/, which has no README: %v", err)
	}
	if !strings.Contains(html, `<a class="mark" href="./">`) {
		t.Error("the name at the top of the page is not a link to the page's start")
	}
	// The box of fixes points at the offer of help lower on the page.
	if !strings.Contains(html, `href="#help"`) || !strings.Contains(html, `id="help"`) {
		t.Error("the page's link to its offer of help leads nowhere")
	}
	// The script fills these in by their ids when a site grades low.
	script := get("/checker.js").Body.String()
	for _, id := range []string{
		"progress", "remedy", "remedy-steps", "remedy-guess", "remedy-yours", "remedy-rest", "remedy-others",
		"groups", "groups-note", "more-protocol", "protocol", "more-chain", "chain", "who", "copy", "json",
		"locks", "story", "story-says", "tile-kex", "tile-cert", "tile-old", "share-x", "share-in",
		"waiting", "waiting-host", "ladder", "rungs", "grades", "needs", "needs-says",
	} {
		if !strings.Contains(html, `id="`+id+`"`) || !strings.Contains(script, `"`+id+`"`) {
			t.Errorf("the page and its script do not agree on %q", id)
		}
	}
	for _, kind := range []string{"nginx", "apache", "haproxy", "default", "edge"} {
		if !strings.Contains(html, `data-for="`+kind+`"`) || !strings.Contains(script, `"`+kind+`"`) {
			t.Errorf("the page and its script do not agree on the %s lines", kind)
		}
	}
	for path, kind := range map[string]string{"/checker.css": "text/css", "/checker.js": "text/javascript", "/robots.txt": "text/plain", "/healthz": "text/plain"} {
		if w := get(path); w.Code != 200 || !strings.HasPrefix(w.Header().Get("Content-Type"), kind) {
			t.Errorf("%s = %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
	}
	for _, path := range []string{"/index.html", "/web/index.html", "/main.go", "/api", "/api/other"} {
		if w := get(path); w.Code != 404 {
			t.Errorf("%s = %d, want 404", path, w.Code)
		}
	}
	if w := get("/../main.go"); w.Code == 200 {
		t.Error("a path that climbs out of the page's folder was served")
	}
	js := get("/checker.js").Body.String()
	if regexp.MustCompile(`innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(`).MatchString(js) {
		t.Error("the page's script writes markup, where it should write text")
	}
}

// The page shows searches to try only when the checker was started with
// some, and only names the checker would accept if they were typed.
func TestCheckerPinnedSearches(t *testing.T) {
	c, _, _ := testChecker(t)
	page := func() string {
		w := httptest.NewRecorder()
		c.handler().ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
		return w.Body.String()
	}
	if p := page(); strings.Contains(p, `class="pin"`) || strings.Contains(p, "{{pinned}}") || strings.Contains(p, "Pinned searches") {
		t.Errorf("a checker started with no pinned searches shows some, or shows the placeholder")
	}

	if err := c.pin(" Example.com, https://www.example.org/path ,example.com,, a.example.net "); err != nil {
		t.Fatal(err)
	}
	p := page()
	first := strings.Index(p, `<button type="button" class="pin" data-host="example.com">example.com</button>`)
	second := strings.Index(p, `<button type="button" class="pin" data-host="www.example.org">www.example.org</button>`)
	third := strings.Index(p, `data-host="a.example.net"`)
	if first < 0 || second < first || third < second || strings.Count(p, `class="pin"`) != 3 {
		t.Errorf("the pinned searches should be the three names once each, in order, tidied as a typed name is")
	}
	if !strings.Contains(p, "Pinned searches") {
		t.Errorf("the pinned searches have no label")
	}

	for _, bad := range []string{
		`example.com,"><script>alert(1)</script>`,
		"example.com,10.0.0.1",
		"example.com,localhost",
		"a.example,b.example,c.example,d.example,e.example,f.example,g.example,h.example,i.example",
	} {
		if err := c.pin(bad); err == nil {
			t.Errorf("--pinned %q was accepted", bad)
		}
	}
	// A refused list leaves the page as it was.
	if strings.Count(page(), `class="pin"`) != 3 {
		t.Errorf("a refused list changed the page")
	}
	if err := c.pin(""); err != nil || strings.Contains(page(), `class="pin"`) {
		t.Errorf("an empty list should take the pinned searches away (%v)", err)
	}
}

func TestCheckerLetsOneOtherSiteCallIt(t *testing.T) {
	c, _, _ := testChecker(t)
	if w, _ := askChecker(c, "/api/check?host=public.example.com", "198.51.100.1:1", "Origin", "https://www.example.org"); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("with no site allowed, another site's page is let in")
	}
	c.origin = "https://www.example.org"
	if w, _ := askChecker(c, "/api/check?host=public.example.com", "198.51.100.1:1", "Origin", "https://www.example.org"); w.Header().Get("Access-Control-Allow-Origin") != "https://www.example.org" {
		t.Error("the allowed site is not let in")
	}
	if w, _ := askChecker(c, "/api/check?host=public.example.com", "198.51.100.1:1", "Origin", "https://evil.example.org"); w.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Error("a site that was not allowed is let in")
	}
	for _, bad := range []string{"http://www.example.org", "https://www.example.org/", "www.example.org", "*", "https://a.example/path"} {
		if _, err := newChecker(c.sc, 10, 0, bad); err == nil {
			t.Errorf("--allow-origin %q was accepted", bad)
		}
	}
}

// Told its public address, the page carries what a search engine and a link
// preview read. Not told, it carries nothing that would point at a guess.
func TestCheckerPageForSearchAndPreviews(t *testing.T) {
	c, _, _ := testChecker(t)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c.handler().ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		return w
	}

	bare := get("/").Body.String()
	for _, not := range []string{`rel="canonical"`, "og:image", "og:url", "ld+json"} {
		if strings.Contains(bare, not) {
			t.Errorf("a page that was not told its address carries %s", not)
		}
	}
	for _, want := range []string{
		"<title>Is this site ready for the post-quantum web? · kemspotter</title>",
		`<meta name="description" content="Type a website&#39;s name and see`,
		`<meta property="og:title" content="Is this site ready for the post-quantum web?">`,
		`<meta property="og:description" content="Type a website&#39;s name and see`,
		`<meta name="twitter:card" content="summary">`,
		`<link rel="icon" href="favicon.svg" type="image/svg+xml">`,
	} {
		if !strings.Contains(bare, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if w := get("/sitemap.xml"); w.Code != 404 {
		t.Errorf("a sitemap with no address to list = %d", w.Code)
	}
	if strings.Contains(get("/robots.txt").Body.String(), "Sitemap") {
		t.Error("robots.txt names a sitemap that does not exist")
	}

	// The address is taken with or without its last slash.
	if err := c.publishAt("https://check.example.com"); err != nil {
		t.Fatal(err)
	}
	page := get("/").Body.String()
	for _, want := range []string{
		`<link rel="canonical" href="https://check.example.com/">`,
		`<meta property="og:url" content="https://check.example.com/">`,
		`<meta property="og:image" content="https://check.example.com/share.jpg">`,
		`<meta property="og:image:width" content="1200">`,
		`<meta property="og:image:height" content="630">`,
		`<meta name="twitter:card" content="summary_large_image">`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page lacks %s", want)
		}
	}
	if strings.Contains(page, "{{") || strings.Contains(page, `content="summary"`) {
		t.Error("the page was not written again in full")
	}

	// The description of the page as data: it parses, and says what the page says.
	data := regexp.MustCompile(`(?s)<script type="application/ld\+json">(.*?)</script>`).FindStringSubmatch(page)
	if data == nil {
		t.Fatal("the page carries no structured data")
	}
	var thing map[string]any
	if err := json.Unmarshal([]byte(data[1]), &thing); err != nil {
		t.Fatalf("the structured data does not parse: %v", err)
	}
	for key, want := range map[string]any{
		"@type": "WebApplication", "url": "https://check.example.com/", "image": "https://check.example.com/share.jpg",
		"description": pageAbout, "softwareVersion": version.Version, "isAccessibleForFree": true,
	} {
		if thing[key] != want {
			t.Errorf("structured data %s = %v, want %v", key, thing[key], want)
		}
	}
	// That block is data. Nothing else on the page is inline, as before.
	rest := strings.Replace(page, data[0], "", 1)
	if regexp.MustCompile(`(?i)<style|\sstyle=|\son[a-z]+=|<script(?:\s[^>]*)?>[^<]`).MatchString(rest) {
		t.Error("the page carries an inline style, script or handler")
	}
	// And still nothing is loaded from anywhere else.
	if regexp.MustCompile(`(?i)\ssrc="[^"]*//`).MatchString(page) || regexp.MustCompile(`(?i)<link rel="(?:stylesheet|icon|apple-touch-icon)" href="[^"]*//`).MatchString(page) {
		t.Error("the page loads something from another site")
	}

	if got := get("/robots.txt").Body.String(); !strings.Contains(got, "Disallow: /api/") || !strings.Contains(got, "Sitemap: https://check.example.com/sitemap.xml") {
		t.Errorf("robots.txt = %q", got)
	}
	if w := get("/sitemap.xml"); w.Code != 200 || !strings.Contains(w.Body.String(), "<loc>https://check.example.com/</loc>") {
		t.Errorf("sitemap.xml = %d %q", w.Code, w.Body.String())
	}

	// The picture a shared link shows is the size the page says it is.
	shot := get("/share.jpg")
	if shot.Code != 200 || shot.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("share.jpg = %d %s", shot.Code, shot.Header().Get("Content-Type"))
	}
	size, kind, err := image.DecodeConfig(bytes.NewReader(shot.Body.Bytes()))
	if err != nil || kind != "jpeg" || size.Width != 1200 || size.Height != 630 {
		t.Errorf("share.jpg is %s %dx%d (%v), want jpeg 1200x630", kind, size.Width, size.Height, err)
	}
	if shot.Body.Len() > 400<<10 {
		t.Errorf("share.jpg is %d KB, and every download of the program carries it", shot.Body.Len()>>10)
	}
	for path, kind := range map[string]string{"/favicon.ico": "image/x-icon", "/favicon.svg": "image/svg+xml", "/apple-touch-icon.png": "image/png"} {
		if w := get(path); w.Code != 200 || w.Header().Get("Content-Type") != kind || w.Body.Len() == 0 {
			t.Errorf("%s = %d %s", path, w.Code, w.Header().Get("Content-Type"))
		}
	}

	// A search engine is asked to list the checker, and to leave out the
	// sites people looked up.
	if got := get("/?host=public.example.com").Header().Get("X-Robots-Tag"); got != "noindex" {
		t.Errorf("a link that carries a site's name has X-Robots-Tag %q", got)
	}
	if got := get("/").Header().Get("X-Robots-Tag"); got != "" {
		t.Errorf("the page itself has X-Robots-Tag %q", got)
	}
	if got := get("/api/check?host=public.example.com").Header().Get("X-Robots-Tag"); got != "noindex" {
		t.Errorf("an answer has X-Robots-Tag %q", got)
	}

	for _, bad := range []string{"check.example.com", "ftp://check.example.com/", "https://check.example.com/?a=1", "https://check.example.com/#top", "https://someone@check.example.com/", "https:///"} {
		if err := c.publishAt(bad); err == nil {
			t.Errorf("%q was taken as the page's address", bad)
		}
	}
	// A folder under a site is an address too.
	if err := c.publishAt("https://www.example.com/check"); err != nil || !strings.Contains(string(c.page), `<meta property="og:image" content="https://www.example.com/check/share.jpg">`) {
		t.Errorf("an address in a folder: %v", err)
	}
}

// The page prints three figures from the survey. They are written into the
// page by hand, so this checks them against the survey's own data: a new
// survey run that left an old figure on the page fails here.
func TestCheckerPageFiguresMatchTheSurvey(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repo, "survey.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep survey.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	c, _, _ := testChecker(t)
	w := httptest.NewRecorder()
	c.handler().ServeHTTP(w, httptest.NewRequest("GET", "/", nil))
	page := w.Body.String()

	figure := func(what string, pct float64) {
		t.Helper()
		said := fmt.Sprintf("%.1f", pct)
		if !strings.Contains(page, "<b>"+said+"%</b>") || !strings.Contains(page, `width="`+said+`%"`) {
			t.Errorf("%s is %s%% in the survey, and the page does not say so", what, said)
		}
	}
	figure("the estimate for the top million", rep.Population.Pct)
	for _, b := range rep.Ranked.ByClass {
		switch b.Name {
		case "cdn":
			figure("the share behind a CDN", b.Pct)
		case "software":
			figure("the share on servers their owners run", b.Pct)
		}
	}
	for _, want := range []string{
		fmt.Sprintf("%s sites", comma(rep.Population.Sampled)),
		fmt.Sprintf("and %d answered", rep.Population.Reachable),
		fmt.Sprintf("between %.0f and %.0f", rep.Population.CILo, rep.Population.CIHi),
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not say %q, which is what the survey says", want)
		}
	}
}

// comma writes a count the way the page does: 1,000.
func comma(n int) string {
	s := fmt.Sprint(n)
	if len(s) > 3 {
		s = s[:len(s)-3] + "," + s[len(s)-3:]
	}
	return s
}
