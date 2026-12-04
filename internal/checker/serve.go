package checker

import (
	"embed"
	"encoding/json"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/kemspotter/kemspotter/internal/scan"
	"github.com/kemspotter/kemspotter/internal/version"
)

// A public checker.
//
//	kemspotter --serve 127.0.0.1:8080
//
// serves one web page with one box. A visitor types a website's name, this
// program asks that site what it asks any site, and the page shows the answer.
// It is the same measurement the command line makes, offered to people who
// will never open a terminal.
//
// A program that connects wherever strangers point it has to be careful about
// three things, and most of this file is that care.
//
//  1. Where it connects. Only public addresses, only the ports of a website,
//     enforced on every connection by scan.DialGuard (internal/scan/dial.go). A name is refused
//     before anything is asked of it when none of its addresses is public.
//  2. How often. One visitor may start a handful of checks a minute, a few
//     sites are asked at a time, and an answer is reused for ten minutes, so
//     the page cannot be turned into a way of pestering somebody's server.
//  3. What it keeps. Nothing is written to disk and no request is logged.
//     Answers and the counters behind the limits live in memory and expire.
//
// The page, its two files, its icons and the picture a shared link shows are
// in web/ and are built into the program.

//go:embed web/index.html web/checker.css web/checker.js web/favicon.svg web/favicon.ico web/apple-touch-icon.png web/share.jpg
var webFiles embed.FS

// What the page says about itself to a search engine, and to anything that
// draws a preview of a link to it. The words are kept here so that the page's
// description and its structured data cannot drift apart.
const (
	pageTitle = "Is this site ready for the post-quantum web?"
	pageAbout = "Type a website's name and see whether it offers a post-quantum key exchange, the protection for traffic that is recorded today and opened later."
	shareAlt  = "kemspotter. Is your site ready for the post-quantum web? A box for a website's name, and grades from A to F."
)

// publicAddress checks the address visitors reach the page at, and returns it
// ending in a slash.
func publicAddress(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Hostname() == "" ||
		u.User != nil || u.Opaque != "" || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(s, "?#") {
		return "", fmt.Errorf("--public-url takes the address visitors use, such as https://check.example.com/, and was given %q", s)
	}
	if !strings.HasSuffix(u.Path, "/") {
		u.Path += "/"
	}
	return u.String(), nil
}

// forSearch is the part of the page's head that needs the page's own address:
// the canonical link, the picture for a link preview, which has to be given
// as a full address, and a description of the page as data. The program does
// not know that address unless it is told, and does not guess it from a
// request, which anyone can write. Without it these lines are left out.
func forSearch(public string) string {
	if public == "" {
		return `<meta name="twitter:card" content="summary">`
	}
	// Keys come out in alphabetical order, so the page is the same every time.
	thing, err := json.MarshalIndent(map[string]any{
		"@context":            "https://schema.org",
		"@type":               "WebApplication",
		"name":                "kemspotter",
		"alternateName":       pageTitle,
		"url":                 public,
		"description":         pageAbout,
		"image":               public + "share.jpg",
		"applicationCategory": "SecurityApplication",
		"operatingSystem":     "Any",
		"browserRequirements": "Requires JavaScript",
		"inLanguage":          "en",
		"isAccessibleForFree": true,
		"softwareVersion":     version.Version,
		"license":             "https://spdx.org/licenses/MIT.html",
		"sameAs":              "https://github.com/kemspotter/kemspotter",
		"offers":              map[string]any{"@type": "Offer", "price": "0", "priceCurrency": "USD"},
		"author":              map[string]any{"@type": "Person", "name": "Nitin Jaiswal", "url": "https://linkedin.com/in/n10l"},
	}, "", "  ")
	if err != nil {
		return `<meta name="twitter:card" content="summary">`
	}
	at := html.EscapeString(public)
	return strings.Join([]string{
		`<link rel="canonical" href="` + at + `">`,
		`<meta property="og:url" content="` + at + `">`,
		`<meta property="og:image" content="` + at + `share.jpg">`,
		`<meta property="og:image:type" content="image/jpeg">`,
		`<meta property="og:image:width" content="1200">`,
		`<meta property="og:image:height" content="630">`,
		`<meta property="og:image:alt" content="` + html.EscapeString(shareAlt) + `">`,
		`<meta name="twitter:card" content="summary_large_image">`,
		// A block of data, which a browser does not run.
		`<script type="application/ld+json">`,
		string(thing),
		`</script>`,
	}, "\n")
}

// publishAt sets the address visitors reach the page at, and writes the page
// again with it.
func (c *checker) publishAt(address string) error {
	public, err := publicAddress(address)
	if err != nil {
		return err
	}
	raw, err := webFiles.ReadFile("web/index.html")
	if err != nil {
		return err
	}
	c.public = public
	c.page = []byte(strings.NewReplacer(
		"{{version}}", version.Version,
		"{{title}}", html.EscapeString(pageTitle),
		"{{about}}", html.EscapeString(pageAbout),
		"{{address}}", forSearch(public),
		"{{pinned}}", pinnedSearches(c.pinned),
	).Replace(string(raw)))
	return nil
}

// pinnedMax is how many pinned searches the page shows.
const pinnedMax = 8

// pin sets the sites the page shows under the box as searches to try: the
// names given to --pinned, separated by commas. Each has to be a name the
// checker would accept if it were typed. The page is written again with them.
func (c *checker) pin(list string) error {
	var names []string
	seen := map[string]bool{}
	for _, raw := range strings.Split(list, ",") {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		host, err := cleanHost(raw)
		if err != nil {
			return fmt.Errorf("--pinned: %q: %v", strings.TrimSpace(raw), err)
		}
		if !seen[host] {
			seen[host] = true
			names = append(names, host)
		}
	}
	if len(names) > pinnedMax {
		return fmt.Errorf("--pinned takes %d sites at most, and was given %d", pinnedMax, len(names))
	}
	c.pinned = names
	return c.publishAt(c.public)
}

// pinnedSearches is the markup for those sites: a button each, which the
// page's script turns into a search. With none there is no markup at all.
func pinnedSearches(names []string) string {
	if len(names) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString(`<div class="pins"><span class="pins-label" id="pins-label">Pinned searches</span><ul aria-labelledby="pins-label">`)
	for _, n := range names {
		n = html.EscapeString(n)
		fmt.Fprintf(&b, `<li><button type="button" class="pin" data-host="%s">%s</button></li>`, n, n)
	}
	b.WriteString(`</ul></div>`)
	return b.String()
}

const (
	checkTTL      = 10 * time.Minute // how long an answer is reused
	failTTL       = time.Minute      // the same, when the site gave no answer
	cacheMax      = 4096             // answers held at once
	scanSlots     = 4                // sites being asked at once
	queueWait     = 8 * time.Second  // how long a check waits for one of those
	checkDeadline = 45 * time.Second // how long a visitor waits for an answer
	perMinute     = 6.0              // checks one visitor may start in a minute
	burst         = 4.0              // and how many of them at once
	clientsMax    = 20000            // visitors counted at once
)

// said is an error whose text is written for the visitor.
type said string

func (e said) Error() string { return string(e) }

// notOnTheInternet are top-level names that never lead to a public website.
var notOnTheInternet = map[string]bool{
	"local": true, "localhost": true, "localdomain": true, "internal": true, "intranet": true,
	"private": true, "lan": true, "home": true, "corp": true, "invalid": true, "test": true,
	"example": true, "onion": true, "arpa": true,
}

// cleanHost turns what a visitor typed into the name of a public website, or
// says why it cannot. A pasted address is accepted and reduced to its name.
func cleanHost(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	switch {
	case s == "":
		return "", said("Type a website's name, such as example.com.")
	case len(s) > 300:
		return "", said("That is too long to be a website's name.")
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") {
			return "", said("That is not a website's name. Try one such as example.com.")
		}
		s = u.Host
	} else if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if strings.ContainsAny(s, "@[] \t") {
		return "", said("Type a name, such as example.com. This page does not check bare addresses.")
	}
	host, port := s, ""
	if h, p, err := net.SplitHostPort(s); err == nil {
		host, port = h, p
	}
	if port != "" && port != "443" {
		return "", said("This page checks port 443 only. The program can check any port.")
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return "", said("Type a name, such as example.com. This page does not check bare addresses.")
	}
	labels := strings.Split(host, ".")
	if len(host) > 253 || len(labels) < 2 {
		return "", said("That is not the name of a public website. Try one such as example.com.")
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", said("That is not a website's name. Try one such as example.com.")
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-':
			case c > 127:
				return "", said("Write the name in its plain form, the one that starts with xn-- for a name outside the Latin alphabet.")
			default:
				return "", said("That is not a website's name. Try one such as example.com.")
			}
		}
	}
	last := labels[len(labels)-1]
	if notOnTheInternet[last] || strings.Trim(last, "0123456789") == "" {
		return "", said("That name is not on the public internet. The program can check servers inside your own network.")
	}
	return host, nil
}

// checkAnswer is what the page is sent for one site.
type checkAnswer struct {
	Host    string          `json:"host"`
	Checked string          `json:"checked"`           // when the site was asked, in UTC
	TookMS  int64           `json:"took_ms,omitempty"` // how long the asking took
	Groups  []scan.GroupRow `json:"groups,omitempty"`  // each group the site supports, described
	Needs   []scan.Need     `json:"needs,omitempty"`   // what grade A takes, and what the site has of it
	Result  scan.Assessment `json:"result"`
}

type kept struct {
	body  []byte
	until time.Time
}

// flight is one check in progress. Everyone who asks about the same site while
// it runs waits for the same answer.
type flight struct {
	done   chan struct{}
	status int
	body   []byte
}

type bucket struct {
	tokens float64
	at     time.Time
}

type checker struct {
	sc      *scan.Scanner
	scan    func(host string) scan.Assessment
	now     func() time.Time
	proxies int      // reverse proxies in front of this program
	origin  string   // one other site whose pages may call the API
	public  string   // the address visitors use, ending in a slash, when known
	pinned  []string // sites shown under the box as searches to try
	page    []byte

	slots chan struct{}

	mu      sync.Mutex
	cache   map[string]kept
	flights map[string]*flight
	clients map[string]*bucket
}

func newChecker(sc *scan.Scanner, retain float64, proxies int, origin string) (*checker, error) {
	if origin != "" {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || u.Host == "" || origin != "https://"+u.Host {
			return nil, fmt.Errorf("--allow-origin takes the address of a site, such as https://www.example.com, and was given %q", origin)
		}
	}
	c := &checker{
		sc:      sc,
		scan:    func(host string) scan.Assessment { return sc.Scan(host, retain) },
		now:     time.Now,
		proxies: proxies,
		origin:  origin,
		slots:   make(chan struct{}, scanSlots),
		cache:   map[string]kept{},
		flights: map[string]*flight{},
		clients: map[string]*bucket{},
	}
	if err := c.publishAt(""); err != nil {
		return nil, err
	}
	return c, nil
}

// Serve runs the checker until the program is stopped.
func Serve(addr string, sc *scan.Scanner, retain float64, proxies int, origin, public, pinned string) error {
	c, err := newChecker(sc, retain, proxies, origin)
	if err != nil {
		return err
	}
	if err := c.pin(pinned); err != nil {
		return err
	}
	if err := c.publishAt(public); err != nil {
		return err
	}
	// From here on this program connects to public websites and nothing else.
	scan.DialGuard = scan.PublicOnly
	// The page shows everything a check can see, the older protocol versions
	// included.
	sc.Details = true

	srv := &http.Server{
		Addr:              addr,
		Handler:           c.handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      checkDeadline + 15*time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	fmt.Fprintf(os.Stderr, "kemspotter %s: the checker is listening on %s\n", version.Version, addr)
	return srv.ListenAndServe()
}

// policy is what the page may do in a browser: run its own script, use its own
// stylesheet, call its own server, and nothing else.
const policy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
	"connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"

func (c *checker) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/check", c.handleCheck)
	mux.HandleFunc("/", c.handlePage)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", policy)
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		mux.ServeHTTP(w, r)
	})
}

func (c *checker) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	file := func(name, kind string) {
		body, err := webFiles.ReadFile("web/" + name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Write(body)
	}
	switch r.URL.Path {
	case "/":
		// A link that carries a site's name shows the same page with that
		// site's answer on it. A search engine is asked to list the checker,
		// and to leave out the sites people looked up.
		if r.URL.RawQuery != "" {
			w.Header().Set("X-Robots-Tag", "noindex")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(c.page)
	case "/favicon.ico":
		file("favicon.ico", "image/x-icon")
	case "/favicon.svg":
		file("favicon.svg", "image/svg+xml")
	case "/apple-touch-icon.png":
		file("apple-touch-icon.png", "image/png")
	case "/share.jpg":
		file("share.jpg", "image/jpeg")
	case "/checker.css":
		file("checker.css", "text/css; charset=utf-8")
	case "/checker.js":
		file("checker.js", "text/javascript; charset=utf-8")
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "User-agent: *\nAllow: /\nDisallow: /api/\n")
		if c.public != "" {
			fmt.Fprintf(w, "\nSitemap: %ssitemap.xml\n", c.public)
		}
	case "/sitemap.xml":
		// One page, so one line. Without the address there is nothing to list.
		if c.public == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		fmt.Fprintf(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n  <url><loc>%s</loc></url>\n</urlset>\n", html.EscapeString(c.public))
	case "/healthz":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprint(w, "ok\n")
	default:
		http.NotFound(w, r)
	}
}

func (c *checker) handleCheck(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Robots-Tag", "noindex")
	if c.origin != "" {
		h.Set("Vary", "Origin")
		if r.Header.Get("Origin") == c.origin {
			h.Set("Access-Control-Allow-Origin", c.origin)
		}
	}
	if r.Method != http.MethodGet {
		refuse(w, http.StatusMethodNotAllowed, "This address answers GET requests only.")
		return
	}
	host, err := cleanHost(r.URL.Query().Get("host"))
	if err != nil {
		refuse(w, http.StatusBadRequest, err.Error())
		return
	}

	c.mu.Lock()
	if k, ok := c.cache[host]; ok && c.now().Before(k.until) {
		c.mu.Unlock()
		w.Write(k.body)
		return
	}
	fl := c.flights[host]
	if fl == nil {
		// Only a check that has to be made counts against the visitor.
		if wait := c.take(c.client(r)); wait > 0 {
			c.mu.Unlock()
			h.Set("Retry-After", fmt.Sprint(int(wait/time.Second)+1))
			refuse(w, http.StatusTooManyRequests, "That is a lot of checks in a short time. Wait a minute and try again.")
			return
		}
		fl = &flight{done: make(chan struct{})}
		c.flights[host] = fl
		go c.run(host, fl)
	}
	c.mu.Unlock()

	timer := time.NewTimer(checkDeadline)
	defer timer.Stop()
	select {
	case <-fl.done:
		w.WriteHeader(fl.status)
		w.Write(fl.body)
	case <-timer.C:
		refuse(w, http.StatusGatewayTimeout, "The site took too long to answer. Try again in a minute.")
	case <-r.Context().Done():
	}
}

// run makes one check and leaves its answer in fl and, when there is one worth
// keeping, in the cache.
func (c *checker) run(host string, fl *flight) {
	defer func() {
		c.mu.Lock()
		delete(c.flights, host)
		c.mu.Unlock()
		close(fl.done)
	}()
	say := func(status int, text string) {
		fl.status, fl.body = status, errorBody(text)
	}

	wait := time.NewTimer(queueWait)
	defer wait.Stop()
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	case <-wait.C:
		say(http.StatusServiceUnavailable, "Too many checks are running. Try again in a moment.")
		return
	}

	// A name that leads nowhere public is refused before anything is asked of
	// it. The guard on every connection would stop it too; this says why.
	ans, err := c.sc.DNS.Lookup(host)
	if err != nil || len(ans.Addrs) == 0 {
		say(http.StatusUnprocessableEntity, "That name has no address. Check the spelling.")
		return
	}
	public := false
	for _, a := range ans.Addrs {
		public = public || scan.PublicIP(a)
	}
	if !public {
		say(http.StatusBadRequest, "That name leads to an address that is not on the public internet. The program can check servers inside your own network.")
		return
	}

	began := time.Now()
	a := c.scan(host)
	body, err := json.Marshal(checkAnswer{
		Host: host, Checked: c.now().UTC().Format(time.RFC3339),
		TookMS: time.Since(began).Milliseconds(), Groups: scan.DescribeGroups(a.Offered), Needs: scan.Needs(a), Result: a,
	})
	if err != nil {
		say(http.StatusInternalServerError, "The answer could not be written down. Try again.")
		return
	}
	ttl := checkTTL
	if a.Grade == "?" {
		ttl = failTTL
	}
	c.mu.Lock()
	c.keep(host, kept{body: body, until: c.now().Add(ttl)})
	c.mu.Unlock()
	fl.status, fl.body = http.StatusOK, body
}

// keep stores an answer, making room first. The caller holds c.mu.
func (c *checker) keep(host string, k kept) {
	if len(c.cache) >= cacheMax {
		now := c.now()
		for h, old := range c.cache {
			if !now.Before(old.until) {
				delete(c.cache, h)
			}
		}
		// Still full of fresh answers: let a tenth of them go, whichever the
		// map hands over first.
		for h := range c.cache {
			if len(c.cache) < cacheMax*9/10 {
				break
			}
			delete(c.cache, h)
		}
	}
	c.cache[host] = k
}

// take spends one of a visitor's checks, or says how long until there is one
// to spend. The caller holds c.mu.
func (c *checker) take(who string) time.Duration {
	now := c.now()
	b := c.clients[who]
	if b == nil {
		if len(c.clients) >= clientsMax {
			// Forget everyone who has been away long enough to be owed a full
			// allowance again, which is the same as never having been seen.
			idle := time.Duration(burst / perMinute * float64(time.Minute))
			for k, old := range c.clients {
				if now.Sub(old.at) >= idle {
					delete(c.clients, k)
				}
			}
		}
		b = &bucket{tokens: burst, at: now}
		c.clients[who] = b
	}
	b.tokens = min(burst, b.tokens+now.Sub(b.at).Minutes()*perMinute)
	b.at = now
	if b.tokens < 1 {
		return time.Duration((1 - b.tokens) / perMinute * float64(time.Minute))
	}
	b.tokens--
	return 0
}

// client names who is asking, for the limit and for nothing else. Behind
// reverse proxies the address is the one the outermost of them saw, read from
// the right-hand end of X-Forwarded-For, which is the end a visitor cannot
// write. An IPv6 visitor is counted by network, since one of them holds a
// great many addresses.
func (c *checker) client(r *http.Request) string {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	if c.proxies > 0 {
		var hops []string
		for _, line := range r.Header.Values("X-Forwarded-For") {
			for _, hop := range strings.Split(line, ",") {
				if hop = strings.TrimSpace(hop); hop != "" {
					hops = append(hops, hop)
				}
			}
		}
		if len(hops) >= c.proxies {
			ip = hops[len(hops)-c.proxies]
		}
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return ip
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if network, err := addr.Prefix(64); err == nil {
			return network.String()
		}
	}
	return addr.String()
}

func errorBody(text string) []byte {
	body, _ := json.Marshal(map[string]string{"error": text})
	return body
}

func refuse(w http.ResponseWriter, status int, text string) {
	w.WriteHeader(status)
	w.Write(errorBody(text))
}
