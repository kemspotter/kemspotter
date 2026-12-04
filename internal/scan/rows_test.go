package scan

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// ---- redirects that leave the site ----

// siteAnswering starts an HTTPS site for name that answers every request with
// a redirect to location, or with 200 when location is empty. It has no hybrid
// group, whatever the toolchain's defaults are.
func siteAnswering(t *testing.T, name, location string) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if location == "" {
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, location, http.StatusMovedPermanently)
	}))
	srv.TLS = &tls.Config{
		Certificates:     []tls.Certificate{certFor(t, name)},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return portOf(t, srv)
}

// A host that sends its visitors to a different site is measured as it stands
// and counted. Which hosts do so is not written down: for some sites the
// answer depends on the country the request came from, and so a list of them
// would say where the survey was run.
func TestAnOffSiteRedirectIsMarkedOnTheRow(t *testing.T) {
	measure := func(name, location string) SurveyRow {
		port := siteAnswering(t, name, location)
		return scannerFor(name, 3*time.Second).surveyOne(Target{Domain: net.JoinHostPort(name, port)})
	}
	moved := measure("moved.example", "https://new-home.example.net/welcome")
	stays := measure("stays.example", "")

	if moved.Error != "" || !moved.OffSite || moved.Redirected || moved.Host() != "moved.example" {
		t.Fatalf("row = %+v; want the redirector itself measured, and marked as sending visitors away", moved)
	}
	if moved.PQ || moved.Basis != BasisRefused {
		t.Fatalf("row = %+v; the redirector has no hybrid group and says so", moved)
	}
	if stays.Error != "" || stays.OffSite {
		t.Fatalf("row = %+v; this one sends nobody anywhere", stays)
	}

	// What is written out of a row says nothing about where it pointed, nor
	// that it pointed anywhere.
	stored, err := json.Marshal([]SurveyRow{moved, stays})
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"new-home", "example.net", "welcome", "offSite", "off_site\":true"} {
		if strings.Contains(string(stored), leak) {
			t.Errorf("the stored rows contain %q: %s", leak, stored)
		}
	}
}

// The text of an error is never stored. Go's network errors embed the local
// address and port, and a resolver error names the resolver.
func TestCoarseErr(t *testing.T) {
	for in, want := range map[string]string{
		"": "",
		// Already-coarse values pass through unchanged, so normalising clean
		// data is a no-op.
		"dns": "dns", "timeout": "timeout", "refused": "refused", "reset": "reset",
		"tls": "tls", "other": "other", "probe": "probe",

		// A resolver that could not say is a failure to resolve, not a mystery.
		"resolver did not answer":          "dns",
		"resolver returned SERVFAIL":       "dns",
		"resolver returned HTTP 503":       "dns",
		"resolver returned malformed JSON": "dns",

		"dial tcp: lookup example.invalid on 192.0.2.53:53: no such host": "dns",
		"dial tcp 203.0.113.9:443: i/o timeout":                           "timeout",
		"context deadline exceeded":                                       "timeout",
		"dial tcp 203.0.113.9:443: connectex: No connection could be made because the target machine actively refused it.": "refused",
		"dial tcp 203.0.113.9:443: connect: connection refused":                                                            "refused",
		"read tcp 192.0.2.19:53463->203.0.113.9:443: wsarecv: An existing connection was forcibly closed":                  "reset",
		"read tcp 192.0.2.19:53463->203.0.113.9:443: read: connection reset by peer":                                       "reset",
		// Truncated, as an earlier version stored it: the category still has
		// to come out right, and the address must not.
		"read tcp 192.0.2.19:53463->203.0.113.9:443: w": "reset",
		"EOF":                                  "reset",
		"remote error: tls: internal error":    "tls",
		"remote error: tls: handshake failure": "tls",
		"tls: first record does not look like a TLS hands": "tls",
		"x509: certificate signed by unknown authority":    "tls",
		"something nobody anticipated":                     "other",
	} {
		got := CoarseErr(in)
		if got != want {
			t.Errorf("coarseErr(%q) = %q, want %q", in, got, want)
		}
		if ipv4Pattern.MatchString(got) {
			t.Errorf("coarseErr(%q) = %q still contains an address", in, got)
		}
	}
	if got := errClass(nil); got != "" {
		t.Errorf("errClass(nil) = %q, want empty", got)
	}
	if got := errClass(errors.New("dial tcp 203.0.113.9:443: i/o timeout")); got != "timeout" {
		t.Errorf("errClass = %q, want timeout", got)
	}
	for err, want := range map[error]string{errProbe: "probe", errResolver: "dns", ErrNoAddress: "dns"} {
		if got := errClass(err); got != want {
			t.Errorf("errClass(%v) = %q, want %q", err, got, want)
		}
	}
}
