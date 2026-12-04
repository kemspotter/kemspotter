package survey

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// namedReport is a small survey in which a site is in both samples, two names
// lead to one host, and one site is its own provider.
func namedReport() Report {
	curated := []scan.SurveyRow{
		{Domain: "bank.example", Measured: "www.bank.example", Sector: "finance", TLS13: true, PQ: true,
			PQName: "X25519MLKEM768", Basis: scan.BasisAccepted, Terminator: "Cloudflare", Edge: "Cloudflare",
			Redirected: true, Chain: []string{"bank.example", "www.bank.example"},
			Evidence: []string{"header Cf-Ray"}, Signals: &scan.StoredSignals{Server: "cloudflare"}},
		{Domain: "agency.example", Measured: "agency.example", Sector: "government", Basis: scan.BasisTLS12,
			Terminator: "unidentified"},
		{Domain: "selfhosted.example", Measured: "www.selfhosted.example", Sector: "finance", TLS13: true,
			Basis: scan.BasisRefused, Terminator: "Selfhosted", Redirected: true,
			Evidence: []string{"CNAME *.selfhosted.example"}, Signals: &scan.StoredSignals{CNAME: "*.selfhosted.example"}},
		{Domain: "old-name.example", Measured: "www.selfhosted.example", Sector: "finance", TLS13: true,
			Basis: scan.BasisRefused, Terminator: "Selfhosted", Redirected: true},
	}
	ranked := []scan.SurveyRow{
		{Domain: "bank.example", Measured: "www.bank.example", Rank: 412, Stratum: "1-1k", TLS13: true, PQ: true,
			PQName: "X25519MLKEM768", Basis: scan.BasisAccepted, Terminator: "Cloudflare", Edge: "Cloudflare",
			Redirected: true, Chain: []string{"bank.example", "www.bank.example"}},
		{Domain: "drawn.example", Rank: 7301, Stratum: "1k-10k", Basis: scan.BasisTLS12, Terminator: "unidentified"},
		{Domain: "silent.example", Rank: 90211, Stratum: "10k-100k", Error: "timeout"},
	}
	return Report{
		GeneratedAt: "2026-12-03", Resolution: "dns.google",
		Curated: Describe(curated, 1, 1), Ranked: Describe(ranked, 0, 1),
	}
}

var namesInNamedReport = []string{
	"bank.example", "agency.example", "selfhosted.example", "old-name.example",
	"drawn.example", "silent.example", "412", "7301", "90211",
}

func TestHiddenNamesAreGoneFromTheDataAndTheReport(t *testing.T) {
	named := namedReport()
	hidden := HideNames(named)
	if !hidden.NamesHidden {
		t.Fatal("the report does not say its names are hidden")
	}

	data, err := json.Marshal(hidden)
	if err != nil {
		t.Fatal(err)
	}
	report := MarkdownReport(hidden)
	for _, name := range namesInNamedReport {
		if strings.Contains(string(data), name) {
			t.Errorf("the data still carries %q", name)
		}
		if strings.Contains(report, name) {
			t.Errorf("the report still carries %q", name)
		}
	}
	for _, set := range []*SampleReport{hidden.Curated, hidden.Ranked} {
		for _, row := range set.Rows {
			if row.Rank != 0 || row.Chain != nil || row.Signals != nil || row.Evidence != nil {
				t.Errorf("%s keeps its rank, chain, signals or evidence", row.Domain)
			}
		}
	}
	if !strings.Contains(report, "Site names are not shown, to protect the sites") {
		t.Error("the report does not say that names are hidden, or why")
	}
	if !strings.Contains(report, "site-0") {
		t.Error("the report's tables show no site numbers")
	}

	// The caller's report is untouched: hiding works on a copy.
	if named.NamesHidden || named.Curated.Rows[0].Domain != "bank.example" || named.Curated.Rows[0].Signals == nil {
		t.Error("hiding names changed the report it was given")
	}
}

func TestHiddenNamesKeepEveryCount(t *testing.T) {
	named := namedReport()
	hidden := HideNames(named)

	if a, b := len(named.combined()), len(hidden.combined()); a != b {
		t.Errorf("%d sites counted once with names, %d without", a, b)
	}
	for i, pair := range [][2]*SampleReport{{named.Curated, hidden.Curated}, {named.Ranked, hidden.Ranked}} {
		before, after := *pair[0], *pair[1]
		before.Rows, after.Rows = nil, nil
		x, _ := json.Marshal(before)
		y, _ := json.Marshal(after)
		if string(x) != string(y) {
			t.Errorf("sample %d: the totals changed when names were hidden:\n%s\n%s", i, x, y)
		}
		// Recomputing from the numbered rows gives the same totals again,
		// which is what --from-json does with a published file.
		again := *Redescribe(pair[1], 1-i, 1)
		again.Rows = nil
		z, _ := json.Marshal(again)
		if string(y) != string(z) {
			t.Errorf("sample %d: totals recomputed from numbered rows differ:\n%s\n%s", i, y, z)
		}
	}

	number := func(rows []scan.SurveyRow, sector, stratum string, pq bool) (domain, measured string) {
		for _, row := range rows {
			if row.Sector == sector && row.Stratum == stratum && row.PQ == pq && row.Error == "" {
				return row.Domain, row.Measured
			}
		}
		t.Fatalf("no row with sector %q, band %q, pq %v", sector, stratum, pq)
		return "", ""
	}
	// One site, drawn into both samples, has one number.
	cd, cm := number(hidden.Curated.Rows, "finance", "", true)
	rd, rm := number(hidden.Ranked.Rows, "", "1-1k", true)
	if cd != rd || cm != rm {
		t.Errorf("a site in both samples is %s (%s) in one and %s (%s) in the other", cd, cm, rd, rm)
	}
	if cd == cm {
		t.Error("a site measured on another host shows the same number for both")
	}
	// Two names that led to one host still share it.
	var shared []string
	for _, row := range hidden.Curated.Rows {
		if row.Terminator == "Selfhosted" {
			shared = append(shared, row.Measured)
		}
	}
	if len(shared) != 2 || shared[0] != shared[1] {
		t.Errorf("two names that led to one host are measured at %v", shared)
	}
	// A site measured under its own name still is.
	for _, row := range hidden.Curated.Rows {
		if row.Sector == "government" && row.Measured != row.Domain {
			t.Errorf("a site measured under its own name became %s measured at %s", row.Domain, row.Measured)
		}
	}
}

// What comes out must not depend on what the sites are called, or the order
// of the rows would say something about their names.
func TestHiddenNamesLeaveNoTraceOfTheNames(t *testing.T) {
	a := namedReport()
	b := namedReport()
	rename := func(name string) string {
		if name == "" {
			return ""
		}
		// Reverses the alphabet, so every name sorts the other way round.
		out := []byte(name)
		for i, c := range out {
			if c >= 'a' && c <= 'z' {
				out[i] = 'z' - (c - 'a')
			}
		}
		return string(out)
	}
	for _, set := range []*SampleReport{b.Curated, b.Ranked} {
		for i := range set.Rows {
			set.Rows[i].Domain = rename(set.Rows[i].Domain)
			set.Rows[i].Measured = rename(set.Rows[i].Measured)
			for j := range set.Rows[i].Chain {
				set.Rows[i].Chain[j] = rename(set.Rows[i].Chain[j])
			}
			set.Rows[i].Rank *= 3
		}
	}
	x, _ := json.Marshal(HideNames(a))
	y, _ := json.Marshal(HideNames(b))
	if string(x) != string(y) {
		t.Errorf("the same survey under other names comes out differently:\n%s\n%s", x, y)
	}
}

func TestHidingNamesTwiceChangesNothing(t *testing.T) {
	once := HideNames(namedReport())
	x, _ := json.Marshal(once)
	y, _ := json.Marshal(HideNames(once))
	if string(x) != string(y) {
		t.Error("hiding names a second time changed the data")
	}
}

func TestSiteDataNamesNobodyWhenNamesAreHidden(t *testing.T) {
	d := buildSiteData(HideNames(namedReport()))
	buf, _ := json.Marshal(d)
	for _, name := range namesInNamedReport[:6] {
		if strings.Contains(string(buf), name) {
			t.Errorf("the page's data carries %q", name)
		}
	}
	if len(d.Curated) == 0 {
		t.Error("the page's data lost its rows")
	}
	// A hand-picked site keeps its number, so a row on the page can be found
	// in the report and the data. Nothing else of it is carried over.
	for _, e := range d.Curated {
		if !strings.HasPrefix(e.Name, "site-0") || e.Measured != "" {
			t.Errorf("a hand-picked site is %q measured at %q on the page", e.Name, e.Measured)
		}
	}
	for _, e := range d.Random {
		if e.Name != "" || e.Measured != "" {
			t.Errorf("a site from the random sample is %q on the page, and should have no number there", e.Name)
		}
	}
}

// The sites of the first list are numbered from 1 with none missing, in the
// order of their rows, and a host that is on no list is called a host.
func TestHiddenNamesNumberTheListedSitesFirst(t *testing.T) {
	hidden := HideNames(namedReport())
	for i, row := range hidden.Curated.Rows {
		if want := fmt.Sprintf("site-%04d", i+1); row.Domain != want {
			t.Errorf("row %d of the hand-picked sample is %s, want %s", i+1, row.Domain, want)
		}
	}
	seen := map[string]bool{}
	for _, set := range []*SampleReport{hidden.Curated, hidden.Ranked} {
		for _, row := range set.Rows {
			seen[row.Domain] = true
			if !strings.HasPrefix(row.Domain, "site-") {
				t.Errorf("a listed site is called %s", row.Domain)
			}
			if row.Measured != "" && row.Measured != row.Domain && !strings.HasPrefix(row.Measured, "host-") {
				t.Errorf("%s was measured at %s, which is on no list and should be called a host", row.Domain, row.Measured)
			}
		}
	}
	// Six names on the two lists, one of them on both.
	if len(seen) != 6 {
		t.Errorf("%d sites are numbered, want 6", len(seen))
	}
	for n := 1; n <= len(seen); n++ {
		if !seen[fmt.Sprintf("site-%04d", n)] {
			t.Errorf("site-%04d is missing from the numbering", n)
		}
	}
}
