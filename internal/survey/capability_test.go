package survey

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// The observed default is decided on confidence bounds, not point estimates,
// so a handful of endpoints cannot establish what a provider does. And below
// MinNamed endpoints nothing is said at all, whatever the bounds allow.
func TestObservedDefault(t *testing.T) {
	for _, c := range []struct {
		pq, tls13 int
		want      string
	}{
		{333, 334, defaultOn},    // overwhelming
		{14, 14, defaultOn},      // 14 of 14: lower bound 78%
		{11, 11, defaultUnclear}, // 11 of 11: lower bound 74%, just short
		{3, 3, defaultUnclear},   // three for three proves nothing
		{0, 12, defaultOff},      // 0 of 12: upper bound 24%
		{0, 10, defaultOff},      // 0 of 10: upper bound 28%, and enough to say so
		{0, 9, defaultUnclear},   // 0 of 9: the bounds would say off, and nine is too few
		{0, 6, defaultUnclear},   // the same
		{0, 4, defaultUnclear},   // the same
		{10, 15, defaultMixed},   // enough endpoints, and genuinely split
		{5, 9, defaultUnclear},   // split, but too few to call mixed
		{2, 3, defaultUnclear},   // the same
		{0, 0, defaultUnclear},   // no TLS 1.3 endpoints at all
	} {
		if got := observedDefault(c.pq, c.tls13); got != c.want {
			lo, hi := wilson(c.pq, c.tls13)
			t.Errorf("observedDefault(%d of %d) = %q, want %q (CI %.1f–%.1f)",
				c.pq, c.tls13, got, c.want, 100*lo, 100*hi)
		}
	}
}

func gapRow(domain, term string, tls13, pq bool) scan.SurveyRow {
	return scan.SurveyRow{Domain: domain, Measured: "www." + domain, Terminator: term, Edge: term, TLS13: tls13, PQ: pq}
}

// madeUpEdges makes names that belong to nobody count as managed edges for
// one test, so that no real company stands beside an invented result.
func madeUpEdges(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, taken := scan.StackClasses[n]; taken {
			t.Fatalf("%q is a real entry", n)
		}
		scan.StackClasses[n] = "cdn"
	}
	t.Cleanup(func() {
		for _, n := range names {
			delete(scan.StackClasses, n)
		}
	})
}

// gapRows is a sample with one edge of each kind: on by default, off, split,
// and two that are too small to judge.
func gapRows(t *testing.T) []scan.SurveyRow {
	madeUpEdges(t, "Edge Alpha", "Edge Beta", "Edge Gamma", "Edge Delta", "Edge Epsilon")
	var rows []scan.SurveyRow
	// A provider that plainly defaults to on: 30 covered customers...
	for i := 0; i < 30; i++ {
		rows = append(rows, gapRow("covered"+strings.Repeat("x", i)+".example", "Edge Alpha", true, true))
	}
	// ...two who capped TLS below 1.3, and one with TLS 1.3 but no hybrid.
	rows = append(rows,
		gapRow("capped-a.example", "Edge Alpha", false, false),
		gapRow("capped-b.example", "Edge Alpha", false, false),
		gapRow("odd.example", "Edge Alpha", true, false),
	)
	// A provider that offers it to nobody, with enough endpoints to say so.
	for i := 0; i < 12; i++ {
		rows = append(rows, gapRow("none"+strings.Repeat("x", i)+".example", "Edge Beta", true, false))
	}
	// A provider that is split, with enough endpoints to say so.
	for i := 0; i < 15; i++ {
		rows = append(rows, gapRow("split"+strings.Repeat("x", i)+".example", "Edge Gamma", true, i < 10))
	}
	// Two providers too small to judge. On the second nobody has it, and six
	// endpoints are still too few to say that of a company.
	rows = append(rows,
		gapRow("n1.example", "Edge Delta", true, true),
		gapRow("n2.example", "Edge Delta", true, false),
	)
	for i := 0; i < 6; i++ {
		rows = append(rows, gapRow("few"+strings.Repeat("x", i)+".example", "Edge Epsilon", true, false))
	}
	// None of these are managed edges, so none belong in the analysis.
	rows = append(rows,
		scan.SurveyRow{Domain: "self.example", Terminator: "nginx (self-hosted)", TLS13: true},
		scan.SurveyRow{Domain: "lb.example", Terminator: "AWS ELB", Edge: "AWS ELB", TLS13: true},
		scan.SurveyRow{Domain: "unknown.example", Terminator: "unidentified", TLS13: true},
		scan.SurveyRow{Domain: "down.example", Terminator: "Edge Alpha", Edge: "Edge Alpha", Error: "timeout"},
	)
	return rows
}

func TestCapabilityGapSeparatesCauses(t *testing.T) {
	g := capabilityGap(gapRows(t))

	if g.Managed != 33+12+15+2+6 {
		t.Errorf("Managed = %d, want %d", g.Managed, 33+12+15+2+6)
	}
	if g.Missing != 3+12+5+1+6 {
		t.Errorf("Missing = %d, want %d", g.Missing, 3+12+5+1+6)
	}
	for cause, want := range map[string]int{
		causeCeiling: 2, causeException: 1, causeProvider: 12, causeMixed: 5, causeUnclear: 1 + 6,
	} {
		if got := g.ByCause[cause]; got != want {
			t.Errorf("ByCause[%s] = %d, want %d", cause, got, want)
		}
	}
	total := 0
	for _, n := range g.ByCause {
		total += n
	}
	if total != g.Missing || len(g.Rows) != g.Missing {
		t.Errorf("causes sum to %d and %d rows are listed, but %d endpoints are missing it",
			total, len(g.Rows), g.Missing)
	}

	byName := map[string]ProviderGap{}
	for _, p := range g.Providers {
		byName[p.Name] = p
	}
	on := byName["Edge Alpha"]
	if on.Total != 33 || on.PQ != 30 || on.TLS13NoPQ != 1 || on.Capped != 2 {
		t.Errorf("Edge Alpha = %+v, want 33 endpoints: 30 covered, 1 TLS 1.3 without, 2 capped", on)
	}
	// The default is judged on TLS 1.3 endpoints only: 30 of 31, not 30 of 33.
	// Capped endpoints cannot offer a hybrid group whatever the provider does.
	if on.DefaultPct < 96.7 || on.DefaultPct > 96.8 {
		t.Errorf("Edge Alpha default = %.2f%%, want 30/31 = 96.77%%", on.DefaultPct)
	}
	for name, want := range map[string]string{
		"Edge Alpha": defaultOn, "Edge Beta": defaultOff, "Edge Gamma": defaultMixed,
		"Edge Delta": defaultUnclear, "Edge Epsilon": defaultUnclear,
	} {
		if got := byName[name].Default; got != want {
			t.Errorf("%s default = %q, want %q", name, got, want)
		}
	}
	if g.Providers[0].Name != "Edge Alpha" {
		t.Errorf("providers should be ordered by size; first is %q", g.Providers[0].Name)
	}

	ceiling := g.rowsWith(causeCeiling)
	if len(ceiling) != 2 || ceiling[0].Domain != "capped-a.example" || ceiling[0].TLS13 {
		t.Errorf("ceiling rows = %+v, want the two capped Edge Alpha endpoints", ceiling)
	}
}

// The report gives no table of rates by named provider and no list of
// observed defaults by name. It names an edge beside an endpoint only where
// the edge can already do this and the customer's setting is in the way, and
// it says who has to act before any such table.
func TestTheReportGivesNoRatesByProvider(t *testing.T) {
	// One more endpoint on a small edge, and this one stops at TLS 1.2, so
	// that it is listed by itself among the endpoints that cannot migrate.
	rows := append(gapRows(t), gapRow("old.example", "Edge Delta", false, false))
	md := MarkdownReport(Report{GeneratedAt: "2026-12-04", Ranked: Describe(rows, 0, MinNamed)})

	for _, gone := range []string{"| Terminator | Post-quantum |", "| Edge | Endpoints |", "Observed default", "## By TLS terminator"} {
		if strings.Contains(md, gone) {
			t.Errorf("the report still has %q", gone)
		}
	}
	note := strings.Index(md, "**Who has to act.**")
	first := strings.Index(md, "| Endpoint | Measured host | Edge |")
	if note < 0 || first < 0 || note > first {
		t.Fatalf("the note on who has to act (at %d) should come before the first table that names an edge (at %d)", note, first)
	}

	// A small edge is named nowhere, and its endpoint that cannot migrate is
	// listed without the name.
	for _, small := range []string{"Edge Delta", "Edge Epsilon"} {
		if strings.Contains(md, small) {
			t.Errorf("%s has fewer than %d endpoints and the report names it", small, MinNamed)
		}
	}
	if stuck := between(t, md, "cannot migrate at all", "\n\n## "); !strings.Contains(stuck, "| old.example |") ||
		!strings.Contains(stuck, "| other (fewer than 10 in the survey) |") {
		t.Errorf("the endpoint on a small edge that cannot migrate should be listed without the edge's name:\n%s", stuck)
	}

	// The edge that is on by default is named beside its customers whose own
	// setting is in the way. The edge that leaves it off is not named beside
	// the endpoints that wait on it.
	if !strings.Contains(md, "| capped-a.example | — | Edge Alpha |") && !strings.Contains(md, "| Edge Alpha |") {
		t.Errorf("the capable edge should be named beside the endpoints one setting away")
	}
	waiting := between(t, md, "### 12 endpoints are waiting on their provider", "\n## ")
	if strings.Contains(waiting, "Edge Beta") || !strings.Contains(waiting, "| Endpoint | Measured host |\n") {
		t.Errorf("the endpoints waiting on a provider should be listed without the provider's name:\n%s", waiting)
	}
	if strings.Contains(md, "Edge Beta") || strings.Contains(md, "Edge Gamma") {
		t.Errorf("an edge that is off or split by default has no place in the report by name")
	}
}

// The published data and report follow the same rule.
func TestThePublishedSurveyGivesNoRatesByProvider(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(repo, "survey.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"by_terminator"`) {
		t.Errorf("survey.json carries rates by provider")
	}
	var rep Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	report, err := os.ReadFile(filepath.Join(repo, "PQC-ADOPTION.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"| Terminator | Post-quantum |", "| Edge | Endpoints |", "Observed default", "are waiting on their provider"} {
		if strings.Contains(string(report), gone) {
			t.Errorf("the published report still has %q", gone)
		}
	}
	if !strings.Contains(string(report), "**Who has to act.**") {
		t.Errorf("the published report does not say who has to act")
	}
}

// between returns the part of a report from one marker to the next.
func between(t *testing.T, text, from, to string) string {
	t.Helper()
	i := strings.Index(text, from)
	if i < 0 {
		t.Fatalf("the report has no %q", from)
	}
	j := strings.Index(text[i:], to)
	if j < 0 {
		t.Fatalf("the report has no %q after %q", to, from)
	}
	return text[i : i+j]
}

// With nothing behind a managed edge there is no analysis to print.
func TestCapabilityGapEmpty(t *testing.T) {
	g := capabilityGap([]scan.SurveyRow{{Domain: "self.example", Terminator: "nginx (self-hosted)", TLS13: true}})
	if g.Managed != 0 || g.Missing != 0 || len(g.Rows) != 0 {
		t.Errorf("got %+v, want an empty analysis", g)
	}
}
