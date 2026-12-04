package survey

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// An off-site redirect is counted, and the count survives being written out
// and read back, although the rows do not carry it. The rows are the two
// TestAnOffSiteRedirectIsMarkedOnTheRow measures.
func TestAnOffSiteRedirectIsCountedAndNotStored(t *testing.T) {
	moved := scan.SurveyRow{Domain: "moved.example", TLS13: true, Basis: scan.BasisRefused, OffSite: true}
	stays := scan.SurveyRow{Domain: "stays.example", TLS13: true, Basis: scan.BasisRefused}

	// A row that was not measured is in no count, wherever it points.
	down := scan.SurveyRow{Domain: "down.example", Error: "timeout", OffSite: true}
	sample := Describe([]scan.SurveyRow{moved, stays, down}, 0, 1)
	if sample.OffSite != 1 || sample.OffSiteNoPQ != 1 {
		t.Errorf("off-site %d, of which without a hybrid group %d; want 1 and 1", sample.OffSite, sample.OffSiteNoPQ)
	}

	// What is written out holds the count and nothing about which row, or
	// where it pointed.
	stored, err := json.Marshal(sample)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"new-home", "example.net", "welcome", "offSite", "off_site\":true"} {
		if strings.Contains(string(stored), leak) {
			t.Errorf("the stored sample contains %q: %s", leak, stored)
		}
	}
	if !strings.Contains(string(stored), `"redirects_off_site":1`) {
		t.Errorf("the stored sample has lost the count: %s", stored)
	}

	// So a report re-made from the stored rows cannot recount it, and has to
	// carry it over. Everything else is still recomputed.
	var back SampleReport
	if err := json.Unmarshal(stored, &back); err != nil {
		t.Fatal(err)
	}
	if fresh := Describe(back.Rows, 0, 1); fresh.OffSite != 0 {
		t.Errorf("the rows alone gave an off-site count of %d; they are not supposed to hold it", fresh.OffSite)
	}
	back.Reachable, back.PQ = 99, 99 // a hand-edited summary
	again := Redescribe(&back, 0, 1)
	if again.OffSite != 1 || again.OffSiteNoPQ != 1 {
		t.Errorf("re-rendered: off-site %d, without a hybrid group %d; want 1 and 1", again.OffSite, again.OffSiteNoPQ)
	}
	if again.Reachable != 2 || again.PQ != 0 {
		t.Errorf("re-rendered: reachable %d, hybrid %d; the other figures come from the rows", again.Reachable, again.PQ)
	}

	// And the report says how many, in the paragraph that says why they were
	// not followed.
	md := MarkdownReport(Report{GeneratedAt: "2026-12-03", Curated: again})
	if !strings.Contains(md, "1 of the 2 endpoints measured in the curated sample answer that way, 1 of them without a hybrid group.") {
		t.Error("the report does not say how many endpoints redirect off-site")
	}
}

// ---- the browser check ----

func checkFile(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "validation.json")
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// checkedReport is a survey of five hosts in each sample. One curated row and
// one random row measured the same host, and one random row was not measured.
func checkedReport() Report {
	curated := []scan.SurveyRow{
		{Domain: "a.example", Measured: "www.a.example", Sector: "bank", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid},
		{Domain: "b.example", Sector: "bank", TLS13: true, Basis: scan.BasisRefused},
		{Domain: "c.example", Sector: "bank", Basis: scan.BasisTLS12},
		{Domain: "d.example", Sector: "bank", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid, Addrs: 4, AddrsPQ: 1},
		{Domain: "e.example", Sector: "bank", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid},
	}
	random := []scan.SurveyRow{
		{Domain: "www.a.example", Stratum: "1-1k", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid},
		{Domain: "f.example", Stratum: "1-1k", TLS13: true, Basis: scan.BasisRefused, Addrs: 2, AddrsPQ: 1},
		{Domain: "g.example", Stratum: "1-1k", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid},
		{Domain: "h.example", Stratum: "1-1k", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid},
		{Domain: "i.example", Stratum: "1-1k", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid},
		{Domain: "j.example", Stratum: "1-1k", Error: "timeout"},
	}
	est := EstimatePopulation(random, DefaultStrata[:1], "test", 1)
	return Report{
		GeneratedAt: "2026-12-03", Resolution: "dns.google",
		Curated: Describe(curated, 1, 1), Ranked: Describe(random, 0, 1), Population: &est,
	}
}

const goodCheck = `{
  "browser": "Chrome/158.0.0.0", "date": "2026-12-03", "resolver": "dns.google", "scripts": false,
  "curated": {"hosts": 5, "answered": 5, "agree": 5, "differ": 0, "differ_mixed": 0,
              "onward_same_site": 1, "onward_same_site_differs": 0,
              "off_site": 2, "off_site_gains": 1, "off_site_loses": 0},
  "ranked":  {"hosts": 5, "answered": 4, "agree": 3, "differ": 1, "differ_mixed": 1,
              "onward_same_site": 0, "onward_same_site_differs": 0,
              "off_site": 1, "off_site_gains": 0, "off_site_loses": 1}
}`

// A summary of a browser's results is quoted only beside the rows the browser
// was pointed at. One made against another run's hosts would lend those rows
// an agreement nobody observed.
func TestABrowserCheckIsQuotedOnlyBesideItsOwnRows(t *testing.T) {
	rep := checkedReport()
	if got := measuredHosts(rep.Curated); got != 5 {
		t.Fatalf("curated hosts measured = %d, want 5", got)
	}
	if got := measuredHosts(rep.Ranked); got != 5 {
		t.Fatalf("random hosts measured = %d, want 5: an unmeasured row is not a host the browser is sent to", got)
	}
	if measuredHosts(nil) != 0 {
		t.Error("a sample that was not run has hosts")
	}

	v, err := LoadValidation(checkFile(t, goodCheck))
	if err != nil {
		t.Fatal(err)
	}
	if v.Browser != "Chrome/158.0.0.0" || v.Scripts || v.Curated.Agree != 5 || v.Ranked.DifferMixed != 1 ||
		v.Curated.OffSiteGains != 1 || v.Ranked.OffSiteLoses != 1 || v.Curated.OnwardSameSite != 1 {
		t.Errorf("read as %+v, curated %+v, random %+v", v, v.Curated, v.Ranked)
	}
	if err := v.Fits(rep); err != nil {
		t.Errorf("a check of these very hosts was turned away: %v", err)
	}

	// The same summary beside a survey with one more host.
	more := checkedReport()
	more.Ranked = Describe(append(more.Ranked.Rows, scan.SurveyRow{Domain: "k.example", Stratum: "1-1k", Basis: scan.BasisTLS12}), 0, 1)
	if err := v.Fits(more); err == nil || !strings.Contains(err.Error(), "different data") {
		t.Errorf("a check of 5 hosts was accepted for a survey of 6: %v", err)
	}

	// Counts that cannot all be true.
	bad := *v
	bad.Ranked = &ValidationSample{Hosts: 5, Answered: 4, Agree: 4, Differ: 1}
	if err := bad.Fits(rep); err == nil || !strings.Contains(err.Error(), "do not add up") {
		t.Errorf("agree 4 + differ 1 of 4 answered was accepted: %v", err)
	}
	bad.Ranked = &ValidationSample{Hosts: 5, Answered: 6, Agree: 6}
	if err := bad.Fits(rep); err == nil {
		t.Error("more answers than hosts was accepted")
	}

	// A check of one sample only is still a check.
	one := Validation{Browser: "Chrome/158", Curated: v.Curated}
	if err := one.Fits(rep); err != nil {
		t.Errorf("a check of the curated sample alone was turned away: %v", err)
	}

	for name, body := range map[string]string{
		"not JSON":             `{"browser": `,
		"another kind of file": `{"generated_at": "2026-12-03", "curated": {"rows": []}}`,
		"no samples":           `{"browser": "Chrome/158", "date": "2026-12-03"}`,
	} {
		if _, err := LoadValidation(checkFile(t, body)); err == nil {
			t.Errorf("%s was read as a browser check", name)
		}
	}
	if _, err := LoadValidation(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Error("a file that does not exist was read as a browser check")
	}
}

func TestTheBrowserCheckIsReported(t *testing.T) {
	rep := checkedReport()
	without := MarkdownReport(rep)
	if strings.Contains(without, "Does a browser see") || strings.Contains(without, "whether a real browser sees") {
		t.Error("a report with no browser check talks about one")
	}

	v, err := LoadValidation(checkFile(t, goodCheck))
	if err != nil {
		t.Fatal(err)
	}
	rep.Validation = v
	md := MarkdownReport(rep)
	for _, want := range []string{
		"## Does a browser see what the probe sees?",
		"On 2026-12-03, Chrome/158.0.0.0 was pointed at every host measured here, with scripts disabled",
		"resolving names through `dns.google` as the survey does",
		"| Curated | 5 | 5 | **5** (100.0%) | 0 |",
		"| Random | 5 | 4 | **3** (75.0%) | 1 |",
		// The one difference is at a name whose addresses disagree, and a
		// count of one is written as one.
		"The one difference is at a name whose addresses are recorded above as disagreeing with each other.",
		"From 3 of the hosts the browser was sent on to a different site.",
		"At 1 of those the destination offered a hybrid group though the host measured does not, and at 1 it was the other way round.",
		"From 1 more it was sent to another host of the same site",
		"and in every such case the answer there was the same.",
		"and whether a real browser sees what the probe saw",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
	// "Recorded above" has to be true: the names come first.
	names := strings.Index(md, "names are served from addresses that disagree")
	if check := strings.Index(md, "## Does a browser see"); names < 0 || names > check {
		t.Error("the browser check refers to a list of names that does not come before it")
	}

	// The other two things it can say about differences.
	v.Ranked.Agree, v.Ranked.Differ, v.Ranked.DifferMixed = 4, 0, 0
	if md := MarkdownReport(rep); !strings.Contains(md, "No host that answered gave the browser a different result") {
		t.Error("full agreement is not stated")
	}
	v.Ranked.Agree, v.Ranked.Differ, v.Ranked.DifferMixed = 2, 2, 2
	if md := MarkdownReport(rep); !strings.Contains(md, "Every one of the 2 differences is at a name whose addresses are recorded above as disagreeing") {
		t.Error("two differences, both at names whose addresses disagree, are not reported as such")
	}
	v.Ranked.Agree, v.Ranked.Differ, v.Ranked.DifferMixed = 3, 1, 0
	if md := MarkdownReport(rep); !strings.Contains(md, "The one difference is at a name whose addresses agree with each other") ||
		!strings.Contains(md, "It is unexplained.") {
		t.Error("a single difference that nothing accounts for is not called unexplained")
	}
	v.Ranked.Agree, v.Ranked.Differ, v.Ranked.DifferMixed = 1, 3, 0
	if md := MarkdownReport(rep); !strings.Contains(md, "None of the 3 differences is at a name whose addresses disagree") ||
		!strings.Contains(md, "They are unexplained.") {
		t.Error("differences that nothing accounts for are not called unexplained")
	}
	v.Ranked.Agree, v.Ranked.Differ, v.Ranked.DifferMixed = 0, 4, 2
	if md := MarkdownReport(rep); !strings.Contains(md, "2 of the 4 differences are at names whose addresses are recorded above") ||
		!strings.Contains(md, "The other 2 are unexplained.") {
		t.Error("a count of two is not written in the plural")
	}
	v.Ranked.Agree, v.Ranked.Differ, v.Ranked.DifferMixed = 2, 2, 1
	v.Ranked.OnwardSameSiteDiffers = 1
	md = MarkdownReport(rep)
	if !strings.Contains(md, "1 of the 2 differences is at a name whose addresses are recorded above") ||
		!strings.Contains(md, "The other one is unexplained.") {
		t.Error("a difference nothing accounts for is not called unexplained")
	}
	if !strings.Contains(md, "and in 1 of those the answer there was different.") {
		t.Error("a different answer further along the same site is not reported")
	}

	// It survives the round trip through the stored data, counts only.
	stored, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var back Report
	if err := json.Unmarshal(stored, &back); err != nil {
		t.Fatal(err)
	}
	if back.Validation == nil || *back.Validation.Ranked != *v.Ranked || back.Validation.Browser != v.Browser {
		t.Errorf("stored and read back as %+v", back.Validation)
	}
	if strings.Contains(string(stored), "lastHost") || strings.Contains(string(stored), "seen") {
		t.Error("per-host browser results reached the stored report")
	}
}

// ---- what the report says about its own reach ----

func TestApexExamplesComeFromTheRows(t *testing.T) {
	weak := func(domain, to string) scan.SurveyRow {
		return scan.SurveyRow{Domain: domain, Measured: to, Redirected: true, ApexMeasured: true, TLS13: true, PQ: true,
			Basis: scan.BasisAccepted}
	}
	curated := []scan.SurveyRow{
		weak("tax.example", "www.tax.example"),
		// Not examples: the apex has TLS 1.3 as well; the apex was never
		// measured; the destination has none either; the row was not measured.
		{Domain: "fine.example", Measured: "www.fine.example", Redirected: true, ApexMeasured: true, ApexTLS13: true, TLS13: true},
		{Domain: "unknown.example", Measured: "www.unknown.example", Redirected: true, TLS13: true},
		{Domain: "old.example", Measured: "www.old.example", Redirected: true, ApexMeasured: true, Basis: scan.BasisTLS12},
		{Domain: "down.example", Measured: "www.down.example", Redirected: true, ApexMeasured: true, TLS13: true, Error: "timeout"},
		weak("health.example", "portal.health.example"),
	}
	random := []scan.SurveyRow{
		weak("tax.example", "www.tax.example"), // drawn into both samples: named once
		weak("shop.example", "www.shop.example"),
		weak("news.example", "www.news.example"),
	}
	rep := Report{Curated: Describe(curated, 0, 1), Ranked: Describe(random, 0, 1)}

	names, more := apexExamples(rep, 8)
	if strings.Join(names, " ") != "tax.example health.example shop.example news.example" || more != 0 {
		t.Errorf("examples = %v and %d more; want the curated ones first, each once", names, more)
	}
	names, more = apexExamples(rep, 3)
	if len(names) != 3 || more != 1 {
		t.Errorf("limited to 3: %v and %d more", names, more)
	}
	if names, more := apexExamples(Report{}, 8); names != nil || more != 0 {
		t.Errorf("a report with no samples has examples: %v", names)
	}

	// The first target whose site is somewhere other than its www.
	if from, to := notWWW(rep); from != "health.example" || to != "portal.health.example" {
		t.Errorf("notWWW = %q -> %q", from, to)
	}
	onlyWWW := Report{Curated: Describe([]scan.SurveyRow{
		weak("tax.example", "www.tax.example"),
		{Domain: "www.bare.example", Measured: "bare.example", Redirected: true, TLS13: true},
	}, 0, 1)}
	if from, to := notWWW(onlyWWW); from != "" || to != "" {
		t.Errorf("notWWW = %q -> %q where every redirect is to or from www", from, to)
	}

	for want, in := range map[string][]string{
		"":                                     nil,
		"`a.example`":                          {"a.example"},
		"`a.example` and `b.example`":          {"a.example", "b.example"},
		"`a.example`, `b.example` and `c.gov`": {"a.example", "b.example", "c.gov"},
	} {
		if got := codeList(in); got != want {
			t.Errorf("codeList(%v) = %q, want %q", in, got, want)
		}
	}

	// And the report is written from them. None of these names is in the code.
	md := MarkdownReport(rep)
	if !strings.Contains(md, "In this run `tax.example`, `health.example`, `shop.example` and `news.example` answered nothing newer than TLS 1.2 at the apex") {
		t.Error("the report does not name this run's examples")
	}
	if !strings.Contains(md, "Nor is the target always `www`: `health.example` redirects to `portal.health.example`.") {
		t.Error("the report does not show a redirect to something other than www")
	}
}

func TestNamesWhoseAddressesDisagreeAreListed(t *testing.T) {
	rep := checkedReport()
	md := MarkdownReport(rep)
	for _, want := range []string{
		"## 2 names are served from addresses that disagree",
		"| d.example | 4 | 1 | hybrid group |",
		"| f.example | 2 | 1 | no hybrid group |",
		"2 names answered from more than one address, and at 2 of them the addresses disagree",
		// Four of five reachable by the measured address; three when every
		// address has to offer the group, and all five when any one does.
		"Counting such a name only when every address offers a hybrid group gives 80.0%, and counting it when any address does gives 100.0%.",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q", want)
		}
	}

	// Addresses that agree are no finding, whichever way they agree.
	agree := Report{Curated: Describe([]scan.SurveyRow{
		{Domain: "a.example", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Addrs: 3, AddrsPQ: 3},
		{Domain: "b.example", TLS13: true, Basis: scan.BasisRefused, Addrs: 2},
	}, 0, 1)}
	var b strings.Builder
	writeMixed(&b, agree)
	if b.Len() != 0 {
		t.Errorf("names whose addresses agree were listed: %s", b.String())
	}
	if md := MarkdownReport(agree); !strings.Contains(md, "2 names answered from more than one address, and at 0 of them the addresses disagree") ||
		strings.Contains(md, "Those are listed further down") {
		t.Error("the report should say that several addresses answered and none disagreed, and promise no list")
	}
}

// An endpoint that accepts the hybrid group and hands a browser the classical
// one is counted as offering it, and the report says how much rides on that.
func TestPassedOverEndpointsAreCountedBothWays(t *testing.T) {
	rep := checkedReport()
	if n, _ := chosenOnly(rep.Ranked.Rows, rep.Population); n != 0 {
		t.Fatalf("%d endpoints passed over in a sample where none does", n)
	}
	if strings.Contains(MarkdownReport(rep), "took the classical key share from a browser's hello") {
		t.Error("the report makes the adjustment when there is nothing to adjust")
	}

	rows := append([]scan.SurveyRow(nil), rep.Ranked.Rows...)
	rows[2].Chosen = scan.ChoseClassical
	est := EstimatePopulation(rows, DefaultStrata[:1], "test", 1)
	rep.Ranked, rep.Population = Describe(rows, 0, 1), &est

	n, alt := chosenOnly(rows, &est)
	if n != 1 || est.PQ != 4 || alt.PQ != 3 {
		t.Fatalf("%d passed over; counted %d, and %d when the group has to be chosen; want 1, 4, 3", n, est.PQ, alt.PQ)
	}
	if rows[2].PQ != true {
		t.Error("the re-estimate changed the rows it was given")
	}
	md := MarkdownReport(rep)
	if !strings.Contains(md, "1 of the endpoints counted above accept a hybrid group and still took the classical key share") ||
		!strings.Contains(md, "gives 60.0%") {
		t.Error("the report does not say what the estimate is without the endpoints that pass the group over")
	}
	// Both samples together, each host once: three curated and three random.
	if !strings.Contains(md, "Of the 6 endpoints that accepted a hybrid group, 5 took the hybrid share, 1 took the classical one and 0 gave that hello no answer") {
		t.Error("the method section does not say what the endpoints chose")
	}
}
