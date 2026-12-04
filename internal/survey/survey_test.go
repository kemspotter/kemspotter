package survey

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// repo is the top of the repository, where the published files and the
// extension are, as seen from this package's folder.
const repo = "../.."

// The same rows must always write the same report. Sectors and providers are
// counted in a map, and several of them finish with identical figures, so
// their order used to change from one run to the next.
func TestBucketsWithEqualFiguresComeOutInNameOrder(t *testing.T) {
	const want = "large blockchain cloud healthcare news payments banking"
	for run := 0; run < 50; run++ {
		m := map[string]*Bucket{
			"banking": {Name: "banking", Total: 10, PQ: 5},
			"large":   {Name: "large", Total: 20, PQ: 20},
			"tiny":    {Name: "tiny", Total: 2, PQ: 2},
		}
		for _, name := range []string{"news", "payments", "blockchain", "healthcare", "cloud"} {
			m[name] = &Bucket{Name: name, Total: 10, PQ: 10}
		}
		var names []string
		for _, b := range flatten(m, 3) {
			names = append(names, b.Name)
		}
		if got := strings.Join(names, " "); got != want {
			t.Fatalf("run %d: order is %q, want %q", run, got, want)
		}
	}
}

// normalize is what stands between a stored file and a published one. Rows
// written before signals were stored carry raw observations as evidence:
// request ids, full reverse-DNS names, and in two real cases the name of the
// access provider whose block page had answered. Those strings are dropped,
// not reinterpreted.
func TestNormalizeTrustsOnlyStoredSignals(t *testing.T) {
	rows := []scan.SurveyRow{
		{
			// Before signals were stored: only raw evidence to go on.
			Domain: "example.com", Measured: "www.example.com", TLS13: true, PQ: true,
			Terminator: "Cloudflare", Edge: "Cloudflare", Confidence: "high",
			Evidence: []string{"Cf-Ray: 8a1b2c3d4e5f6071-QQQ", "cookie __cf_bm", "Server: cloudflare"},
		},
		{
			// The block-page case, as it was actually written.
			Domain:     "blocked.example",
			Terminator: "unidentified", Confidence: "none",
			Evidence: []string{"CNAME domain.block.access-provider.example"},
		},
		{
			Domain: "down.example", Terminator: "",
			Error: "read tcp 192.0.2.19:53463->203.0.113.9:443: w",
			// An unreachable row has no attribution; anything left here by an
			// older version must go.
			Evidence: []string{"PTR server-203-0-113-7.qqq50.r.cloudfront.net"},
			Signals:  &scan.StoredSignals{CNAME: "*.cloudfront.net"},
		},
		{
			// The current format: signals on record, attribution recomputed.
			Domain: "new.example", TLS13: true,
			Signals:  &scan.StoredSignals{CNAME: "*.edgekey.net", Headers: []string{"Akamai-Grn"}},
			Evidence: []string{"stale evidence that must be recomputed"},
		},
		{
			// Attributed by an older rule set from a signal that is on record.
			Domain: "cdn.example", TLS13: true, PQ: true,
			Terminator: "something an old rule called it", Confidence: "low",
			Signals: &scan.StoredSignals{Server: "BunnyCDN"},
		},
	}
	Normalize(rows)

	buf, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{
		"QQQ", "qqq", "8a1b", "192.0.2", "203.0.113", "203-0-113", "stale", "access-provider", "__cf_bm",
	} {
		if bytes.Contains(buf, []byte(leak)) {
			t.Errorf("normalised rows still contain %q", leak)
		}
	}

	for _, i := range []int{0, 1} {
		if rows[i].Terminator != "unidentified" || rows[i].Edge != "" {
			t.Errorf("row %d = (%q, %q); a row with no stored signals cannot keep an attribution, "+
				"because nothing on record supports it", i, rows[i].Terminator, rows[i].Edge)
		}
	}
	// The measurement itself is untouched: only the attribution is recomputed.
	if !rows[0].PQ || !rows[0].TLS13 {
		t.Error("normalize changed a measurement")
	}
	if rows[2].Error != "reset" || rows[2].Evidence != nil || rows[2].Signals != nil {
		t.Errorf("row 2 = %+v, want a coarse error and nothing else", rows[2])
	}
	if rows[3].Terminator != "Akamai" {
		t.Errorf("row 3 = %q, want Akamai recomputed from its stored signals", rows[3].Terminator)
	}
	if rows[4].Terminator != "BunnyCDN" || scan.Classify(rows[4].Terminator, rows[4].Edge) != "cdn" {
		t.Errorf("row 4 = %q (%s), want BunnyCDN as a managed edge under the current rules",
			rows[4].Terminator, scan.Classify(rows[4].Terminator, rows[4].Edge))
	}

	// Normalising twice must change nothing.
	before, _ := json.Marshal(rows)
	Normalize(rows)
	after, _ := json.Marshal(rows)
	if !bytes.Equal(before, after) {
		t.Error("normalize is not idempotent")
	}
}

// A domain drawn into both samples is one endpoint, and unreachable rows are
// not endpoints at all.
func TestCombinedDeduplicatesAcrossSamples(t *testing.T) {
	r := Report{
		Curated: &SampleReport{Rows: []scan.SurveyRow{
			{Domain: "example.com", Measured: "www.example.com"},
			{Domain: "only-curated.example"},
			{Domain: "down.example", Error: "timeout"},
		}},
		Ranked: &SampleReport{Rows: []scan.SurveyRow{
			{Domain: "example.com", Measured: "www.example.com"},
			// A different domain that redirects to the same measured host.
			{Domain: "example.net", Measured: "www.example.com"},
			{Domain: "only-random.example"},
		}},
	}
	got := r.combined()
	if len(got) != 3 {
		t.Fatalf("combined() returned %d rows, want 3", len(got))
	}
	if got[0].Host() != "www.example.com" || got[1].Domain != "only-curated.example" ||
		got[2].Domain != "only-random.example" {
		t.Errorf("combined() = %v", got)
	}
	// Either sample may be absent.
	if n := len((Report{Ranked: r.Ranked}).combined()); n != 2 {
		t.Errorf("with one sample, combined() returned %d rows, want 2", n)
	}
	if n := len((Report{}).combined()); n != 0 {
		t.Errorf("with no samples, combined() returned %d rows, want 0", n)
	}
}

// The page names the institutions in the curated sample and nobody else. The
// random sample is whatever a seeded draw produced; what was found among those
// sites is published, which site was which is not.
func TestSiteData(t *testing.T) {
	random := []scan.SurveyRow{
		{Domain: "drawn-a.example", Measured: "www.drawn-a.example", Stratum: "1-1k", TLS13: true, PQ: true,
			PQName: "X25519MLKEM768", Basis: scan.BasisAccepted, Chosen: scan.ChoseClassical,
			Terminator: "Cloudflare", Edge: "Cloudflare"},
		{Domain: "drawn-b.example", Stratum: "1-1k", TLS13: true, Basis: scan.BasisRefused,
			Terminator: "nginx (self-hosted)", Addrs: 3, AddrsPQ: 1},
		{Domain: "drawn-c.example", Stratum: "1-1k", Basis: scan.BasisTLS12,
			Terminator: "Cloudflare", Edge: "Cloudflare", OffSite: true},
		{Domain: "drawn-down.example", Stratum: "1-1k", Error: "timeout"},
		{Domain: "drawn-mute.example", Stratum: "1-1k", TLS13: true, Error: "probe"},
	}
	curated := []scan.SurveyRow{
		{Domain: "bank.example", Measured: "www.bank.example", Sector: "finance", TLS13: true, PQ: true,
			PQName: "X25519MLKEM768", Basis: scan.BasisAccepted, Terminator: "Cloudflare", Edge: "Cloudflare"},
		{Domain: "agency.example", Sector: "government", Basis: scan.BasisTLS12,
			Terminator: "Cloudflare", Edge: "Cloudflare"},
		{Domain: "press.example", Sector: "media", TLS13: true, Basis: scan.BasisPassedOver,
			Terminator: "Apache (self-hosted)"},
	}
	// Enough protected Cloudflare endpoints for its default to read as "on",
	// so that the two capped ones above are a finding and not noise.
	for i := 0; i < 30; i++ {
		random = append(random, scan.SurveyRow{
			Domain: "drawn-cf-" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example", Stratum: "1k-10k",
			TLS13: true, PQ: true, PQName: "X25519MLKEM768", Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid,
			Terminator: "Cloudflare", Edge: "Cloudflare",
		})
	}
	rep := Report{
		GeneratedAt: "2026-12-03", Resolution: "dns.google",
		Ranked: Describe(random, 0, 1), Curated: Describe(curated, 1, 1),
		SecondAttempt: &scan.RetryStats{Tried: 4, Answered: 2},
		Validation: &Validation{Browser: "Chrome/158", Date: "2026-12-03",
			Ranked: &ValidationSample{Hosts: 33, Answered: 30, Agree: 30}},
	}

	d := buildSiteData(rep)
	if len(d.Random) != 33 || len(d.Curated) != 3 {
		t.Fatalf("site data has %d random and %d curated endpoints, want 33 and 3: "+
			"unmeasured rows are not endpoints", len(d.Random), len(d.Curated))
	}
	first := d.Random[0]
	if first.Name != "" || first.Measured != "" {
		t.Errorf("a random-sample endpoint is named: %+v", first)
	}
	if first.Class != "cdn" || first.PQ != 1 || first.TLS13 != 1 || first.Basis != scan.BasisAccepted || first.Band != "1-1k" {
		t.Errorf("first random endpoint = %+v", first)
	}
	if d.Random[1].Class != "software" || d.Random[1].PQ != 0 || d.Random[1].Basis != scan.BasisRefused {
		t.Errorf("second random endpoint = %+v", d.Random[1])
	}
	bank := d.Curated[0]
	if bank.Name != "bank.example" || bank.Measured != "www.bank.example" || bank.Sector != "finance" {
		t.Errorf("first curated endpoint = %+v; the curated sample is named", bank)
	}
	if d.Curated[1].Measured != "" {
		t.Error("a measured host equal to the name should be omitted, not repeated")
	}

	if d.RandomDrawn != 35 || d.RandomReachable != 33 || d.CuratedDrawn != 3 || d.CuratedPQ != 1 {
		t.Errorf("drawn %d, reachable %d, curated %d with %d protected", d.RandomDrawn, d.RandomReachable,
			d.CuratedDrawn, d.CuratedPQ)
	}
	if d.NoTLS13 != 2 {
		t.Errorf("NoTLS13 = %d, want 2", d.NoTLS13)
	}
	if len(d.NonResponse) != 2 || d.NonResponse[0].N != 1 {
		t.Errorf("non-response = %+v, want one timeout and one unanswered probe", d.NonResponse)
	}
	if len(d.Groups) != 1 || d.Groups[0].Name != "X25519MLKEM768" || d.Groups[0].N != 31 {
		t.Errorf("groups = %+v", d.Groups)
	}
	if d.Basis == nil || *d.Basis != (siteBasis{Negatives: 4, Refused: 1, PassedOver: 1, TLS12: 2, Unmeasured: 1}) {
		t.Errorf("basis = %+v", d.Basis)
	}
	if d.Reach == nil || d.Reach.Accepted != 31 || d.Reach.ChoseHybrid != 30 || d.Reach.ChoseClassical != 1 ||
		d.Reach.MultiAddress != 1 || d.Reach.Mixed != 1 || d.Reach.OffSite != 1 || d.Reach.OffSiteNoPQ != 1 {
		t.Errorf("reach = %+v", d.Reach)
	}
	if d.Random[1].Addrs != 3 || d.Random[1].AddrsPQ != 1 || d.Random[0].Addrs != 0 {
		t.Errorf("addresses on the random endpoints = %+v, %+v", d.Random[0], d.Random[1])
	}
	if d.Validation == nil || d.Validation.Ranked.Agree != 30 {
		t.Errorf("validation = %+v", d.Validation)
	}
	if d.SecondAttempt == nil || d.SecondAttempt.Answered != 2 || d.Resolution != "dns.google" {
		t.Errorf("second attempt %+v, resolution %q", d.SecondAttempt, d.Resolution)
	}

	// Two Cloudflare endpoints are capped below TLS 1.3. The curated one is
	// named; the one from the random draw is counted and described, not named.
	if d.Gap == nil || d.Gap.Managed != 34 || d.Gap.Missing != 2 || d.Gap.ByCause[causeCeiling] != 2 {
		t.Fatalf("gap = %+v", d.Gap)
	}
	named := 0
	for _, row := range d.Gap.Rows {
		if row.Name != "" {
			named++
			if row.Name != "agency.example" {
				t.Errorf("gap row names %q", row.Name)
			}
		}
	}
	if named != 1 || len(d.Gap.Rows) != 2 {
		t.Errorf("%d gap rows, %d named; want 2 and 1", len(d.Gap.Rows), named)
	}
	if d.Regional != nil {
		t.Error("regional summary present although no regional check was run")
	}

	js := SiteDataJS(rep)
	const prefix = "window.KEMSPOTTER_DATA = "
	i := bytes.Index(js, []byte(prefix))
	if i < 0 || !bytes.HasSuffix(js, []byte(";\n")) {
		t.Fatalf("site data is not a script assignment:\n%.120s", js)
	}
	var back siteData
	payload := js[i+len(prefix) : len(js)-2]
	if err := json.Unmarshal(payload, &back); err != nil {
		t.Fatalf("site data payload is not valid JSON: %v", err)
	}
	if len(back.Random) != 33 || back.Generated != "2026-12-03" {
		t.Errorf("round trip lost data: %d random endpoints, generated %q", len(back.Random), back.Generated)
	}
	// The payload is embedded in a <script>, so it must not be able to end it.
	if bytes.Contains(payload, []byte("</")) {
		t.Error("site data contains a raw </ sequence")
	}
	// No site from the random draw is named anywhere in what the page loads.
	if bytes.Contains(js, []byte("drawn-")) {
		t.Error("the site data names a site from the random sample")
	}
}

// The regional summary is subject to the same rule.
func TestSiteDataRegionalRowsAreNamedOnlyWhenCurated(t *testing.T) {
	differs := &scan.RegionalCheck{Regions: 3, Varies: true, Edges: 2, PQ: 1, NoPQ: 1,
		ByRegion: map[string]string{"na-east": scan.EdgePQ, "eu-west": scan.EdgeNoPQ}}
	rep := Report{
		GeneratedAt: "2026-12-03",
		Vantage:     &scan.VantageInfo{Resolver: "dns.google", Regions: scan.SubnetRegions[:2]},
		Curated: Describe([]scan.SurveyRow{{Domain: "bank.example", Sector: "finance", TLS13: true, PQ: true,
			Basis: scan.BasisAccepted, Terminator: "Akamai", Edge: "Akamai", Regional: differs}}, 1, 1),
		Ranked: Describe([]scan.SurveyRow{{Domain: "drawn-a.example", Stratum: "1-1k", TLS13: true, PQ: true,
			Basis: scan.BasisAccepted, Terminator: "Akamai", Edge: "Akamai", Regional: differs}}, 0, 1),
	}
	d := buildSiteData(rep)
	if d.Regional == nil || len(d.Regional.Differ) != 2 {
		t.Fatalf("regional = %+v", d.Regional)
	}
	if d.Regional.Differ[0].Name != "bank.example" || d.Regional.Differ[1].Name != "" {
		t.Errorf("differ rows = %+v; want the curated one named and first, the drawn one unnamed", d.Regional.Differ)
	}
	if bytes.Contains(SiteDataJS(rep), []byte("drawn-")) {
		t.Error("the site data names a site from the random sample")
	}
}

// ---- the published dataset ----

// These patterns are the whole vocabulary of evidence the current format can
// produce. Anything else in a published row is a raw value that got through.
var evidencePatterns = []*regexp.Regexp{
	regexp.MustCompile(`^(CNAME|PTR) \*\.[a-z0-9.-]+$`),
	regexp.MustCompile(`^header [A-Za-z0-9-]+$`),
	regexp.MustCompile(`^cookie [A-Za-z0-9_-]+\*$`),
	regexp.MustCompile(`^Via [a-z]+$`),
	regexp.MustCompile(`^Server: [A-Za-z+ ._-]+$`),
	regexp.MustCompile(`^issuer .+$`),
	regexp.MustCompile(`^HTTP \d{3}, no Server header$`),
	regexp.MustCompile(`^also matched [A-Za-z0-9 .-]+$`),
}

// addressInText finds an IPv4 address written anywhere in a string.
var addressInText = regexp.MustCompile(`\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b`)

var coarseErrors = map[string]bool{
	"": true, "dns": true, "timeout": true, "refused": true, "reset": true, "tls": true, "other": true,
	"probe": true,
}

// What each verdict may rest on. A published negative with no basis, or with
// the basis of a positive, is the failure internal/scan/basis.go exists to prevent.
var basisFor = map[bool]map[string]bool{
	true:  {scan.BasisAccepted: true},
	false: {scan.BasisRefused: true, scan.BasisPassedOver: true, scan.BasisTLS12: true},
}

// TestPublishedDataIsReduced checks the committed survey.json against the
// privacy invariant. The unit tests above show the reducers work; this shows
// the file that actually gets published went through them.
func TestPublishedDataIsReduced(t *testing.T) {
	buf, err := os.ReadFile(filepath.Join(repo, "survey.json"))
	if err != nil {
		t.Skip("no survey.json at the top of the repository")
	}
	var rep Report
	if err := json.Unmarshal(buf, &rep); err != nil {
		t.Fatalf("survey.json: %v", err)
	}

	// The survey this project publishes names no site. See hide.go.
	if !rep.NamesHidden {
		t.Error("survey.json names its sites: write it with --hide-names")
	}
	number := regexp.MustCompile(`^site-\d{4}$`)
	other := regexp.MustCompile(`^(site|host)-\d{4}$`)

	checked := 0
	for name, set := range map[string]*SampleReport{"curated": rep.Curated, "ranked": rep.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			checked++
			where := name + " " + row.Domain
			if rep.NamesHidden {
				if !number.MatchString(row.Domain) || (row.Measured != "" && !other.MatchString(row.Measured)) {
					t.Errorf("%s: a row of a file with hidden names carries a name", where)
				}
				if row.Rank != 0 || row.Chain != nil || row.Signals != nil || row.Evidence != nil {
					t.Errorf("%s: a row of a file with hidden names keeps its rank, chain, signals or evidence", where)
				}
			}
			if !coarseErrors[row.Error] {
				t.Errorf("%s: error %q is not a coarse category", where, row.Error)
			}
			for _, e := range row.Evidence {
				ok := false
				for _, p := range evidencePatterns {
					if p.MatchString(e) {
						ok = true
						break
					}
				}
				if !ok {
					t.Errorf("%s: evidence %q is not in the reduced vocabulary", where, e)
				}
			}
			// A row with its name keeps the signals its attribution came
			// from. A numbered row gives them up: see hide.go.
			if row.Error == "" && row.Signals == nil && !rep.NamesHidden {
				t.Errorf("%s: reachable row carries no stored signals", where)
			}
			if row.Error == "" && !basisFor[row.PQ][row.Basis] {
				t.Errorf("%s: hybrid key exchange recorded as %v on basis %q", where, row.PQ, row.Basis)
			}
			if row.Error == "" && (row.Basis == scan.BasisTLS12) == row.TLS13 {
				t.Errorf("%s: basis %q on a row whose TLS 1.3 flag is %v", where, row.Basis, row.TLS13)
			}
			if row.Error != "" && (row.PQ || row.Basis != "" || row.Grade != "" || row.Chosen != "" || row.Addrs != 0) {
				t.Errorf("%s: an unmeasured row carries a verdict", where)
			}
			if row.Chosen != "" && (!row.PQ || (row.Chosen != scan.ChoseHybrid && row.Chosen != scan.ChoseClassical)) {
				t.Errorf("%s: choice %q recorded on a row whose hybrid flag is %v", where, row.Chosen, row.PQ)
			}
			if row.Addrs == 1 || row.Addrs > scan.MaxAddresses || row.AddrsPQ > row.Addrs || row.AddrsPQ < 0 {
				t.Errorf("%s: %d of %d addresses offer a hybrid group, which cannot be", where, row.AddrsPQ, row.Addrs)
			}
			if row.Addrs > 1 && row.PQ && row.AddrsPQ == 0 {
				t.Errorf("%s: the measured address offers a hybrid group and the count of addresses that do is 0", where)
			}

			// Everything attributable to the observation, serialised, must be
			// free of addresses. Hostnames in the redirect chain are the
			// subject of the measurement and are checked separately below.
			part, _ := json.Marshal(struct {
				T, E, S string
				Ev      []string
				Sig     *scan.StoredSignals
				Reg     *scan.RegionalCheck
			}{row.Terminator, row.Edge, row.Software, row.Evidence, row.Signals, row.Regional})
			if addressInText.Match(part) {
				t.Errorf("%s: an address survives in the stored observation: %s", where, part)
			}
			if s := row.Signals; s != nil {
				if s.Server != scan.SanitizeServer(s.Server) {
					t.Errorf("%s: stored Server %q is not in reduced form", where, s.Server)
				}
				for _, n := range append([]string{s.CNAME}, s.PTR...) {
					if n == "" {
						continue
					}
					if n != scan.ReduceDNSName(n) {
						t.Errorf("%s: stored DNS name %q is not in reduced form", where, n)
					}
					// A server that did not prove its name may be something that
					// answered in the site's place, and a name no rule knows may
					// then be the access network's.
					if _, known := scan.ReduceDNS(strings.TrimPrefix(n, "*")); row.NameMismatch && !known {
						t.Errorf("%s: unrecognised DNS name %q stored for a server that did not "+
							"present a certificate for the host", where, n)
					}
				}
				if len(s.PTR) > scan.MaxPTR {
					t.Errorf("%s: %d reverse names stored, more than the bound of %d", where, len(s.PTR), scan.MaxPTR)
				}
				for _, h := range s.Headers {
					if !scan.IsVendorHeader(h) {
						t.Errorf("%s: stored header %q is not one a rule consults", where, h)
					}
				}
			}
			for _, h := range row.Chain {
				if addressInText.MatchString(h) && strings.Count(h, ".") == 3 {
					t.Errorf("%s: redirect chain contains a bare address %q", where, h)
				}
			}
		}
	}
	if checked == 0 {
		t.Error("survey.json contains no rows")
	}
}

// A name whose addresses disagree is counted, and the estimate is made again
// both ways: by every address and by any address. The rows are the kind
// TestTheOtherAddressesAreAsked measures.
func TestMixedAddressesAreCountedBothWays(t *testing.T) {
	rows := []scan.SurveyRow{
		{Domain: "a.example", Stratum: "1-1k", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Addrs: 2, AddrsPQ: 1},
		{Domain: "b.example", Stratum: "1-1k", TLS13: true, Basis: scan.BasisRefused, Addrs: 3, AddrsPQ: 2},
		{Domain: "c.example", Stratum: "1-1k", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Addrs: 2, AddrsPQ: 2},
		{Domain: "d.example", Stratum: "1-1k", TLS13: true, Basis: scan.BasisRefused},
	}
	got := Describe(rows, 0, 1)
	if got.MultiAddress != 3 || got.Mixed != 2 {
		t.Errorf("several addresses %d, disagreeing %d; want 3 and 2", got.MultiAddress, got.Mixed)
	}
	est := EstimatePopulation(rows, DefaultStrata[:1], "test", 1)
	every, some := byAddress(rows, &est)
	if est.PQ != 2 || every.PQ != 1 || some.PQ != 3 {
		t.Errorf("counted by the measured address %d, by every address %d, by any %d; want 2, 1, 3",
			est.PQ, every.PQ, some.PQ)
	}
}

// A row whose hybrid group was accepted and then passed over for a classical
// one is counted as passed over, and a row whose hybrid group was chosen is
// not. The rows are the two TestAcceptingIsNotChoosing measures.
func TestPassingOverIsCounted(t *testing.T) {
	chosen := scan.SurveyRow{Domain: "site.example", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseHybrid}
	passed := scan.SurveyRow{Domain: "site.example", TLS13: true, PQ: true, Basis: scan.BasisAccepted, Chosen: scan.ChoseClassical}
	if got := Describe([]scan.SurveyRow{chosen}, 0, 1); got.PassedOver != 0 {
		t.Errorf("PassedOver = %d for a row whose hybrid group was chosen, want 0", got.PassedOver)
	}
	if got := Describe([]scan.SurveyRow{passed}, 0, 1); got.PassedOver != 1 {
		t.Errorf("PassedOver = %d for a row whose hybrid group was passed over, want 1", got.PassedOver)
	}
}
