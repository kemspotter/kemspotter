package survey

import (
	"math"
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// The Wilson interval is load-bearing for every percentage the report
// publishes, so it is checked against fixtures computed by a separate
// implementation written from the definition (in Python), not transcribed from
// the Go code. A fixture copied out of the code under test would pass by
// construction and prove nothing.
func TestWilsonKnownValues(t *testing.T) {
	cases := []struct {
		k, n   int
		lo, hi float64
	}{
		// The extremes are the whole reason for preferring Wilson: the normal
		// approximation gives a zero-width interval at both of these.
		{0, 10, 0.000000, 0.277533},
		{10, 10, 0.722467, 1.000000},
		{5, 10, 0.236593, 0.763407},
		{1, 20, 0.008881, 0.236131},
		{174, 239, 0.668345, 0.780508},
		{0, 6, 0.000000, 0.390334},
		{47, 47, 0.924442, 1.000000},
	}
	for _, c := range cases {
		lo, hi := wilson(c.k, c.n)
		if math.Abs(lo-c.lo) > 1e-5 || math.Abs(hi-c.hi) > 1e-5 {
			t.Errorf("wilson(%d,%d) = (%.6f, %.6f), want (%.6f, %.6f)",
				c.k, c.n, lo, hi, c.lo, c.hi)
		}
	}
}

// An interval that escapes [0,1] would be published as "103% adoption", so the
// bound is asserted rather than assumed.
func TestWilsonStaysInUnitInterval(t *testing.T) {
	for n := 1; n <= 300; n++ {
		for k := 0; k <= n; k++ {
			lo, hi := wilson(k, n)
			if lo < 0 || hi > 1 || lo > hi {
				t.Fatalf("wilson(%d,%d) = (%v,%v) outside [0,1] or inverted", k, n, lo, hi)
			}
		}
	}
}

func TestWilsonZeroTrials(t *testing.T) {
	if lo, hi := wilson(0, 0); lo != 0 || hi != 0 {
		t.Errorf("wilson(0,0) = (%v,%v), want (0,0)", lo, hi)
	}
}

// A survey nobody can redraw is not evidence, so the same seed must produce
// the same sample.
func TestStratifiedSampleIsReproducible(t *testing.T) {
	byRank := map[int]string{}
	for i := 1; i <= 20000; i++ {
		byRank[i] = "d" + itoa(i) + ".example"
	}
	strata := []Stratum{{"1-1k", 1, 1000}, {"1k-10k", 1001, 10000}}

	a := StratifiedSample(byRank, strata, 50, 42)
	b := StratifiedSample(byRank, strata, 50, 42)
	c := StratifiedSample(byRank, strata, 50, 43)

	if len(a) != 100 {
		t.Fatalf("drew %d targets, want 100", len(a))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("same seed produced different draws at %d: %v vs %v", i, a[i], b[i])
		}
	}
	same := true
	for i := range a {
		if a[i] != c[i] {
			same = false
			break
		}
	}
	if same {
		t.Error("different seeds produced an identical draw")
	}
}

// Sampling without replacement: a domain must not be drawn twice, or the
// denominator of every percentage is wrong.
func TestStratifiedSampleHasNoDuplicates(t *testing.T) {
	byRank := map[int]string{}
	for i := 1; i <= 2000; i++ {
		byRank[i] = "d" + itoa(i) + ".example"
	}
	strata := []Stratum{{"1-1k", 1, 1000}, {"1k-2k", 1001, 2000}}
	got := StratifiedSample(byRank, strata, 400, 7)

	seen := map[string]bool{}
	for _, tg := range got {
		if seen[tg.Domain] {
			t.Fatalf("domain %q drawn more than once", tg.Domain)
		}
		seen[tg.Domain] = true
	}
	if len(got) != 800 {
		t.Errorf("drew %d, want 800", len(got))
	}
}

// Asking for more than a band holds must yield the whole band, not a panic.
func TestStratifiedSampleOversubscribed(t *testing.T) {
	byRank := map[int]string{1: "a.example", 2: "b.example", 3: "c.example"}
	got := StratifiedSample(byRank, []Stratum{{"1-1k", 1, 1000}}, 50, 1)
	if len(got) != 3 {
		t.Errorf("drew %d from a 3-domain band, want 3", len(got))
	}
}

// Each band must be weighted by its true size, or the long tail is silently
// treated as though it were the same size as the top thousand.
func TestEstimatePopulationWeightsByBandSize(t *testing.T) {
	strata := []Stratum{{"1-1k", 1, 1000}, {"1k-10k", 1001, 10000}}
	// Band 1 (1k domains, weight 1/10) fully migrated; band 2 (9k domains,
	// weight 9/10) not at all. The weighted estimate must sit near 10%, not
	// near the unweighted 50%.
	var rows []scan.SurveyRow
	for i := 0; i < 100; i++ {
		rows = append(rows, scan.SurveyRow{Stratum: "1-1k", PQ: true})
		rows = append(rows, scan.SurveyRow{Stratum: "1k-10k", PQ: false})
	}
	est := EstimatePopulation(rows, strata, "test", 1)
	if math.Abs(est.Pct-10.0) > 0.001 {
		t.Errorf("weighted estimate = %.3f%%, want 10%%", est.Pct)
	}
	if est.Sampled != 200 || est.Reachable != 200 || est.PQ != 100 {
		t.Errorf("counts = sampled %d, reachable %d, pq %d", est.Sampled, est.Reachable, est.PQ)
	}
}

// Unreachable endpoints must leave the numerator and denominator alone, or a
// dead domain counts as a migration failure.
func TestEstimatePopulationExcludesUnreachable(t *testing.T) {
	strata := []Stratum{{"1-1k", 1, 1000}}
	rows := []scan.SurveyRow{
		{Stratum: "1-1k", PQ: true},
		{Stratum: "1-1k", PQ: false},
		{Stratum: "1-1k", Error: "dns"},
		{Stratum: "1-1k", Error: "timeout"},
	}
	est := EstimatePopulation(rows, strata, "test", 1)
	if est.Sampled != 4 || est.Reachable != 2 || est.PQ != 1 {
		t.Fatalf("sampled %d, reachable %d, pq %d; want 4, 2, 1",
			est.Sampled, est.Reachable, est.PQ)
	}
	if math.Abs(est.Pct-50.0) > 0.001 {
		t.Errorf("estimate = %.3f%%, want 50%% of reachable", est.Pct)
	}
	if math.Abs(est.Strata[0].ReachPct-50.0) > 0.001 {
		t.Errorf("reachable share = %.3f%%, want 50%%", est.Strata[0].ReachPct)
	}
}

func TestApplicableStrataTrimsToList(t *testing.T) {
	got := ApplicableStrata(50_000)
	if len(got) != 3 {
		t.Fatalf("got %d bands for a 50k list, want 3", len(got))
	}
	if got[2].Hi != 50_000 {
		t.Errorf("last band ends at %d, want 50000", got[2].Hi)
	}
	if n := len(ApplicableStrata(1_000_000)); n != 4 {
		t.Errorf("got %d bands for a 1M list, want 4", n)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func TestTrancoID(t *testing.T) {
	cases := map[string]string{
		"tranco-94LZ2.csv":     "94LZ2",
		"tranco_94LZ2.csv":     "94LZ2",
		"TRANCO-ABC123.csv":    "ABC123",
		"/a/b/tranco-94LZ2":    "94LZ2",
		"majestic_million.csv": "",
		"tranco.csv":           "",
		"tranco-not!valid.csv": "",
	}
	for in, want := range cases {
		if got := trancoID(in); got != want {
			t.Errorf("trancoID(%q) = %q, want %q", in, got, want)
		}
	}
}
