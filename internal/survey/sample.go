package survey

import (
	"bufio"
	"fmt"
	"math"
	"math/rand"
	"os"
	"strconv"
	"strings"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// Population sampling from a top-sites list.
//
// A hand-picked list of sites (--survey) is a purposive sample: it is chosen
// to make sector comparisons possible, and it is deliberately biased towards
// large, consequential organisations. It cannot support a sentence of the form
// "N% of the web has migrated".
//
// This file adds a probability sample that can. Rank bands are sampled
// separately because adoption is expected to correlate strongly with rank -
// large sites sit behind CDNs that migrated for them - so a simple random
// sample over the top million would be dominated by the long tail and would
// hide the gradient that is the interesting part. Stratifying gives both the
// gradient and, by weighting each band by its true size, a defensible
// population estimate.

// Stratum is an inclusive rank band of the source list.
type Stratum struct {
	Name string
	Lo   int
	Hi   int
}

// DefaultStrata splits the top million by order of magnitude. Each band is ten
// times the size of the one before, so equal sample sizes per band give the
// smaller bands far better precision than proportional allocation would -
// which is the point, since those bands hold the sites that matter most.
var DefaultStrata = []Stratum{
	{"1-1k", 1, 1_000},
	{"1k-10k", 1_001, 10_000},
	{"10k-100k", 10_001, 100_000},
	{"100k-1M", 100_001, 1_000_000},
}

func (s Stratum) Size() int { return s.Hi - s.Lo + 1 }

// A drawn domain carries the provenance needed to reproduce and audit the
// draw; Target is shared with the curated path so one survey runner serves
// both.

// LoadRanked reads a `rank,domain` CSV such as a Tranco list. It is indexed by
// rank rather than trusting line order, because a list with gaps or a header
// would otherwise shift every rank by one and silently corrupt the strata.
func LoadRanked(path string) (map[int]string, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()

	byRank := make(map[int]string, 1_000_000)
	maxRank := 0

	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ",", 2)
		if len(parts) != 2 {
			continue
		}
		rank, err := strconv.Atoi(strings.TrimSpace(parts[0]))
		if err != nil {
			continue // a header row, most likely
		}
		domain := strings.ToLower(strings.TrimSpace(parts[1]))
		if domain == "" {
			continue
		}
		byRank[rank] = domain
		if rank > maxRank {
			maxRank = rank
		}
	}
	if err := sc.Err(); err != nil {
		return nil, 0, err
	}
	if len(byRank) == 0 {
		return nil, 0, fmt.Errorf("%s: no rank,domain rows found", path)
	}
	return byRank, maxRank, nil
}

// StratifiedSample draws perStratum domains from each band without
// replacement, from a seeded generator so the draw is reproducible. The seed
// and the source list id are recorded in the report for that reason: a survey
// nobody can redraw is not evidence.
func StratifiedSample(byRank map[int]string, strata []Stratum, perStratum int, seed int64) []scan.Target {
	rng := rand.New(rand.NewSource(seed))
	var out []scan.Target

	for _, st := range strata {
		// Collect the ranks actually present in this band.
		ranks := make([]int, 0, st.Size())
		for r := st.Lo; r <= st.Hi; r++ {
			if _, ok := byRank[r]; ok {
				ranks = append(ranks, r)
			}
		}
		if len(ranks) == 0 {
			continue
		}
		// Partial Fisher-Yates: draw without replacement, and do not shuffle
		// more of the slice than the sample needs.
		n := perStratum
		if n > len(ranks) {
			n = len(ranks)
		}
		for i := 0; i < n; i++ {
			j := i + rng.Intn(len(ranks)-i)
			ranks[i], ranks[j] = ranks[j], ranks[i]
			out = append(out, scan.Target{
				Domain:  byRank[ranks[i]],
				Rank:    ranks[i],
				Stratum: st.Name,
			})
		}
	}
	return out
}

// ---- interval estimation ----

const z95 = 1.959963984540054 // standard normal quantile for a 95% interval

// wilson returns a 95% Wilson score interval for k successes in n trials.
//
// The textbook normal approximation p ± z·sqrt(p(1-p)/n) is wrong in exactly
// the places this survey lands: it produces intervals reaching past 100% for
// the CDN bands near full adoption, and a zero-width interval at p=0 for
// buckets in which nobody has it. The Wilson interval stays inside [0,1] and
// keeps its nominal coverage at the extremes.
func wilson(k, n int) (lo, hi float64) {
	if n == 0 {
		return 0, 0
	}
	p := float64(k) / float64(n)
	nf := float64(n)
	z2 := z95 * z95
	denom := 1 + z2/nf
	centre := (p + z2/(2*nf)) / denom
	// The conversion looks redundant and is not. Without it the compiler may
	// fold this product into the sum or difference below as one fused
	// operation, which Go does on arm64 and not on amd64, and the last digit
	// of an interval would then depend on the machine that computed it. A
	// conversion rounds the product first on every machine.
	half := float64((z95 / denom) * math.Sqrt(p*(1-p)/nf+z2/(4*nf*nf)))
	return math.Max(0, centre-half), math.Min(1, centre+half)
}

// StratumResult is one band's outcome.
type StratumResult struct {
	Name      string  `json:"name"`
	Size      int     `json:"population_size"`
	Weight    float64 `json:"weight"`
	Sampled   int     `json:"sampled"`
	Reachable int     `json:"reachable"`
	PQ        int     `json:"pq"`
	Pct       float64 `json:"pct"`
	CILo      float64 `json:"ci_lo"`
	CIHi      float64 `json:"ci_hi"`
	ReachPct  float64 `json:"reachable_pct"`
}

// PopulationEstimate is the stratified estimate and its interval.
type PopulationEstimate struct {
	// Bands records the rank ranges actually sampled, so re-rendering from
	// stored data reproduces the same weighting instead of assuming the
	// defaults. A report drawn from a 100k list must not be re-weighted as
	// though it covered a million.
	Bands []Stratum `json:"bands"`

	Strata    []StratumResult `json:"strata"`
	Pct       float64         `json:"pct"`
	CILo      float64         `json:"ci_lo"`
	CIHi      float64         `json:"ci_hi"`
	Sampled   int             `json:"sampled"`
	Reachable int             `json:"reachable"`
	PQ        int             `json:"pq"`
	Source    string          `json:"source"`
	Seed      int64           `json:"seed"`
}

// EstimatePopulation combines the per-band proportions into an estimate for
// the whole list, weighting each band by its true size.
//
// Adoption is measured among *reachable* endpoints. Non-response is not
// missing at random here - a dead or parked domain in the long tail is
// systematically different from a live one - so the reachable share is
// reported per band and the estimate is stated as applying to reachable
// endpoints rather than to all registered domains. Pretending otherwise would
// be the single easiest way to get this number badly wrong.
func EstimatePopulation(rows []scan.SurveyRow, strata []Stratum, source string, seed int64) PopulationEstimate {
	bySt := map[string]*StratumResult{}
	order := []string{}
	totalSize := 0
	for _, st := range strata {
		bySt[st.Name] = &StratumResult{Name: st.Name, Size: st.Size()}
		order = append(order, st.Name)
		totalSize += st.Size()
	}

	est := PopulationEstimate{Source: source, Seed: seed, Bands: strata}
	for _, r := range rows {
		sr := bySt[r.Stratum]
		if sr == nil {
			continue
		}
		sr.Sampled++
		est.Sampled++
		if r.Error != "" {
			continue
		}
		sr.Reachable++
		est.Reachable++
		if r.PQ {
			sr.PQ++
			est.PQ++
		}
	}

	var pointEst, variance float64
	for _, name := range order {
		sr := bySt[name]
		sr.Weight = float64(sr.Size) / float64(totalSize)
		if sr.Sampled > 0 {
			sr.ReachPct = 100 * float64(sr.Reachable) / float64(sr.Sampled)
		}
		if sr.Reachable == 0 {
			est.Strata = append(est.Strata, *sr)
			continue
		}
		p := float64(sr.PQ) / float64(sr.Reachable)
		sr.Pct = 100 * p
		lo, hi := wilson(sr.PQ, sr.Reachable)
		sr.CILo, sr.CIHi = 100*lo, 100*hi

		pointEst += float64(sr.Weight * p) // rounded before it is added: see wilson
		// Variance of a stratified mean: the finite population correction is
		// negligible at these sampling fractions and is omitted.
		variance += sr.Weight * sr.Weight * p * (1 - p) / float64(sr.Reachable)
		est.Strata = append(est.Strata, *sr)
	}

	se := math.Sqrt(variance)
	margin := float64(z95 * se) // rounded before it is added: see wilson
	est.Pct = 100 * pointEst
	est.CILo = 100 * math.Max(0, pointEst-margin)
	est.CIHi = 100 * math.Min(1, pointEst+margin)
	return est
}

// ApplicableStrata trims the default rank bands to those the loaded list
// actually covers, so a 100k list is not silently reported as a top-1M sample
// with three empty bands.
func ApplicableStrata(maxRank int) []Stratum {
	var out []Stratum
	for _, s := range DefaultStrata {
		if s.Lo > maxRank {
			continue
		}
		if s.Hi > maxRank {
			s.Hi = maxRank
		}
		out = append(out, s)
	}
	return out
}
