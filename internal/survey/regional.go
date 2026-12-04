package survey

import (
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// ---- second pass over a stored report ----

type PassOptions struct {
	Concurrency int
	Timeout     time.Duration
	Resolver    string
}

// SecondPass runs the regional check for every reachable endpoint in a report.
// It never re-measures post-quantum support at the original vantage point: the
// headline figures stay those of the survey as run, and this pass only adds to
// them.
func SecondPass(rep *Report, opt PassOptions) {
	byHost := map[string][]*scan.SurveyRow{}
	var hosts []string
	for _, set := range []*SampleReport{rep.Curated, rep.Ranked} {
		if set == nil {
			continue
		}
		for i := range set.Rows {
			row := &set.Rows[i]
			if row.Error != "" {
				continue
			}
			h := row.Host()
			if _, ok := byHost[h]; !ok {
				hosts = append(hosts, h)
			}
			byHost[h] = append(byHost[h], row)
		}
	}

	v := scan.NewVantage(opt.Resolver, opt.Timeout)

	var done int64
	start := time.Now()
	sem := make(chan struct{}, opt.Concurrency)
	var wg sync.WaitGroup
	for _, h := range hosts {
		wg.Add(1)
		go func(h string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			// Rows for one host are touched only by this goroutine.
			rows := byHost[h]
			rc := v.Check(h, "443", scan.GroupID(rows[0].PQName), opt.Timeout)
			for _, row := range rows {
				row.Regional = rc
			}

			n := atomic.AddInt64(&done, 1)
			if n%10 == 0 || int(n) == len(hosts) {
				fmt.Fprintf(os.Stderr, "\r  regional check: %d/%d  (%s)        ",
					n, len(hosts), time.Since(start).Round(time.Second))
			}
		}(h)
	}
	wg.Wait()
	fmt.Fprintf(os.Stderr, "\r  regional check: %d endpoints in %s\n", len(hosts), time.Since(start).Round(time.Second))

	rep.Vantage = v.Info()
}

// ---- summary ----

// RegionalSummary is what the regional check found across a set of endpoints.
type RegionalSummary struct {
	Checked    int // endpoints with a regional check on record
	NoAnswer   int // no region could be asked
	SameAnswer int // every region is handed the same addresses
	Varies     int // regions are handed different addresses

	// SameAnswerManaged counts the same-answer endpoints behind a managed
	// edge. Those are the ones most likely to be anycast, and so the ones
	// whose other locations this check could not reach.
	SameAnswerManaged int

	Edges        int // distinct regional addresses probed
	EdgesAgree   int // answered as the original measurement did
	EdgesDiffer  int // answered differently
	EdgesUnknown int // did not answer definitively

	Consistent   int              // varying endpoints where every regional answer agreed
	Inconclusive int              // varying endpoints with no definitive regional answer
	Differ       []scan.SurveyRow // endpoints where some region disagreed

	MultiProvider []scan.SurveyRow // served by different providers in different regions
}

func summarizeRegional(rows []scan.SurveyRow) *RegionalSummary {
	s := &RegionalSummary{}
	for _, row := range rows {
		rc := row.Regional
		if rc == nil || row.Error != "" {
			continue
		}
		s.Checked++
		if len(rc.Providers) > 1 {
			s.MultiProvider = append(s.MultiProvider, row)
		}
		switch {
		case rc.Regions == 0:
			s.NoAnswer++
			continue
		case !rc.Varies:
			s.SameAnswer++
			if scan.Classify(row.Terminator, row.Edge) == "cdn" {
				s.SameAnswerManaged++
			}
			continue
		}
		s.Varies++
		agree, differ := rc.PQ, rc.NoPQ
		if !row.PQ {
			agree, differ = rc.NoPQ, rc.PQ
		}
		s.Edges += rc.Edges
		s.EdgesAgree += agree
		s.EdgesDiffer += differ
		s.EdgesUnknown += rc.Unknown
		switch {
		case differ > 0:
			s.Differ = append(s.Differ, row)
		case agree > 0:
			s.Consistent++
		default:
			s.Inconclusive++
		}
	}
	sort.Slice(s.Differ, func(i, j int) bool { return s.Differ[i].Domain < s.Differ[j].Domain })
	sort.Slice(s.MultiProvider, func(i, j int) bool { return s.MultiProvider[i].Domain < s.MultiProvider[j].Domain })
	return s
}
