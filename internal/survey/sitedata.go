package survey

import (
	"encoding/json"
	"sort"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// Site data.
//
// A web page that presents the survey should draw its charts from the survey
// rather than from numbers typed into HTML, so that the page and the report
// cannot drift apart. This file writes the one file such a page reads. It is
// derived entirely from a Report, which means
// `kemspotter --from-json survey.json --site-data data.js` regenerates it
// without scanning anyone.
//
// It carries less than the report does. The curated sample is a list of large
// institutions chosen by name, and the page names them. The random sample is
// whatever a seeded draw from a ranked list produced, which includes small
// sites and sites of every kind: the page shows what was found among them and
// never which site was which. Their rows are in survey.json for anyone
// re-checking the analysis.

type siteEndpoint struct {
	Name     string `json:"d,omitempty"` // curated sample only
	Measured string `json:"m,omitempty"` // curated sample only, when it differs from the name
	Class    string `json:"c"`           // cdn | appliance | software | unknown
	Term     string `json:"t"`
	PQ       int    `json:"p"`           // 1 when a hybrid group is offered
	TLS13    int    `json:"v"`           // 1 when TLS 1.3 is negotiated
	Basis    string `json:"k,omitempty"` // what the verdict rests on; see internal/scan/basis.go
	Band     string `json:"b,omitempty"` // rank band, random sample only
	Sector   string `json:"s,omitempty"` // sector, curated sample only

	// Set when more than one address answered for the name: how many did, and
	// how many of those offer a hybrid group.
	Addrs   int `json:"a,omitempty"`
	AddrsPQ int `json:"q,omitempty"`
}

type siteBucket struct {
	Key   string  `json:"key,omitempty"`
	Name  string  `json:"name"`
	Total int     `json:"n"`
	PQ    int     `json:"pq"`
	Pct   float64 `json:"pct"`
	Lo    float64 `json:"lo"`
	Hi    float64 `json:"hi"`
}

type siteCount struct {
	Name string `json:"name"`
	N    int    `json:"n"`
}

type siteGapRow struct {
	Name     string `json:"name,omitempty"` // curated sample only
	Provider string `json:"provider"`
	TLS13    bool   `json:"tls13"`
	Cause    string `json:"cause"`
}

type siteGap struct {
	Managed   int            `json:"managed"`
	Missing   int            `json:"missing"`
	ByCause   map[string]int `json:"by_cause"`
	Providers []ProviderGap  `json:"providers"`
	Rows      []siteGapRow   `json:"rows"`
}

type siteRegionRow struct {
	Name     string            `json:"name,omitempty"` // curated sample only
	Term     string            `json:"term"`
	PQ       bool              `json:"pq"`
	ByRegion map[string]string `json:"by_region"`
}

type siteRegional struct {
	Resolver   string        `json:"resolver"`
	Regions    []scan.Region `json:"regions"`
	Checked    int           `json:"checked"`
	Varies     int           `json:"varies"`
	SameAnswer int           `json:"same_answer"`
	SameCDN    int           `json:"same_answer_managed"`
	Consistent int           `json:"consistent"`

	Edges        int `json:"edges"`
	EdgesAgree   int `json:"edges_agree"`
	EdgesDiffer  int `json:"edges_differ"`
	EdgesUnknown int `json:"edges_unknown"`

	Differ        []siteRegionRow `json:"differ"`
	MultiProvider int             `json:"multi_provider"`
}

type siteBasis struct {
	Negatives  int `json:"negatives"`
	Refused    int `json:"refused"`
	PassedOver int `json:"passed_over"`
	TLS12      int `json:"tls12"`
	Unmeasured int `json:"unmeasured"`
}

// siteReach says how far a verdict in the random sample reaches beyond the
// one hello and the one address it was measured with.
type siteReach struct {
	Accepted       int `json:"accepted"`        // endpoints that accept a hybrid group
	ChoseHybrid    int `json:"chose_hybrid"`    // of those, took it from a browser's hello
	ChoseClassical int `json:"chose_classical"` // took the classical share instead
	Unanswered     int `json:"unanswered"`      // gave the browser's hello no answer

	MultiAddress int     `json:"multi_address"` // names more than one of whose addresses answered
	Mixed        int     `json:"mixed"`         // of those, the addresses disagree
	PctEvery     float64 `json:"pct_every"`     // the estimate counting a name only if every address offers it
	PctAny       float64 `json:"pct_any"`       // and if any does

	OffSite     int `json:"off_site"`            // endpoints that send browsers to a different site
	OffSiteNoPQ int `json:"off_site_without_pq"` // of those, without a hybrid group
}

type siteData struct {
	Generated  string `json:"generated"`
	Resolution string `json:"resolution,omitempty"`

	// Population is the stratified estimate for the ranked list.
	Population *PopulationEstimate `json:"population,omitempty"`

	// Classes and Random come from the probability sample; Sectors and
	// Curated from the purposive one. The page keeps them apart for the same
	// reason the report does. There is no list of rates by provider: the page
	// compares the three kinds of server and names no company beside a rate.
	Classes []siteBucket   `json:"classes"`
	Sectors []siteBucket   `json:"sectors"`
	Random  []siteEndpoint `json:"random"`
	Curated []siteEndpoint `json:"curated"`

	RandomDrawn      int `json:"random_drawn"`
	RandomReachable  int `json:"random_reachable"`
	CuratedDrawn     int `json:"curated_drawn"`
	CuratedReachable int `json:"curated_reachable"`
	CuratedPQ        int `json:"curated_pq"`
	NoTLS13          int `json:"no_tls13"` // both samples, deduplicated

	// NonResponse says why the drawn targets that were not measured were not.
	NonResponse []siteCount `json:"non_response,omitempty"`
	// Groups counts which hybrid group the random sample's endpoints offered.
	Groups []siteCount `json:"groups,omitempty"`

	Basis         *siteBasis       `json:"basis,omitempty"`
	Reach         *siteReach       `json:"reach,omitempty"`
	Validation    *Validation      `json:"validation,omitempty"`
	SecondAttempt *scan.RetryStats `json:"second_attempt,omitempty"`
	Gap           *siteGap         `json:"gap,omitempty"`
	Regional      *siteRegional    `json:"regional,omitempty"`
}

func toSiteBucket(b Bucket) siteBucket {
	return siteBucket{Name: b.Name, Total: b.Total, PQ: b.PQ, Pct: b.Pct, Lo: b.CILo, Hi: b.CIHi}
}

// toSiteEndpoints reduces measured rows to what the page draws. Only a named
// sample keeps its names, and with names hidden what it keeps is each site's
// number, which is all a hidden row has by way of a name.
func toSiteEndpoints(rows []scan.SurveyRow, named, hidden bool) []siteEndpoint {
	out := make([]siteEndpoint, 0, len(rows))
	for _, r := range rows {
		if r.Error != "" {
			continue
		}
		e := siteEndpoint{
			Class: scan.Classify(r.Terminator, r.Edge), Term: r.Terminator,
			Basis: r.Basis, Band: r.Stratum, Sector: r.Sector,
			Addrs: r.Addrs, AddrsPQ: r.AddrsPQ,
		}
		if named {
			e.Name = r.Domain
			if !hidden && r.Measured != "" && r.Measured != r.Domain {
				e.Measured = r.Measured
			}
		}
		if r.PQ {
			e.PQ = 1
		}
		if r.TLS13 {
			e.TLS13 = 1
		}
		out = append(out, e)
	}
	return out
}

// counted turns a tally into a list, largest first.
func counted(m map[string]int) []siteCount {
	out := make([]siteCount, 0, len(m))
	for k, n := range m {
		out = append(out, siteCount{Name: k, N: n})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func buildSiteData(r Report) siteData {
	d := siteData{
		Generated: r.GeneratedAt, Resolution: r.Resolution,
		Population: r.Population, SecondAttempt: r.SecondAttempt,
		Validation: r.Validation,
	}

	if src := pickSample(r); src != nil {
		labels := map[string]string{
			"cdn":       "A CDN or platform edge sets the default",
			"appliance": "A load balancer or proxy the operator configures",
			"software":  "A server the operator runs",
		}
		for _, key := range []string{"cdn", "appliance", "software"} {
			if b := src.classBucket(key); b != nil {
				sb := toSiteBucket(*b)
				sb.Key, sb.Name = key, labels[key]
				d.Classes = append(d.Classes, sb)
			}
		}
	}

	// The names the page may show: the curated sample's, and nothing else.
	// With names hidden these are the sites' numbers.
	nameable := map[string]bool{}
	if r.Curated != nil {
		for _, row := range r.Curated.Rows {
			nameable[row.Domain] = true
		}
		d.Curated = toSiteEndpoints(r.Curated.Rows, true, r.NamesHidden)
		d.CuratedDrawn, d.CuratedReachable, d.CuratedPQ = r.Curated.Total, r.Curated.Reachable, r.Curated.PQ
		for _, b := range r.Curated.BySector {
			d.Sectors = append(d.Sectors, toSiteBucket(b))
		}
	}
	if r.Ranked != nil {
		d.Random = toSiteEndpoints(r.Ranked.Rows, false, r.NamesHidden)
		d.RandomDrawn, d.RandomReachable = r.Ranked.Total, r.Ranked.Reachable

		why, group := map[string]int{}, map[string]int{}
		for _, row := range r.Ranked.Rows {
			switch {
			case row.Error != "":
				why[row.Error]++
			case row.PQ:
				group[row.PQName]++
			}
		}
		d.NonResponse, d.Groups = counted(why), counted(group)

		reach := &siteReach{OffSite: r.Ranked.OffSite, OffSiteNoPQ: r.Ranked.OffSiteNoPQ}
		reach.ChoseHybrid, reach.ChoseClassical, reach.Unanswered = tallyChoice(r.Ranked.Rows)
		reach.Accepted = reach.ChoseHybrid + reach.ChoseClassical + reach.Unanswered
		reach.MultiAddress, reach.Mixed = tallyAddresses(r.Ranked.Rows)
		if r.Population != nil {
			every, some := byAddress(r.Ranked.Rows, r.Population)
			reach.PctEvery, reach.PctAny = every.Pct, some.Pct
		}
		d.Reach = reach
	}
	name := func(domain string) string {
		if nameable[domain] {
			return domain
		}
		return ""
	}

	all := r.combined()
	for _, row := range all {
		if !row.TLS13 {
			d.NoTLS13++
		}
	}
	if t := tallyBasis(r); t.Stated() {
		d.Basis = &siteBasis{
			Negatives: t.Negatives, Refused: t.Refused, PassedOver: t.PassedOver,
			TLS12: t.TLS12, Unmeasured: t.Unmeasured,
		}
	}
	if g := capabilityGap(all); g.Managed > 0 {
		sg := &siteGap{
			Managed: g.Managed, Missing: g.Missing, ByCause: g.ByCause,
			Providers: g.Providers, Rows: []siteGapRow{},
		}
		for _, row := range g.Rows {
			sg.Rows = append(sg.Rows, siteGapRow{
				Name: name(row.Domain), Provider: row.Provider, TLS13: row.TLS13, Cause: row.Cause,
			})
		}
		d.Gap = sg
	}
	if r.Vantage != nil {
		if s := summarizeRegional(all); s.Checked > 0 {
			sr := &siteRegional{
				Resolver: r.Vantage.Resolver, Regions: r.Vantage.Regions,
				Checked: s.Checked, Varies: s.Varies, SameAnswer: s.SameAnswer,
				SameCDN: s.SameAnswerManaged, Consistent: s.Consistent,
				Edges: s.Edges, EdgesAgree: s.EdgesAgree, EdgesDiffer: s.EdgesDiffer,
				EdgesUnknown: s.EdgesUnknown, MultiProvider: len(s.MultiProvider),
				Differ: []siteRegionRow{},
			}
			for _, row := range s.Differ {
				sr.Differ = append(sr.Differ, siteRegionRow{
					Name: name(row.Domain), Term: row.Terminator, PQ: row.PQ, ByRegion: row.Regional.ByRegion,
				})
			}
			sort.SliceStable(sr.Differ, func(i, j int) bool { return sr.Differ[i].Name > sr.Differ[j].Name })
			d.Regional = sr
		}
	}
	return d
}

// SiteDataJS renders the data as a script the page can load from disk as well
// as from a server: a plain assignment needs no fetch, so the page works when
// opened as a file.
func SiteDataJS(r Report) []byte {
	buf, err := json.Marshal(buildSiteData(r))
	if err != nil {
		buf = []byte("null")
	}
	out := []byte("// Generated by `kemspotter --site-data`. Do not edit: regenerate from survey.json.\nwindow.KEMSPOTTER_DATA = ")
	out = append(out, buf...)
	return append(out, ";\n"...)
}
