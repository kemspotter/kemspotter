package survey

import (
	"sort"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// Capability gaps.
//
// "Sites behind a CDN are covered" is true on average and wrong in the cases
// that are cheapest to fix. An endpoint can sit behind an edge that negotiates
// a hybrid group for almost every other customer and still not offer one,
// because post-quantum key exchange is a TLS 1.3 feature and the customer has
// capped the protocol below it, or has switched the feature off, or is on a
// platform the provider has not reached yet.
//
// Those cases need different people to act, so this file separates them. It
// does so from the data rather than from marketing: a provider is treated as
// offering the hybrid group by default only when its own customers in the
// sample overwhelmingly have it.

// ProviderGap is one managed edge's record in the sample.
type ProviderGap struct {
	Name      string `json:"name"`
	Total     int    `json:"total"`
	PQ        int    `json:"pq"`
	TLS13NoPQ int    `json:"tls13_no_pq"`
	Capped    int    `json:"capped_below_tls13"`

	// Among this provider's TLS 1.3 endpoints, the share offering a hybrid
	// group. TLS 1.2-only endpoints are excluded because they cannot offer one
	// whatever the provider does, so they say nothing about its default.
	DefaultPct float64 `json:"default_pct"`
	DefaultLo  float64 `json:"default_ci_lo"`
	DefaultHi  float64 `json:"default_ci_hi"`

	// Default is the observed default: "on", "off", "mixed" or "unclear".
	Default string `json:"default"`
}

const (
	defaultOn      = "on"
	defaultOff     = "off"
	defaultMixed   = "mixed"
	defaultUnclear = "unclear"

	// A default is called "on" when the 95% lower bound on the rate among
	// TLS 1.3 endpoints clears 75%, and "off" when the upper bound is under
	// 50%. Bounds rather than point estimates, so that three-for-three does
	// not count as proof of anything. A provider that is neither is "mixed"
	// if some of its endpoints have the group and some do not.
	//
	// None of that is said of a provider with fewer than MinNamed TLS 1.3
	// endpoints. The bounds alone would call a default off on none of four,
	// and that is too little to say about a named company.
	onLowerBound  = 0.75
	offUpperBound = 0.50
)

func observedDefault(pq, tls13 int) string {
	if tls13 < MinNamed {
		return defaultUnclear
	}
	lo, hi := wilson(pq, tls13)
	switch {
	case lo >= onLowerBound:
		return defaultOn
	case hi <= offUpperBound:
		return defaultOff
	case pq > 0 && pq < tls13:
		return defaultMixed
	}
	return defaultUnclear
}

// Causes, in order of how cheaply they are fixed.
const (
	causeCeiling   = "ceiling"   // capped below TLS 1.3 on an edge that defaults to on
	causeException = "exception" // TLS 1.3 on, hybrid absent, on an edge that defaults to on
	causeProvider  = "provider"  // the provider does not turn it on by default
	causeMixed     = "mixed"     // the provider offers it to some customers and not others
	causeUnclear   = "unclear"   // too few endpoints on this provider to tell
)

// GapRow is one endpoint behind a managed edge that does not offer a hybrid
// group, with the reason.
type GapRow struct {
	Domain   string `json:"domain"`
	Measured string `json:"measured,omitempty"`
	Provider string `json:"provider"`
	TLS13    bool   `json:"tls13"`
	Cause    string `json:"cause"`
}

// CapabilityGap is the analysis for a set of endpoints.
type CapabilityGap struct {
	Managed   int            `json:"managed"` // endpoints behind a managed edge
	Missing   int            `json:"missing"` // of those, without a hybrid group
	ByCause   map[string]int `json:"by_cause"`
	Providers []ProviderGap  `json:"providers"`
	Rows      []GapRow       `json:"rows"`
}

// capabilityGap analyses endpoints whose terminator is a managed edge. Rows
// should already be deduplicated across samples.
func capabilityGap(rows []scan.SurveyRow) *CapabilityGap {
	g := &CapabilityGap{ByCause: map[string]int{}}
	prov := map[string]*ProviderGap{}

	var managed []scan.SurveyRow
	for _, row := range rows {
		if row.Error != "" || scan.Classify(row.Terminator, row.Edge) != "cdn" {
			continue
		}
		managed = append(managed, row)
		p := prov[row.Terminator]
		if p == nil {
			p = &ProviderGap{Name: row.Terminator}
			prov[row.Terminator] = p
		}
		p.Total++
		switch {
		case row.PQ:
			p.PQ++
		case row.TLS13:
			p.TLS13NoPQ++
		default:
			p.Capped++
		}
	}
	g.Managed = len(managed)

	for _, p := range prov {
		tls13 := p.PQ + p.TLS13NoPQ
		if tls13 > 0 {
			lo, hi := wilson(p.PQ, tls13)
			p.DefaultPct = 100 * float64(p.PQ) / float64(tls13)
			p.DefaultLo, p.DefaultHi = 100*lo, 100*hi
		}
		p.Default = observedDefault(p.PQ, tls13)
		g.Providers = append(g.Providers, *p)
	}
	sort.Slice(g.Providers, func(i, j int) bool {
		if g.Providers[i].Total != g.Providers[j].Total {
			return g.Providers[i].Total > g.Providers[j].Total
		}
		return g.Providers[i].Name < g.Providers[j].Name
	})

	for _, row := range managed {
		if row.PQ {
			continue
		}
		cause := causeUnclear
		switch prov[row.Terminator].Default {
		case defaultOn:
			cause = causeException
			if !row.TLS13 {
				cause = causeCeiling
			}
		case defaultOff:
			cause = causeProvider
		case defaultMixed:
			cause = causeMixed
		}
		g.Missing++
		g.ByCause[cause]++
		g.Rows = append(g.Rows, GapRow{
			Domain: row.Domain, Measured: row.Measured, Provider: row.Terminator,
			TLS13: row.TLS13, Cause: cause,
		})
	}
	sort.Slice(g.Rows, func(i, j int) bool {
		if g.Rows[i].Provider != g.Rows[j].Provider {
			return g.Rows[i].Provider < g.Rows[j].Provider
		}
		return g.Rows[i].Domain < g.Rows[j].Domain
	})
	return g
}

func (g *CapabilityGap) rowsWith(cause string) []GapRow {
	var out []GapRow
	for _, r := range g.Rows {
		if r.Cause == cause {
			out = append(out, r)
		}
	}
	return out
}
