package survey

import (
	"encoding/csv"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/kemspotter/kemspotter/internal/scan"
)

func LoadTargets(path string) ([]scan.Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	r.Comment = '#'

	var out []scan.Target
	for {
		rec, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if len(rec) == 0 || strings.TrimSpace(rec[0]) == "" {
			continue
		}
		d := strings.TrimSpace(rec[0])
		if strings.EqualFold(d, "domain") {
			continue // header
		}
		sector := "other"
		if len(rec) > 1 && strings.TrimSpace(rec[1]) != "" {
			sector = strings.TrimSpace(rec[1])
		}
		out = append(out, scan.Target{Domain: d, Sector: sector})
	}
	return out, nil
}

// Normalize brings stored rows up to the current format before anything is
// derived from them or written back out:
//
//   - errors become coarse categories (see errClass for why);
//   - every attribution is recomputed from the stored signals with the current
//     rules, so a corrected rule takes effect without rescanning anyone.
//
// Nothing a row carries besides its reduced signals can influence, or survive
// into, the attribution. A row written before signals were stored has only
// evidence strings, and those were raw observations: request ids, full
// reverse-DNS names, whatever the access network's resolver had said. They are
// dropped rather than reinterpreted, and the row is reported as unidentified
// until it is scanned again.
func Normalize(rows []scan.SurveyRow) {
	for i := range rows {
		r := &rows[i]
		r.Error = scan.CoarseErr(r.Error)
		if r.Error != "" {
			r.Evidence, r.Signals = nil, nil
			continue
		}
		r.SetAttribution(scan.Identify(r.Signals))
	}
}

// ---- aggregation ----

type Bucket struct {
	Name  string  `json:"name"`
	Total int     `json:"total"`
	PQ    int     `json:"pq"`
	Pct   float64 `json:"pct"`
	CILo  float64 `json:"ci_lo"`
	CIHi  float64 `json:"ci_hi"`
}

// SampleReport is the descriptive summary of one sample.
type SampleReport struct {
	Rows      []scan.SurveyRow `json:"rows"`
	Total     int              `json:"total"`
	Reachable int              `json:"reachable"`
	PQ        int              `json:"pq"`
	PQPct     float64          `json:"pq_pct"`
	CILo      float64          `json:"ci_lo"`
	CIHi      float64          `json:"ci_hi"`
	NoTLS13   int              `json:"no_tls13"`
	Exposed   int              `json:"exposed"`

	// PassedOver counts endpoints that accept a hybrid group and still took
	// the classical share from a browser's hello. MultiAddress counts names
	// more than one of whose addresses answered, and Mixed those among them
	// whose addresses disagree.
	PassedOver   int `json:"accepts_but_chooses_classical"`
	MultiAddress int `json:"several_addresses_answered"`
	Mixed        int `json:"addresses_disagree"`

	// OffSite counts measured endpoints that answer by sending the browser to
	// a different site, and OffSiteNoPQ those among them with no hybrid group.
	// The rows do not say which, so these two are carried over when a report
	// is re-rendered; every other figure is recomputed from the rows.
	OffSite     int `json:"redirects_off_site"`
	OffSiteNoPQ int `json:"redirects_off_site_without_pq"`

	Redirected     int `json:"redirected"`
	ApexWorse      int `json:"apex_lacks_tls13_while_canonical_has_it"`
	Downgrades     int `json:"redirect_downgrades_to_http"`
	Unidentified   int `json:"unidentified_terminator"`
	HighConfidence int `json:"high_confidence_terminator"`

	// Who decides the configuration is the strongest single predictor in the
	// data, so it is computed rather than left to be read off the terminator
	// table by eye. Keyed by the classes in scan.StackClasses.
	ByClass []Bucket `json:"by_class"`

	BySector []Bucket `json:"by_sector,omitempty"`
	// ByTerminator is for the summary printed to the person who ran the
	// survey. It is not written to the data file or the report: neither
	// publishes rates by named provider or product.
	ByTerminator []Bucket `json:"-"`
}

func Describe(rows []scan.SurveyRow, minSector, minTerm int) *SampleReport {
	r := &SampleReport{Rows: rows, Total: len(rows)}
	sector := map[string]*Bucket{}
	term := map[string]*Bucket{}
	class := map[string]*Bucket{}

	for _, row := range rows {
		if row.Redirected {
			r.Redirected++
			if row.ApexMeasured && !row.ApexTLS13 && row.TLS13 {
				r.ApexWorse++
			}
		}
		if row.Downgrade {
			r.Downgrades++
		}
		if row.Error != "" {
			continue
		}
		r.Reachable++
		if !row.TLS13 {
			r.NoTLS13++
		}
		if row.PQ {
			r.PQ++
		} else {
			r.Exposed++
		}
		if row.PQ && row.Chosen == scan.ChoseClassical {
			r.PassedOver++
		}
		if row.Addrs > 1 {
			r.MultiAddress++
		}
		if row.Mixed() {
			r.Mixed++
		}
		if row.OffSite {
			r.OffSite++
			if !row.PQ {
				r.OffSiteNoPQ++
			}
		}
		if row.Terminator == "unidentified" || row.Terminator == "" {
			r.Unidentified++
		}
		if row.Confidence == "high" {
			r.HighConfidence++
		}

		// Classified from the stored terminator name, so a re-render picks up a
		// corrected classification without rescanning anyone.
		if c := scan.Classify(row.Terminator, row.Edge); c != "unknown" {
			add(class, c, row.PQ)
		}

		if row.Sector != "" {
			add(sector, row.Sector, row.PQ)
		}
		if row.Terminator != "" {
			add(term, row.Terminator, row.PQ)
		}
	}

	if r.Reachable > 0 {
		r.PQPct = 100 * float64(r.PQ) / float64(r.Reachable)
		lo, hi := wilson(r.PQ, r.Reachable)
		r.CILo, r.CIHi = 100*lo, 100*hi
	}
	r.BySector = flatten(sector, minSector)
	r.ByTerminator = flatten(term, minTerm)
	r.ByClass = flatten(class, 1)
	return r
}

// Redescribe recomputes a stored sample's figures from its rows. The two
// counts the rows cannot reproduce are carried over from the stored sample.
func Redescribe(old *SampleReport, minSector, minTerm int) *SampleReport {
	fresh := Describe(old.Rows, minSector, minTerm)
	fresh.OffSite, fresh.OffSiteNoPQ = old.OffSite, old.OffSiteNoPQ
	return fresh
}

// classBucket finds one class in the computed breakdown.
func (r *SampleReport) classBucket(name string) *Bucket {
	for i := range r.ByClass {
		if r.ByClass[i].Name == name {
			return &r.ByClass[i]
		}
	}
	return nil
}

func add(m map[string]*Bucket, key string, pq bool) {
	b := m[key]
	if b == nil {
		b = &Bucket{Name: key}
		m[key] = b
	}
	b.Total++
	if pq {
		b.PQ++
	}
}

// MinNamed is how many endpoints must stand behind a provider or a product
// before the report puts its name beside a figure or a verdict. A handful of
// sites says little about a company: none of four offering a hybrid group is
// consistent with half of that company's customers having one. Below this
// number a name gets no row in a table of rates and no observed default, and
// its endpoints are counted together with the other small ones.
const MinNamed = 10

// flatten sorts buckets by adoption and drops ones too small to mean anything.
// Buckets with equal figures come out in name order. They arrive from a map,
// so without that the same rows would not always write the same report.
func flatten(m map[string]*Bucket, minN int) []Bucket {
	var out []Bucket
	for _, b := range m {
		if b.Total < minN {
			continue
		}
		b.Pct = 100 * float64(b.PQ) / float64(b.Total)
		lo, hi := wilson(b.PQ, b.Total)
		b.CILo, b.CIHi = 100*lo, 100*hi
		out = append(out, *b)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Pct != out[j].Pct {
			return out[i].Pct > out[j].Pct
		}
		if out[i].Total != out[j].Total {
			return out[i].Total > out[j].Total
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Report is everything both samples produced.
type Report struct {
	GeneratedAt string              `json:"generated_at"`
	RetainYears float64             `json:"retain_years"`
	Curated     *SampleReport       `json:"curated,omitempty"`
	Ranked      *SampleReport       `json:"ranked,omitempty"`
	Population  *PopulationEstimate `json:"population_estimate,omitempty"`

	// Resolution names the resolver the survey asked for addresses: a public
	// resolver's hostname, or "the system resolver". It is recorded because a
	// reader cannot judge the rows without knowing who was trusted to say
	// where each name lives.
	Resolution string `json:"resolution,omitempty"`

	// SecondAttempt says how many targets failed in the main pass and how many
	// of those answered when tried again.
	SecondAttempt *scan.RetryStats `json:"second_attempt,omitempty"`

	// Vantage describes the regional consistency check, when one was run: the
	// resolver asked and the client subnets it was asked on behalf of. They
	// are recorded because the check cannot be repeated without them.
	Vantage *scan.VantageInfo `json:"vantage,omitempty"`

	// Validation is the summary of a browser check made against these rows,
	// when one was. See validation.go.
	Validation *Validation `json:"validation,omitempty"`

	// NamesHidden is set when the rows carry numbers in place of site names.
	// See hide.go.
	NamesHidden bool `json:"names_hidden,omitempty"`
}

// combined returns the reachable rows of both samples, one per measured host.
// A domain drawn into both samples must not be counted twice in any figure
// that states a total across them.
func (r Report) combined() []scan.SurveyRow {
	var out []scan.SurveyRow
	seen := map[string]bool{}
	for _, set := range []*SampleReport{r.Curated, r.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			if row.Error != "" || seen[row.Host()] {
				continue
			}
			seen[row.Host()] = true
			out = append(out, row)
		}
	}
	return out
}
