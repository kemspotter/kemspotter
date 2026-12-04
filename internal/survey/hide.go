package survey

import (
	"encoding/json"
	"fmt"
	"sort"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// Hiding names.
//
// What a server offers can be seen by anyone who connects to it. A published
// list of names is still a different thing: it singles out sites over
// something each of them can fix, and one wrong row in it is a false statement
// about a named site. --hide-names writes the report and the data with every
// site numbered instead of named, which is how this project publishes its own
// survey. Someone surveying their own servers wants the names and leaves the
// flag off.
//
// Hiding a name is not anonymity. A row still says which sector a site is in
// and who serves it, and for a company that runs its own network that can be
// enough for someone who knows it to recognise it. The aim is narrower: no
// site is named by what is published.

// HideNames returns r with every site's name replaced by a number, and with
// everything else that would give the name back taken out of the rows:
//
//   - the measured host and the redirect chain, which are names;
//   - the exact rank, which is a name to anyone holding the ranked list;
//   - the evidence and the stored signals, which for a site that is its own
//     provider carry its domain. The attribution computed from them stays.
//
// A site drawn into both samples gets the same number in both, and so do two
// names that led to the same host, so every figure that counts sites once
// still does. Rows are put in an order that owes nothing to their names.
//
// The sites of a list are numbered first, in the order of their rows, so the
// first sample reads site-0001, site-0002 and so on with no number missing. A
// host that a site was measured at, and that is not itself on a list, is
// numbered after them as host-0001 and so on.
func HideNames(r Report) Report {
	if r.NamesHidden {
		return r
	}
	r.NamesHidden = true

	labels := map[string]string{}
	sites, hosts := 0, 0
	site := func(name string) string {
		if labels[name] == "" {
			sites++
			labels[name] = fmt.Sprintf("site-%04d", sites)
		}
		return labels[name]
	}
	host := func(name string) string {
		if name == "" {
			return ""
		}
		if labels[name] == "" {
			hosts++
			labels[name] = fmt.Sprintf("host-%04d", hosts)
		}
		return labels[name]
	}

	type entry struct {
		row              scan.SurveyRow
		key              string
		domain, measured string
	}
	sets := []**SampleReport{&r.Curated, &r.Ranked}
	sorted := make([][]entry, len(sets))
	for n, set := range sets {
		if *set == nil {
			continue
		}
		entries := make([]entry, len((*set).Rows))
		for i, row := range (*set).Rows {
			e := entry{domain: row.Domain, measured: row.Measured}
			row.Domain, row.Measured, row.Rank = "", "", 0
			row.Chain, row.Evidence, row.Signals = nil, nil, nil
			key, _ := json.Marshal(row)
			e.row, e.key = row, string(key)
			entries[i] = e
		}
		// By what the row says, and only among rows that say exactly the same
		// thing by name. The second key decides nothing a reader can see: rows
		// it orders are identical once the names are gone.
		sort.SliceStable(entries, func(i, j int) bool {
			if entries[i].key != entries[j].key {
				return entries[i].key < entries[j].key
			}
			return entries[i].domain < entries[j].domain
		})
		sorted[n] = entries
		for _, e := range entries {
			site(e.domain)
		}
	}

	for n, set := range sets {
		if *set == nil {
			continue
		}
		copied := **set
		copied.Rows = make([]scan.SurveyRow, len(sorted[n]))
		for i, e := range sorted[n] {
			e.row.Domain = site(e.domain)
			e.row.Measured = host(e.measured)
			copied.Rows[i] = e.row
		}
		*set = &copied
	}
	return r
}

// shown is the name a table prints for a row: the host that was measured, or
// the site's number when names are hidden. A hidden report uses one number
// for a site throughout, so that a reader can follow it from table to table
// and into the data.
func (r Report) shown(row scan.SurveyRow) string {
	if r.NamesHidden {
		return row.Domain
	}
	return row.Host()
}

// elsewhere fills the column that says where a site was measured when that is
// not the name it is listed under.
func (r Report) elsewhere(domain, measured string) string {
	switch {
	case measured == "" || measured == domain:
		return "—"
	case r.NamesHidden:
		return "another host of the site"
	}
	return measured
}
