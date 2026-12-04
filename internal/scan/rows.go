package scan

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Target is one endpoint to assess, from either sampling strategy.
type Target struct {
	Domain  string
	Sector  string // curated sample only
	Rank    int    // ranked sample only
	Stratum string // ranked sample only
}

// SurveyRow is the assessment of one target. Everything an assertion in the
// report rests on is recorded here, so the committed JSON can be re-checked
// without rescanning.
type SurveyRow struct {
	Domain   string `json:"domain"`
	Measured string `json:"measured,omitempty"` // canonical host actually assessed
	Sector   string `json:"sector,omitempty"`
	Rank     int    `json:"rank,omitempty"`
	Stratum  string `json:"stratum,omitempty"`

	Terminator string   `json:"terminator"`
	Edge       string   `json:"edge,omitempty"`
	Software   string   `json:"software,omitempty"`
	Confidence string   `json:"confidence,omitempty"`
	Evidence   []string `json:"evidence,omitempty"`

	// Signals is the reduced, location-free observation the attribution above
	// was computed from. Keeping it means the attribution can be recomputed
	// with better rules without scanning anyone again; see fingerprint.go for
	// why nothing rawer than this is ever stored.
	Signals *StoredSignals `json:"signals,omitempty"`

	// Regional records whether the answer held when the same hostname was
	// resolved as a client elsewhere in the world would resolve it.
	Regional *RegionalCheck `json:"regional,omitempty"`

	Grade  string `json:"grade"`
	TLS13  bool   `json:"tls13"`
	PQ     bool   `json:"pq_key_exchange"`
	PQName string `json:"pq_group,omitempty"`
	Leaf   string `json:"leaf_key,omitempty"`

	// Basis says what the post-quantum verdict rests on: see the basis
	// constants. A negative is only as good as its basis, so it is stored.
	Basis string `json:"pq_basis,omitempty"`

	// Chosen is what the measured address did with a browser's hello, which
	// carries a hybrid and a classical key share side by side: "hybrid" or
	// "classical". It is asked of every endpoint that accepted a hybrid group,
	// because accepting a group when nothing else is offered is not the same
	// as choosing it.
	Chosen string `json:"pq_chosen,omitempty"`

	// Addrs and AddrsPQ record what the name's addresses said when more than
	// one of them answered: how many, the measured one included, and how many
	// of those offer a hybrid group. See otherAddresses.
	Addrs   int `json:"addresses,omitempty"`
	AddrsPQ int `json:"addresses_pq,omitempty"`

	// NameMismatch is set when the server that answered presented a
	// certificate that does not cover the measured host. The row is still a
	// measurement of what answers at that name, but not of a working HTTPS
	// site: a parked domain, a default virtual host, or something that
	// answered in the site's place. See resolve.go.
	NameMismatch bool `json:"cert_name_mismatch,omitempty"`

	// Redirect provenance. An apex that redirects elsewhere is frequently a
	// legacy host with older cryptography than the site users actually reach,
	// so both are recorded.
	Redirected   bool     `json:"redirected,omitempty"`
	Chain        []string `json:"redirect_chain,omitempty"`
	Downgrade    bool     `json:"redirect_downgrade,omitempty"`
	ApexTLS13    bool     `json:"apex_tls13,omitempty"`
	ApexMeasured bool     `json:"apex_measured,omitempty"`

	Error string `json:"error,omitempty"`

	// OffSite is set when the measured host answers by sending the browser to
	// a different site. It is counted and not stored: where a host redirects
	// to can depend on where the request came from, and so would a list of the
	// hosts that do it.
	OffSite bool `json:"-"`
}

// Mixed reports whether the addresses of this name disagree about offering a
// hybrid group.
func (row *SurveyRow) Mixed() bool {
	return row.Addrs > 1 && row.AddrsPQ > 0 && row.AddrsPQ < row.Addrs
}

// surveyOne assesses a single target end to end.
func (sc *Scanner) surveyOne(t Target) SurveyRow {
	host, port := splitTarget(t.Domain)
	row := SurveyRow{Domain: host, Sector: t.Sector, Rank: t.Rank, Stratum: t.Stratum}
	timeout := sc.Timeout

	// Follow redirects to the host a browser would actually reach, then assess
	// that. Measuring a bare apex systematically understates readiness. Each
	// host on the way is resolved once and pinned, which also fails fast on
	// the large share of a top-1M list that is parked or dead.
	can, err := sc.canonical(host, port)
	row.Measured, row.Redirected, row.Downgrade = can.Host, can.Redirected, can.Downgrade
	row.OffSite = can.OffSite
	if can.Redirected {
		row.Chain = can.Chain
	}
	if err != nil {
		row.Error = errClass(err)
		return row
	}
	addr := can.pin.addr()

	found, silent := enumerate(addr, can.Host, surveyGroups, timeout)

	hs, err := handshakeTwice(addr, can.Host, timeout)
	if err != nil && len(found) == 0 {
		row.Error = errClass(err)
		return row
	}
	// A HelloRetryRequest for a TLS 1.3 group implies TLS 1.3.
	row.TLS13 = hs.TLS13 || len(found) > 0

	// Before this report says of anyone that they offer no hybrid group, the
	// negative has to stand on something. See basis.go.
	found, row.Basis = settle(addr, can.Host, found, silent, row.TLS13, timeout)
	if row.Basis == "" {
		// The host is up and speaks TLS 1.3, and nothing was learned about its
		// key exchange. Recorded as not measured, never as a negative.
		row.Error = errClass(errProbe)
		return row
	}
	// What the control accepted along the way is not an enumeration of the
	// classical groups, so a survey row carries the hybrid groups only.
	var hybrids []Group
	for _, g := range found {
		switch g.Kind {
		case "pq-hybrid":
			hybrids = append(hybrids, g)
			row.PQ = true
			if row.PQName == "" || g.ID == 0x11EC {
				row.PQName = g.Name
			}
		case "pq-hybrid-draft":
			hybrids = append(hybrids, g)
		}
	}
	if !row.PQ && len(hybrids) > 0 {
		row.PQName = hybrids[0].Name // the pre-standard Kyber draft only
	}

	// Accepting a hybrid group when it is the only one offered is not the same
	// as choosing it over a classical one, which is what a browser needs.
	if row.PQ {
		row.Chosen = browserChoice(addr, can.Host, timeout)
	}
	// And the verdict is about one address. Ask the others.
	if answered, hybrid := otherAddresses(can.pin, timeout); answered > 0 {
		row.Addrs, row.AddrsPQ = answered+1, hybrid
		if row.PQ {
			row.AddrsPQ++
		}
	}

	if len(hs.Chain) > 0 {
		row.Leaf = hs.Chain[0].KeyType
	}
	row.NameMismatch = err == nil && !hs.NameOK

	// When the apex redirects elsewhere, record the redirector's own TLS
	// ceiling too: the first request of every session still goes there.
	if can.Redirected {
		if apex, aerr := FetchChain(can.apex.addr(), host, timeout); aerr == nil {
			row.ApexMeasured = true
			row.ApexTLS13 = apex.TLS13
		}
	}

	att, signals := fingerprint(can.pin, sc.DNS, timeout)
	row.Signals = signals
	row.SetAttribution(att)

	as := assess(can.Host, can.Port, hybrids, row.TLS13, hs.Chain, 10)
	as.Chosen, as.Addresses, as.AddressesPQ = row.Chosen, row.Addrs, row.AddrsPQ
	row.Grade = grade(as, hs.Chain)
	return row
}

func (row *SurveyRow) SetAttribution(att Attribution) {
	row.Terminator, row.Edge, row.Software = att.Terminator, att.Edge, att.Software
	row.Confidence, row.Evidence = att.Confidence, att.Evidence
}

// Host returns the hostname that was actually measured.
func (row *SurveyRow) Host() string {
	if row.Measured != "" {
		return row.Measured
	}
	return row.Domain
}

// errClass reduces an error to one of a few coarse categories. The text of the
// error is never stored, for the same reason raw signals are not: Go's network
// errors embed the local address and port of the connection, and a resolver
// error names the resolver, which is to say the observer's network. An earlier
// version kept the first 48 characters and so published a LAN address.
func errClass(err error) string {
	if err == nil {
		return ""
	}
	return CoarseErr(err.Error())
}

// CoarseErr maps error text, including strings stored by earlier versions, to
// a category. Anything unrecognised becomes "other" rather than passing
// through.
func CoarseErr(s string) string {
	l := strings.ToLower(s)
	switch {
	case l == "":
		return ""
	case l == "probe":
		// The host completes an ordinary handshake but would not answer the
		// probe, so nothing was learned about its key exchange. See basis.go.
		return "probe"
	case l == "dns" || strings.Contains(l, "no such host") || strings.Contains(l, "lookup ") ||
		strings.HasPrefix(l, "resolver "):
		// The name has no address, or the resolver could not say.
		return "dns"
	case l == "timeout" || strings.Contains(l, "timeout") || strings.Contains(l, "deadline"):
		return "timeout"
	case l == "refused" || strings.Contains(l, "refused"):
		return "refused"
	case l == "tls" || strings.Contains(l, "tls:") || strings.Contains(l, "certificate") ||
		strings.Contains(l, "remote error"):
		return "tls"
	case l == "reset" || l == "eof" || strings.Contains(l, "reset") || strings.Contains(l, "forcibly") ||
		strings.Contains(l, "aborted") || strings.Contains(l, "broken pipe") ||
		strings.HasPrefix(l, "read tcp") || strings.HasPrefix(l, "write tcp") ||
		strings.Contains(l, "unexpected eof"):
		// The connection was opened and then dropped during the handshake.
		return "reset"
	}
	return "other"
}

// secondAttempt is how many targets are assessed at once when the ones that
// failed are tried again.
const secondAttempt = 5

// RetryStats records what trying the failed targets again changed. It is
// stored with the report: how many rows were rescued is part of how much the
// conditions of the run affected the result.
type RetryStats struct {
	Tried    int `json:"tried"`
	Answered int `json:"answered"`
}

// RunTargets assesses every target, then gives each one that failed a second
// attempt with the line nearly to itself.
//
// A survey run at speed from an ordinary connection drops a few handshakes,
// and a dropped handshake is not an unreachable site: in one run four
// well-known sites that answer instantly on their own were recorded as
// unreachable. A name the resolver said does not exist is asked about again
// too, which costs nothing, because that answer is remembered.
func (sc *Scanner) RunTargets(label string, targets []Target, concurrency int) ([]SurveyRow, RetryStats) {
	rows := make([]SurveyRow, len(targets))
	start := time.Now()

	pass := func(what string, idx []int, n int) {
		var done int64
		sem := make(chan struct{}, n)
		var wg sync.WaitGroup
		for _, i := range idx {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				rows[i] = sc.surveyOne(targets[i])
				d := atomic.AddInt64(&done, 1)
				if d%10 == 0 || int(d) == len(idx) {
					fmt.Fprintf(os.Stderr, "\r  %s: %d/%d  (%s)        ",
						what, d, len(idx), time.Since(start).Round(time.Second))
				}
			}(i)
		}
		wg.Wait()
	}

	all := make([]int, len(targets))
	for i := range all {
		all[i] = i
	}
	pass(label, all, concurrency)

	var again []int
	for i, r := range rows {
		if r.Error != "" {
			again = append(again, i)
		}
	}
	if len(again) > 0 {
		pass(label+", second attempt", again, secondAttempt)
	}
	st := RetryStats{Tried: len(again)}
	for _, i := range again {
		if rows[i].Error == "" {
			st.Answered++
		}
	}
	fmt.Fprintf(os.Stderr, "\r  %s: %d targets in %s; %d failed and were tried again, %d of those answered\n",
		label, len(targets), time.Since(start).Round(time.Second), st.Tried, st.Answered)
	return rows, st
}
