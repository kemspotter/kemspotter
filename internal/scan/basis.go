package scan

import (
	"sync"
	"time"
)

// What a verdict on post-quantum support rests on.
//
// "The probe found no hybrid group" is a claim about a server only if the
// probe works on that server and the server actually answered it. An earlier
// version recorded a negative whenever no hybrid probe succeeded, whatever the
// reason, and treated one refusal as an answer for every group. Lost
// connections became findings: about a dozen endpoints that do offer a hybrid
// group, two government sites among them, were published as not offering one.
//
// A negative now has to be earned, in three ways.
//
//  1. Each hybrid group needs its own answer. A group the server said nothing
//     about is asked again, and is never covered by the refusal of another.
//  2. The probe has to be shown to work on that server: it must answer the same
//     hello for a classical group with a HelloRetryRequest. That is the
//     control. A server that completes an ordinary handshake but will not
//     answer the probe at all has not been measured, and is recorded that way.
//  3. What the verdict finally rested on is stored with it, so that a reader
//     can see which kind of answer it was.
const (
	// A HelloRetryRequest named a hybrid group, or the server took the hybrid
	// key share out of a browser's hello.
	BasisAccepted = "accepted"

	// The server refused every hybrid group, each with an answer of its own,
	// and accepted the same probe for a classical group.
	BasisRefused = "refused"

	// The server said nothing at all to a hello offering only a hybrid group,
	// five times, while accepting the control before and after. Some stacks
	// drop a hello whose only group they do not recognise instead of refusing
	// it. Asked the way a browser asks, with a hybrid and a classical key share
	// side by side, it answered, and took the classical one.
	BasisPassedOver = "passed-over"

	// An ordinary handshake negotiated nothing newer than TLS 1.2, twice. A
	// hybrid group cannot be carried at all.
	BasisTLS12 = "tls12"
)

// errProbe is the error for a server that speaks TLS 1.3 and still told the
// probe nothing that can be read: it would not answer for the groups every
// server has, or it answered neither the bare probe nor a browser's hello.
// CoarseErr keeps it as its own category: the host is up, and nothing was
// learned about its key exchange.
const errProbe = ConstErr("probe")

// persistence is how many more times a hybrid group that got no answer is
// asked about, once the control has shown that this server answers the probe.
// Behind one name there are often several machines, and some answer a probe
// that others drop: asked once, such a host looks silent; asked a few times,
// it says no.
const persistence = 3

// controlGroups are the classical groups one of which every TLS 1.3 server
// accepts: P-256 is mandatory to implement and x25519 is close to universal.
var controlGroups = []Group{groupByID(0x001D), groupByID(0x0017), groupByID(0x0018)}

func groupByID(id uint16) Group {
	for _, g := range Groups {
		if g.ID == id {
			return g
		}
	}
	panic("no such group")
}

// isStandardHybrid reports whether id is one of the standardised hybrid groups.
func isStandardHybrid(id uint16) bool {
	for _, g := range Groups {
		if g.ID == id {
			return g.Kind == "pq-hybrid"
		}
	}
	return false
}

// probeEach probes every group, a few at a time, and returns the results in
// the order of gs. Each probe is its own connection.
func probeEach(addr, sni string, gs []Group, timeout time.Duration) []probeResult {
	out := make([]probeResult, len(gs))
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for i, g := range gs {
		wg.Add(1)
		go func(i int, id uint16) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			out[i] = probeGroup(addr, sni, id, timeout)
		}(i, g.ID)
	}
	wg.Wait()
	return out
}

// ask probes each group once and sorts them into those the server accepted
// and those it said nothing about. A group the server refused is in neither.
func ask(addr, sni string, gs []Group, timeout time.Duration) (found, silent []Group) {
	for i, res := range probeEach(addr, sni, gs, timeout) {
		switch {
		case res.Supported:
			found = append(found, gs[i])
		case !res.Definitive:
			silent = append(silent, gs[i])
		}
	}
	return found, silent
}

// enumerate asks about every group, and asks once more, with a longer
// deadline, about any the server said nothing to. A timeout under load looks
// exactly like an unsupported group, and only the second is a finding.
func enumerate(addr, sni string, gs []Group, timeout time.Duration) (found, silent []Group) {
	found, silent = ask(addr, sni, gs, timeout)
	if len(silent) > 0 {
		more, still := ask(addr, sni, silent, timeout*2)
		found, silent = append(found, more...), still
	}
	return found, silent
}

// controlAccepted reports whether the server answers the probe with a
// HelloRetryRequest for a classical group.
func controlAccepted(addr, sni string, timeout time.Duration) bool {
	// x25519 alone first: one connection settles nearly every case.
	if probeGroup(addr, sni, controlGroups[0].ID, timeout).Supported {
		return true
	}
	found, _ := ask(addr, sni, controlGroups, timeout*2)
	return len(found) > 0
}

// hasHybrid reports whether gs contains a standardised hybrid group. The
// pre-standard Kyber draft does not count: it does not interoperate with
// ML-KEM, and no current client offers it.
func hasHybrid(gs []Group) bool { return len(standardHybrids(gs)) > 0 }

func standardHybrids(gs []Group) []Group {
	var out []Group
	for _, g := range gs {
		if g.Kind == "pq-hybrid" {
			out = append(out, g)
		}
	}
	return out
}

// What a server does with a browser's hello.
const (
	ChoseHybrid    = "hybrid"
	ChoseClassical = "classical"
)

// browserChoice sends a browser's hello to addr and says which kind of key
// exchange the server picked: ChoseHybrid, ChoseClassical, or "" when it named
// no group. An answer below TLS 1.3 counts as classical, since that is what a
// browser connecting there gets. A hello that goes unanswered is sent once
// more with a longer deadline.
func browserChoice(addr, sni string, timeout time.Duration) string {
	for _, wait := range []time.Duration{timeout, timeout * 2} {
		switch ans := chosenGroup(addr, sni, wait); {
		case ans.Named && isStandardHybrid(ans.Group):
			return ChoseHybrid
		case ans.Named, ans.Below:
			return ChoseClassical
		}
	}
	return ""
}

// settle turns a first round of probes into a verdict on hybrid support and
// says what the verdict rests on. found and silent are what enumerate
// returned; tls13 reports whether TLS 1.3 was seen, by a HelloRetryRequest or
// by an ordinary handshake. The groups returned are every group accepted
// along the way. An empty basis means nothing was learned.
func settle(addr, sni string, found, silent []Group, tls13 bool, timeout time.Duration) ([]Group, string) {
	if hasHybrid(found) {
		return found, BasisAccepted
	}
	if !tls13 {
		return found, BasisTLS12
	}

	// The control. Any HelloRetryRequest shows that the probe works on this
	// server. If the first round produced none, ask for a group every TLS 1.3
	// server has.
	if len(found) == 0 && !controlAccepted(addr, sni, timeout) {
		return nil, ""
	}

	// Each hybrid group needs an answer of its own. One that has had none is
	// asked about again, now that the server is known to answer the probe.
	silent = standardHybrids(silent)
	for i := 0; i < persistence && len(silent) > 0; i++ {
		var more []Group
		more, silent = ask(addr, sni, silent, timeout)
		found = append(found, more...)
		if hasHybrid(found) {
			return found, BasisAccepted
		}
	}
	if len(silent) == 0 {
		return found, BasisRefused
	}

	// Nothing, five times over. Silence is not an answer, so the server is
	// asked in a way it cannot meet with silence for the same reason: with a
	// browser's hello, which carries a classical key share next to the hybrid
	// one. A stack that drops a hello whose only group it does not know has a
	// group it knows in this one. First the control once more, so that what
	// follows is said about a path that still works.
	if !controlAccepted(addr, sni, timeout) {
		return nil, ""
	}
	switch browserChoice(addr, sni, timeout) {
	case ChoseHybrid:
		// It takes the hybrid share from a browser. Only the bare probe went
		// unanswered, and a browser never sends that.
		return append(found, Groups[0]), BasisAccepted
	case ChoseClassical:
		return found, BasisPassedOver
	}
	return nil, ""
}

// handshakeTwice completes an ordinary handshake, and a second one before
// accepting that a server negotiates nothing newer than TLS 1.2. Hosts behind
// a pool of mixed machines answer differently from one connection to the next,
// and "cannot carry a hybrid group at all" is the strongest claim made here.
func handshakeTwice(addr, sni string, timeout time.Duration) (Handshake, error) {
	hs, err := FetchChain(addr, sni, timeout)
	if err == nil && !hs.TLS13 {
		if again, e2 := FetchChain(addr, sni, timeout*2); e2 == nil && again.TLS13 {
			return again, nil
		}
	}
	return hs, err
}

// What the other addresses say.
//
// A name is often served from several addresses, and they do not have to
// agree. Everything above is said about one of them, the address the host was
// pinned to. A browser sent to the same name may be given another. In one run
// a browser negotiated a classical exchange with two hosts this survey had
// recorded as offering the hybrid group. Both verdicts were right about the
// address measured: one of those names had six addresses, of which two offered
// the group and four did not.
//
// So each of the other addresses in the resolver's answer is sent one
// browser's hello, and the row records how many answered and how many of those
// took the hybrid share. The verdict stays the measured address's. The count
// says how far it can be taken to describe the name.

// MaxAddresses bounds how many addresses of one name are asked, the measured
// one included.
const MaxAddresses = 8

// otherAddresses asks each other address of a pinned host what it does with a
// browser's hello. It returns how many gave an answer and how many of those
// chose a hybrid group.
func otherAddresses(p Pinned, timeout time.Duration) (answered, hybrid int) {
	others := p.Others
	if len(others) > MaxAddresses-1 {
		others = others[:MaxAddresses-1]
	}
	got := make([]string, len(others))
	var wg sync.WaitGroup
	for i, ip := range others {
		wg.Add(1)
		go func(i int, ip string) {
			defer wg.Done()
			got[i] = browserChoice(Pinned{Host: p.Host, Port: p.Port, IP: ip}.addr(), p.Host, timeout)
		}(i, ip)
	}
	wg.Wait()
	for _, c := range got {
		switch c {
		case ChoseHybrid:
			answered, hybrid = answered+1, hybrid+1
		case ChoseClassical:
			answered++
		}
	}
	return answered, hybrid
}
