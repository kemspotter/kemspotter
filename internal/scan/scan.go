package scan

import (
	"fmt"
	"net"
	"sort"
	"strings"
)

func (sc *Scanner) Scan(target string, retainYears float64) Assessment {
	host, port := splitTarget(target)
	timeout := sc.Timeout

	// Assess the host a browser actually reaches. A legacy apex redirector
	// would otherwise be reported as the organisation's cryptography.
	can, err := sc.canonical(host, port)
	if err != nil {
		_, system := sc.DNS.(SystemResolver)
		return unreachable(can, err, system)
	}
	addr := can.pin.addr()
	host, port = can.Host, can.Port

	// Ask about every candidate group. Each needs its own connection, because
	// the answer is carried by a HelloRetryRequest.
	found, silent := enumerate(addr, host, Groups, timeout)

	hs, err := handshakeTwice(addr, host, timeout)
	if err != nil && len(found) == 0 {
		// The redirect check got an answer and nothing after it did. Whatever
		// that was, it was not a measurement.
		_, system := sc.DNS.(SystemResolver)
		return unreachable(can, err, system)
	}
	chain := hs.Chain
	tls13 := hs.TLS13 || len(found) > 0

	// A verdict on hybrid support is reached the way a survey reaches it, so
	// that the two cannot disagree about the same host. See basis.go.
	supported, basis := settle(addr, host, found, silent, tls13, timeout)
	if basis == "" {
		a := Assessment{
			Host: host, Port: port, TLS13: true, Chain: chain, Canonical: can, Grade: "?",
			Findings: []Finding{{
				Surface: "key-exchange", Risk: RiskInterim,
				Title: "Key exchange could not be enumerated",
				Detail: "This server completes an ordinary TLS 1.3 handshake but gave the probe no " +
					"usable answer for any group, including the classical ones every server " +
					"supports. Nothing is claimed about which groups it offers.",
			}},
		}
		a.Attribution, _ = fingerprint(can.pin, sc.DNS, timeout)
		return a
	}
	sort.SliceStable(supported, func(i, j int) bool {
		return riskOrder[supported[i].Risk] < riskOrder[supported[j].Risk]
	})

	a := assess(host, port, supported, tls13, chain, retainYears)
	a.Basis = basis
	a.Attribution, _ = fingerprint(can.pin, sc.DNS, timeout)
	a.Canonical = can

	if basis == BasisPassedOver {
		for i := range a.Findings {
			if a.Findings[i].Surface == "key-exchange" && a.Findings[i].Risk == RiskCritical {
				a.Findings[i].Detail += " The server gave no answer at all to a hello offering only " +
					"a hybrid group, in five attempts, which is how some TLS stacks treat a group " +
					"they do not recognise. Offered a hybrid and a classical key share together, " +
					"the way a browser offers them, it answered and took the classical one."
				break
			}
		}
	}

	// Accepting a hybrid group when nothing else is offered is not the same as
	// choosing it, and a browser always offers a classical one beside it.
	if a.PQKeyExchange {
		a.Chosen = browserChoice(addr, host, timeout)
		if a.Chosen == ChoseClassical {
			passedOver(&a, retainYears)
		}
	}
	// Everything so far is about one address. Ask the others.
	if answered, hybrid := otherAddresses(can.pin, timeout); answered > 0 {
		a.Addresses, a.AddressesPQ = answered+1, hybrid
		if a.PQKeyExchange {
			a.AddressesPQ++
		}
		if f, ok := addressFinding(a); ok && len(a.Findings) > 0 {
			a.Findings = append(a.Findings[:1], append([]Finding{f}, a.Findings[1:]...)...)
		}
	}
	a.Grade = grade(a, chain)

	// When the endpoint's own edge is documented to provide what is missing,
	// say which setting is in the way, directly under the finding it explains.
	if f, ok := capabilityFinding(a); ok && len(a.Findings) > 0 {
		a.Findings = append(a.Findings[:1], append([]Finding{f}, a.Findings[1:]...)...)
	}

	// The rest is for the web page: it is shown, and the grade is settled.
	if sc.Details {
		a.Protocol = protocolOf(addr, host, hs, timeout)
		a.Findings = append(a.Findings, protocolFindings(a.Protocol)...)
	}

	if err != nil {
		// The reason is given as a category. The text of a network error
		// carries this machine's own address, and this output gets shared.
		a.Findings = append(a.Findings, Finding{
			Surface: "protocol", Risk: RiskInterim,
			Title:  "Certificate chain unavailable",
			Detail: "The probes were answered, but an ordinary handshake was not completed. " + whyFailed(err),
		})
	}

	// Say so first when the thing that answered did not show it is the site.
	// Everything below it then describes that server, whatever it is.
	if err == nil && !hs.NameOK {
		subject := "another name"
		if len(chain) > 0 && chain[0].Subject != "" {
			subject = chain[0].Subject
		}
		f := Finding{
			Surface: "protocol", Risk: RiskFlagged,
			Title: "The certificate does not cover this name",
			Detail: "The server that answered presented a certificate for " + subject + ", not for " +
				host + ". Either the site is misconfigured, or something between this machine and " +
				"the site answered in its place: a network's block page and a captive portal both " +
				"look like this. The rest of this report describes whatever answered.",
		}
		if _, system := sc.DNS.(SystemResolver); system {
			f.Fix = "Re-run with --dns public, which resolves the name through a public resolver " +
				"instead of this network's."
		}
		a.Findings = append([]Finding{f}, a.Findings...)
	}

	if can.Redirected {
		// The redirector is hit first by every session, so report it when its
		// own cryptography is weaker than the destination's.
		detail := "Assessed " + can.Host + " after following " + strings.Join(can.Chain, " -> ") +
			", which is the host a browser reaches."
		// Informational by default: following the redirect is correct, not a
		// problem. It becomes a finding only when the two hosts differ in
		// strength, in either direction.
		risk := RiskInterim
		if apex, aerr := FetchChain(can.apex.addr(), can.Chain[0], timeout); aerr == nil {
			apexTLS13 := apex.TLS13
			switch {
			case !apexTLS13 && a.TLS13:
				risk = RiskFlagged
				detail += " The apex itself negotiates no higher than TLS 1.2, so the first request " +
					"of every session — including the URL that was typed or followed — is protected " +
					"by weaker cryptography than everything after it."
			case apexTLS13 && !a.TLS13:
				risk = RiskFlagged
				detail += " The apex supports TLS 1.3 but the host it redirects to does not, so the " +
					"session gets weaker as it proceeds. Whatever capped the destination is the " +
					"thing to fix; the edge in front of it is already capable."
			}
		}
		if can.Downgrade {
			risk = RiskFlagged
			detail += " One hop redirected to plaintext http://."
		}
		a.Findings = append(a.Findings, Finding{
			Surface: "protocol", Risk: risk,
			Title:  "Redirects to " + can.Host,
			Detail: detail,
			Fix:    "Serve the apex from the same modern terminator as the canonical host.",
		})
	}
	return a
}

// passedOver rewrites the verdict for a server that accepts a hybrid group and
// takes the classical key share from a browser all the same.
func passedOver(a *Assessment, retainYears float64) {
	a.ExposureYears = retainYears
	for i := range a.Findings {
		if a.Findings[i].Surface == "key-exchange" && a.Findings[i].Risk == RiskGood {
			a.Findings[i] = Finding{
				Surface: "key-exchange", Risk: RiskCritical,
				Title: "Accepts a hybrid group, then chooses a classical one",
				Detail: "Offered X25519MLKEM768 alone, this server accepts it. Offered it next to " +
					"x25519 with a key share for each, which is what a browser sends, it took " +
					"x25519. The capability is there and browsers are not getting it: their " +
					"traffic is protected by the classical exchange alone, and what is recorded " +
					"today can be decrypted later.",
				Fix: "Put the hybrid group first in the server's group list. For nginx: " +
					"ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;",
			}
			return
		}
	}
}

// addressFinding says so when the addresses of a name do not agree.
func addressFinding(a Assessment) (Finding, bool) {
	if a.Addresses < 2 || a.AddressesPQ == 0 || a.AddressesPQ == a.Addresses {
		return Finding{}, false
	}
	here := "The address measured here does not."
	if a.PQKeyExchange {
		here = "The address measured here is one that does."
	}
	return Finding{
		Surface: "key-exchange", Risk: RiskFlagged,
		Title: "The addresses for this name disagree",
		Detail: fmt.Sprintf("%d addresses answered for %s and %d of them offer a hybrid group. %s "+
			"A visitor may be given any of them, so whether their traffic is protected depends on "+
			"which.", a.Addresses, a.Host, a.AddressesPQ, here),
		Fix: "Bring every address to the same configuration. Different answers usually mean two " +
			"providers behind one name, or a rollout that stopped part of the way.",
	}, true
}

// unreachable is what a scan reports when nothing answered. It makes no claim
// about the endpoint's cryptography, because none was observed: an earlier
// version graded such a host F for lacking TLS 1.3.
func unreachable(can Canonical, err error, system bool) Assessment {
	why := whyFailed(err)
	if can.Redirected {
		why = "Followed " + strings.Join(can.Chain, " -> ") + ". " + why
	}
	f := Finding{
		Surface: "protocol", Risk: RiskInterim,
		Title:  "Could not reach " + can.Host,
		Detail: why + " Nothing was measured, so nothing is claimed about its cryptography.",
	}
	if system {
		f.Fix = "If the site works from elsewhere, this network may be answering for it or blocking " +
			"it. Try --dns public, which resolves the name through a public resolver."
	}
	return Assessment{
		Host: can.Host, Port: can.Port, Canonical: can, Grade: "?",
		Attribution: Attribution{Terminator: "unidentified", Confidence: "none"},
		Findings:    []Finding{f},
	}
}

// whyFailed says in a sentence what kind of failure err was.
func whyFailed(err error) string {
	switch errClass(err) {
	case "dns":
		return "The name did not resolve to an address."
	case "timeout":
		return "The connection timed out."
	case "refused":
		return "The connection was refused."
	case "reset":
		return "The connection was opened and then dropped."
	case "tls":
		return "The server did not complete a TLS handshake."
	}
	return "The connection failed."
}

func splitTarget(t string) (string, string) {
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	t = strings.TrimSuffix(t, "/")
	if h, p, err := net.SplitHostPort(t); err == nil {
		return h, p
	}
	return t, "443"
}
