package scan

import (
	"fmt"
	"strings"
)

// Need is one thing grade A asks of a site, and whether this site has it.
//
// The web page lists the needs under a result, so that a visitor who is shown
// a B sees what stands between the site and an A. needs reads the same facts
// as grade, in the same order, and TestNeedsAgreeWithTheGrade holds the two
// together: every need is met exactly when the grade is A.
type Need struct {
	Name string `json:"name"`
	Met  bool   `json:"met"`
	Says string `json:"says"`         // what this site does
	Do   string `json:"do,omitempty"` // what to change, when the need is not met

	// Without is the grade a site gets when this is the first need it lacks.
	Without string `json:"without"`
}

// Needs lists what grade A asks for, in the order grade asks it. A site that
// gave no definitive answer has no grade, and no list.
func Needs(a Assessment) []Need {
	if a.Grade == "?" {
		return nil
	}
	var out []Need
	add := func(n Need) {
		if n.Met {
			n.Do = ""
		}
		out = append(out, n)
	}

	tls := Need{
		Name: "TLS 1.3 is on", Met: a.TLS13, Without: "F",
		Says: "On.",
		Do:   "Turn TLS 1.3 on at the server or the service that answers for the site. A hybrid key exchange exists in TLS 1.3 only.",
	}
	if !a.TLS13 {
		tls.Says = "Off. The site stops at an older version."
	}
	add(tls)

	var hybrid []string
	for _, g := range DescribeGroups(a.Offered) {
		if g.Kind == "pq-hybrid" {
			hybrid = append(hybrid, g.Name)
		}
	}
	offer := Need{
		Name: "A hybrid key exchange is on offer", Met: a.PQKeyExchange, Without: "C or D",
		Says: "Not on offer.",
		Do:   "Add X25519MLKEM768 to the key exchange groups the server offers.",
	}
	switch {
	case a.PQKeyExchange && len(hybrid) > 0:
		offer.Says = "On offer, as " + strings.Join(hybrid, ", ") + "."
	case a.PQKeyExchange:
		offer.Says = "On offer."
	}
	add(offer)

	choice := Need{
		Name: "The site picks it when a browser offers both", Without: "C or D",
		Met: a.PQKeyExchange && a.Chosen != ChoseClassical,
		Do:  "Put the hybrid group first in the server's list of groups, so that it wins over a classical one.",
	}
	switch {
	case !a.PQKeyExchange:
		choice.Says = "There is no hybrid group to pick yet."
	case a.Chosen == ChoseClassical:
		choice.Says = "The site passes it over and answers with a classical group."
	case a.Chosen == ChoseHybrid:
		choice.Says = "The site picks it."
	default:
		choice.Says = "The site was not seen to pass it over."
	}
	add(choice)

	// One address needs no rule about the others.
	if a.Addresses > 1 {
		add(Need{
			Name: "Every address behind the name offers it", Without: "C",
			Met:  a.AddressesPQ >= a.Addresses,
			Says: fmt.Sprintf("%d of the %d addresses that answered offer it.", a.AddressesPQ, a.Addresses),
			Do:   "Give every server behind the name the same configuration. A visitor can be handed any one of them.",
		})
	}

	var flagged []string
	for _, c := range a.Chain {
		if c.Risk != RiskFlagged && c.Risk != RiskCritical {
			continue
		}
		who := "an intermediate"
		if c.Role == "leaf" {
			who = "the leaf"
		}
		what := c.KeyType + " key"
		if c.SigAlg != "" {
			what += ", " + c.SigAlg + " signature"
		}
		flagged = append(flagged, who+" ("+what+")")
	}
	chain := Need{
		Name: "Nothing in the certificate chain is flagged", Met: len(flagged) == 0, Without: "B",
		Do: "Use a certificate with a P-384 key, or an RSA key of 2048 bits or more, from an authority whose own certificates are RSA or P-384 as well. " +
			"This is the lesser step. A grade of B already keeps recorded traffic closed, and a forged certificate is of use only while it is live.",
	}
	switch {
	case len(flagged) == 1:
		chain.Says = "Flagged in the chain is " + flagged[0] + "."
	case len(flagged) > 1:
		chain.Says = "Flagged in the chain are " + strings.Join(flagged[:len(flagged)-1], ", ") + " and " + flagged[len(flagged)-1] + "."
	case len(a.Chain) == 0:
		chain.Says = "No certificate was read."
	case len(a.Chain) == 1:
		chain.Says = "The one certificate the site sends is clear."
	default:
		chain.Says = fmt.Sprintf("All %d certificates the site sends are clear.", len(a.Chain))
	}
	add(chain)
	return out
}
