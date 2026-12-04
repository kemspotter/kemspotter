package scan

import (
	"strings"
	"testing"
)

// The list of what grade A takes is written beside the grade, not derived
// from it. This walks every combination of the facts the grade reads and
// checks that the two agree: every need is met exactly when the grade is A,
// and the first need a site lacks names the grade the site was given.
func TestNeedsAgreeWithTheGrade(t *testing.T) {
	chains := map[string][]CertInfo{
		"none":    nil,
		"bridge":  {{Role: "leaf", KeyType: "RSA-2048", SigAlg: "SHA256-RSA", Risk: RiskInterim}, {Role: "intermediate", KeyType: "RSA-4096", SigAlg: "SHA256-RSA", Risk: RiskInterim}},
		"flagged": {{Role: "leaf", KeyType: "ECDSA P-256", SigAlg: "ECDSA-SHA256", Risk: RiskFlagged}, {Role: "intermediate", KeyType: "RSA-4096", SigAlg: "SHA256-RSA", Risk: RiskInterim}},
		"both":    {{Role: "leaf", KeyType: "ECDSA P-256", SigAlg: "ECDSA-SHA384", Risk: RiskFlagged}, {Role: "intermediate", KeyType: "ECDSA P-256", SigAlg: "ECDSA-SHA384", Risk: RiskFlagged}},
		"broken":  {{Role: "leaf", KeyType: "RSA-1024", SigAlg: "SHA1-RSA", Risk: RiskCritical}},
	}
	type count struct{ all, pq int }
	tried := 0
	for _, tls13 := range []bool{false, true} {
		for _, pq := range []bool{false, true} {
			for _, chosen := range []string{"", ChoseHybrid, ChoseClassical} {
				for _, flagged := range [][]string{nil, {"x25519"}} {
					for _, ad := range []count{{0, 0}, {1, 1}, {4, 4}, {4, 2}, {4, 0}} {
						for name, chain := range chains {
							a := Assessment{
								TLS13: tls13, PQKeyExchange: pq, Chosen: chosen, Flagged: flagged,
								Addresses: ad.all, AddressesPQ: ad.pq, Chain: chain,
								Offered: []string{"x25519"},
							}
							if pq {
								a.Offered = []string{"X25519MLKEM768", "x25519"}
							}
							a.Grade = grade(a, chain)
							got := Needs(a)
							tried++

							first := -1
							for i, n := range got {
								if n.Name == "" || n.Says == "" || n.Without == "" {
									t.Fatalf("%+v, chain %s: a need with a blank in it: %+v", a, name, n)
								}
								if n.Met != (n.Do == "") {
									t.Fatalf("%+v, chain %s: %q is met=%v and says what to do: %q", a, name, n.Name, n.Met, n.Do)
								}
								if !n.Met && first < 0 {
									first = i
								}
							}
							if (first < 0) != (a.Grade == "A") {
								t.Fatalf("grade %s, chain %s, and the first need not met is number %d: %+v", a.Grade, name, first, got)
							}
							if first >= 0 && !strings.Contains(got[first].Without, a.Grade) {
								t.Fatalf("grade %s, chain %s, and the first need not met, %q, says the grade without it is %s",
									a.Grade, name, got[first].Name, got[first].Without)
							}
						}
					}
				}
			}
		}
	}
	if tried != 2*2*3*2*5*5 {
		t.Fatalf("tried %d combinations", tried)
	}
}

func TestNeedsSayWhatTheSiteHas(t *testing.T) {
	if got := Needs(Assessment{Grade: "?"}); got != nil {
		t.Errorf("a site with no answer has no list, and got %+v", got)
	}

	a := Assessment{
		TLS13: true, PQKeyExchange: true, Chosen: ChoseHybrid, Addresses: 8, AddressesPQ: 8,
		Offered: []string{"X25519MLKEM768", "x25519", "secp256r1 (P-256)"},
		Chain: []CertInfo{
			{Role: "leaf", KeyType: "ECDSA P-256", SigAlg: "ECDSA-SHA256", Risk: RiskFlagged},
			{Role: "intermediate", KeyType: "ECDSA P-256", SigAlg: "ECDSA-SHA384", Risk: RiskFlagged},
			{Role: "intermediate", KeyType: "ECDSA P-384", SigAlg: "ECDSA-SHA384", Risk: RiskInterim},
		},
	}
	a.Grade = grade(a, a.Chain)
	if a.Grade != "B" {
		t.Fatalf("grade %s", a.Grade)
	}
	got := Needs(a)
	if len(got) != 5 {
		t.Fatalf("%d needs: %+v", len(got), got)
	}
	for i, want := range []string{
		"On.",
		"On offer, as X25519MLKEM768.",
		"The site picks it.",
		"8 of the 8 addresses that answered offer it.",
		"Flagged in the chain are the leaf (ECDSA P-256 key, ECDSA-SHA256 signature) and an intermediate (ECDSA P-256 key, ECDSA-SHA384 signature).",
	} {
		if got[i].Says != want {
			t.Errorf("need %d says %q, want %q", i+1, got[i].Says, want)
		}
		if got[i].Met != (i < 4) {
			t.Errorf("need %d, %q, is met=%v", i+1, got[i].Name, got[i].Met)
		}
	}
	if !strings.Contains(got[4].Do, "P-384") || got[4].Without != "B" {
		t.Errorf("the last need: %+v", got[4])
	}

	// One address has no rule about the others.
	one := Needs(Assessment{TLS13: true, Grade: "D", Addresses: 1, AddressesPQ: 0, Offered: []string{"x25519"}})
	if len(one) != 4 {
		t.Errorf("%d needs for a site with one address: %+v", len(one), one)
	}
}
