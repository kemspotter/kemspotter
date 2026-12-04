package survey

import (
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

func TestSummarizeRegional(t *testing.T) {
	rows := []scan.SurveyRow{
		// Varies, and every region agrees with a positive original.
		{Domain: "a.example", PQ: true, Terminator: "Akamai", Edge: "Akamai",
			Regional: &scan.RegionalCheck{Regions: 13, Varies: true, Edges: 5, PQ: 5}},
		// Varies, and one region disagrees.
		{Domain: "b.example", PQ: true, Terminator: "Akamai", Edge: "Akamai",
			Regional: &scan.RegionalCheck{Regions: 13, Varies: true, Edges: 4, PQ: 3, NoPQ: 1}},
		// Varies, negative original, all regions also negative: agreement.
		{Domain: "c.example", PQ: false, Terminator: "nginx (self-hosted)",
			Regional: &scan.RegionalCheck{Regions: 12, Varies: true, Edges: 2, NoPQ: 2}},
		// Varies, negative original, one region offers it: disagreement.
		{Domain: "d.example", PQ: false, Terminator: "Akamai", Edge: "Akamai",
			Regional: &scan.RegionalCheck{Regions: 12, Varies: true, Edges: 3, PQ: 1, NoPQ: 2,
				Providers: []string{"AWS CloudFront", "Akamai"}}},
		// Varies, nothing definitive.
		{Domain: "e.example", PQ: true, Terminator: "Fastly", Edge: "Fastly",
			Regional: &scan.RegionalCheck{Regions: 12, Varies: true, Edges: 2, Unknown: 2}},
		// Same everywhere, behind a managed edge: likely anycast.
		{Domain: "f.example", PQ: true, Terminator: "Cloudflare", Edge: "Cloudflare",
			Regional: &scan.RegionalCheck{Regions: 12}},
		// Same everywhere, self-hosted: one location.
		{Domain: "g.example", PQ: false, Terminator: "nginx (self-hosted)",
			Regional: &scan.RegionalCheck{Regions: 12}},
		// No resolver had anything.
		{Domain: "h.example", PQ: true, Regional: &scan.RegionalCheck{}},
		// Never checked, and unreachable: neither is counted.
		{Domain: "i.example", PQ: true},
		{Domain: "j.example", Error: "timeout", Regional: &scan.RegionalCheck{Regions: 12}},
	}
	s := summarizeRegional(rows)

	check := func(name string, got, want int) {
		t.Helper()
		if got != want {
			t.Errorf("%s = %d, want %d", name, got, want)
		}
	}
	check("Checked", s.Checked, 8)
	check("Varies", s.Varies, 5)
	check("SameAnswer", s.SameAnswer, 2)
	check("SameAnswerManaged", s.SameAnswerManaged, 1)
	check("NoAnswer", s.NoAnswer, 1)
	check("Consistent", s.Consistent, 2)
	check("Inconclusive", s.Inconclusive, 1)
	check("Differ", len(s.Differ), 2)
	check("Edges", s.Edges, 16)
	// a: 5 agree. b: 3 agree, 1 differs. c: 2 agree. d: 2 agree, 1 differs.
	check("EdgesAgree", s.EdgesAgree, 12)
	check("EdgesDiffer", s.EdgesDiffer, 2)
	check("EdgesUnknown", s.EdgesUnknown, 2)
	check("MultiProvider", len(s.MultiProvider), 1)
	if s.EdgesAgree+s.EdgesDiffer+s.EdgesUnknown != s.Edges {
		t.Error("edge outcomes do not add up to the edges probed")
	}
	if s.Varies+s.SameAnswer+s.NoAnswer != s.Checked {
		t.Error("the three kinds of endpoint do not add up to the endpoints checked")
	}
	if s.Consistent+s.Inconclusive+len(s.Differ) != s.Varies {
		t.Error("the three outcomes do not add up to the varying endpoints")
	}
}
