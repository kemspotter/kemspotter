package cli

import (
	"strings"
	"testing"

	"github.com/kemspotter/kemspotter/internal/scan"
)

func TestParseFloor(t *testing.T) {
	for in, want := range map[string]string{"A": "A", "b": "B", " c ": "C", "D": "D", "f": "F"} {
		if got, err := parseFloor(in); err != nil || got != want {
			t.Errorf("parseFloor(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "E", "AB", "?", "1", "pass"} {
		if got, err := parseFloor(in); err == nil {
			t.Errorf("parseFloor(%q) = %q, and should be refused", in, got)
		}
	}
}

func TestBelowFloor(t *testing.T) {
	results := []scan.Assessment{
		{Host: "a.example", Port: "443", Grade: "A"},
		{Host: "b.example", Port: "443", Grade: "B"},
		{Host: "c.example", Port: "8443", Grade: "C"},
		{Host: "f.example", Port: "443", Grade: "F"},
		{Host: "down.example", Port: "443", Grade: "?"},
	}
	cases := map[string][]string{
		"A": {"b.example", "c.example:8443", "f.example", "down.example"},
		"B": {"c.example:8443", "f.example", "down.example"},
		"C": {"f.example", "down.example"},
		"D": {"f.example", "down.example"},
		// The lowest grade still fails a server that gave no answer.
		"F": {"down.example"},
	}
	for floor, want := range cases {
		got := belowFloor(results, floor)
		if len(got) != len(want) {
			t.Errorf("--fail-below %s names %d servers, want %d: %q", floor, len(got), len(want), got)
			continue
		}
		for i, line := range got {
			if !strings.HasPrefix(line, want[i]+" ") {
				t.Errorf("--fail-below %s, line %d = %q, want it to start with %q", floor, i, line, want[i])
			}
		}
	}
	if got := belowFloor(results[:2], "B"); got != nil {
		t.Errorf("two servers at or above the floor fail it: %q", got)
	}
	if got := belowFloor(results[4:], "B"); len(got) != 1 || !strings.Contains(got[0], "could not be measured") {
		t.Errorf("an unmeasured server = %q, want one line saying it could not be measured", got)
	}
}
