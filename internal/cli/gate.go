package cli

import (
	"fmt"
	"strings"

	"github.com/kemspotter/kemspotter/internal/scan"
)

// A gate for a build pipeline.
//
// --fail-below B makes the program exit with status 1 when any server it was
// pointed at grades below B, so a pipeline can stop a release, or a scheduled
// job can raise an alarm, when a server loses its hybrid key exchange. Without
// the flag the exit status says only whether the program ran.
//
// A server that could not be measured fails the gate. A check that passes
// because nothing answered would be worse than no check.

// gradeOrder ranks the grades, best first. See grade in internal/scan/verdict.go.
const gradeOrder = "ABCDF"

// parseFloor reads the grade given to --fail-below.
func parseFloor(s string) (string, error) {
	floor := strings.ToUpper(strings.TrimSpace(s))
	if len(floor) != 1 || !strings.Contains(gradeOrder, floor) {
		return "", fmt.Errorf("--fail-below takes a grade, one of A, B, C, D or F, and was given %q", s)
	}
	return floor, nil
}

// belowFloor names every result that fails the gate, one line each, in the
// order the servers were given.
func belowFloor(results []scan.Assessment, floor string) []string {
	var out []string
	want := strings.Index(gradeOrder, floor)
	for _, r := range results {
		name := r.Host
		if r.Port != "" && r.Port != "443" {
			name += ":" + r.Port
		}
		got := strings.Index(gradeOrder, r.Grade)
		switch {
		case r.Grade == "" || got < 0:
			out = append(out, fmt.Sprintf("%s could not be measured, which fails --fail-below %s", name, floor))
		case got > want:
			out = append(out, fmt.Sprintf("%s is graded %s, below %s", name, r.Grade, floor))
		}
	}
	return out
}
