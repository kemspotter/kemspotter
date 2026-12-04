package scan

import (
	"fmt"
)

// GroupRow describes one key exchange group for the page: its name, the
// number it has on the wire, what kind it is and what to make of it.
type GroupRow struct {
	Name string `json:"name"`
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Risk string `json:"risk"`
	Note string `json:"note"`
}

// DescribeGroups looks up the groups a scan found, in the order the scan gave them.
func DescribeGroups(names []string) []GroupRow {
	var out []GroupRow
	for _, name := range names {
		for _, g := range Groups {
			if g.Name == name {
				out = append(out, GroupRow{Name: g.Name, ID: fmt.Sprintf("0x%04X", g.ID), Kind: g.Kind, Risk: g.Risk, Note: g.Why})
				break
			}
		}
	}
	return out
}

// A survey only needs to know whether any post-quantum group is on offer, so
// it probes the hybrids and skips the classical enumeration a single scan
// does. The first three are the standardised groups; a verdict rests on those.
var surveyGroups = []Group{
	Groups[0], // X25519MLKEM768
	Groups[1], // SecP256r1MLKEM768
	Groups[2], // SecP384r1MLKEM1024
	Groups[3], // X25519Kyber768Draft00
}
