package cli

import (
	"fmt"
	"slices"
	"strings"

	"github.com/kemspotter/kemspotter/internal/scan"
	"github.com/kemspotter/kemspotter/internal/term"
)

func printReport(a scan.Assessment, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + term.Reset
	}
	riskColor := map[string]string{
		scan.RiskCritical: term.Red, scan.RiskFlagged: term.Amber, scan.RiskInterim: term.Blue, scan.RiskGood: term.Green,
	}

	fmt.Printf("\n%s  %s\n", c(term.Bold, a.Host+":"+a.Port), c(riskColor[gradeRisk(a.Grade)], "grade "+a.Grade))
	fmt.Printf("%s\n", c(term.Dim, strings.Repeat("-", 64)))

	if t := a.Attribution.Terminator; t != "" && t != "unidentified" {
		line := "  terminator: " + t
		// "Cloudflare over nginx": only when an edge sits in front of the
		// software. A self-hosted server is already named by its software.
		if a.Attribution.Edge != "" && a.Attribution.Software != "" && a.Attribution.Software != t {
			line += " over " + a.Attribution.Software
		}
		fmt.Printf("%s %s\n", line, c(term.Dim, "("+a.Attribution.Confidence+" confidence: "+
			strings.Join(a.Attribution.Evidence, "; ")+")"))
	}

	if a.Addresses > 1 {
		fmt.Printf("  addresses: %d of the %d that answered for this name offer a hybrid group\n",
			a.AddressesPQ, a.Addresses)
	}

	if a.ExposureYears > 0 {
		fmt.Printf("  %s %s\n",
			c(term.Red, "harvest exposure:"),
			fmt.Sprintf("%.0f years of traffic recorded from now on stays decryptable", a.ExposureYears))
	} else if a.PQKeyExchange {
		fmt.Printf("  %s traffic recorded today is not retroactively decryptable\n", c(term.Green, "harvest exposure: none."))
	}

	if a.Grade != "?" {
		fmt.Printf("\n  %s\n", c(term.Bold, "key exchange offered"))
		if len(a.Offered) == 0 {
			fmt.Printf("    %s\n", c(term.Dim, "none detected"))
		}
		for _, g := range scan.Groups {
			if !slices.Contains(a.Offered, g.Name) {
				continue
			}
			fmt.Printf("    %s %-22s %s\n",
				c(riskColor[g.Risk], marker(g.Risk)), g.Name, c(term.Dim, g.Why))
		}
	}

	if rc := a.Regional; rc != nil {
		fmt.Printf("\n  %s\n", c(term.Bold, "regional check"))
		switch {
		case rc.Regions == 0:
			fmt.Printf("    %s\n", c(term.Dim, "the resolver returned no address for any region"))
		case !rc.Varies:
			fmt.Printf("    %s\n", term.Wrap(fmt.Sprintf("All %d regions asked are handed the same addresses, so "+
				"this endpoint is anycast or hosted in one place. One network can reach only one "+
				"location of an anycast service: there is nothing regional to compare from here.",
				rc.Regions), 72, "    "))
		default:
			for _, rg := range append(append([]scan.Region{}, scan.SubnetRegions...), scan.ResolverRegions...) {
				out, ok := rc.ByRegion[rg.Code]
				if !ok {
					continue
				}
				mark, col, text := "?", term.Dim, "no definitive answer"
				switch out {
				case scan.EdgePQ:
					mark, col, text = "+", term.Green, "hybrid group offered"
				case scan.EdgeNoPQ:
					mark, col, text = "X", term.Red, "no hybrid group"
				}
				fmt.Printf("    %s %-36s %s\n", c(col, mark), rg.Name, c(term.Dim, text))
			}
			fmt.Printf("    %s\n", c(term.Dim, fmt.Sprintf("%d distinct addresses probed across %d regions",
				rc.Edges, rc.Regions)))
		}
		if len(rc.Providers) > 1 {
			fmt.Printf("    %s served by different providers by region: %s\n",
				c(term.Amber, "!"), strings.Join(rc.Providers, ", "))
		}
	}

	if len(a.Chain) > 0 {
		fmt.Printf("\n  %s\n", c(term.Bold, "certificate chain"))
		for _, crt := range a.Chain {
			name := crt.Subject
			if name == "" {
				name = "(no CN)"
			}
			fmt.Printf("    %s %-12s %-18s %-22s %s\n",
				c(riskColor[crt.Risk], marker(crt.Risk)), crt.Role, crt.KeyType, crt.SigAlg, c(term.Dim, term.Truncate(name, 28)))
		}
	}

	// The same list the web page shows under a result: what an A asks for,
	// what this server has of it, and what to do about the rest.
	if list := scan.Needs(a); len(list) > 0 {
		fmt.Printf("\n  %s\n", c(term.Bold, "what grade A takes"))
		for _, n := range list {
			mark, col := "+", term.Green
			if !n.Met {
				mark, col = "X", term.Red
			}
			fmt.Printf("    %s %s %s\n", c(col, mark), n.Name+":", c(term.Dim, term.Wrap(n.Says, 72, "      ")))
			if n.Do != "" {
				fmt.Printf("      %s %s\n", c(term.Green, "to do:"), term.Wrap(n.Do, 72, "      "))
			}
		}
	}

	fmt.Printf("\n  %s\n", c(term.Bold, "findings"))
	for _, f := range a.Findings {
		fmt.Printf("    %s %s\n", c(riskColor[f.Risk], marker(f.Risk)), c(term.Bold, f.Title))
		fmt.Printf("      %s\n", term.Wrap(f.Detail, 72, "      "))
		if f.Fix != "" {
			fmt.Printf("      %s %s\n", c(term.Green, "fix:"), term.Wrap(f.Fix, 72, "      "))
		}
	}
	fmt.Println()
}

func gradeRisk(g string) string {
	switch g {
	case "A":
		return scan.RiskGood
	case "B", "?":
		return scan.RiskInterim
	case "C", "D":
		return scan.RiskFlagged
	default:
		return scan.RiskCritical
	}
}

func marker(risk string) string {
	switch risk {
	case scan.RiskGood:
		return "+"
	case scan.RiskInterim:
		return "~"
	case scan.RiskFlagged:
		return "!"
	default:
		return "X"
	}
}
