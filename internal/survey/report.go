package survey

import (
	"fmt"
	"math"
	"net/url"
	"sort"
	"strings"

	"github.com/kemspotter/kemspotter/internal/scan"
	"github.com/kemspotter/kemspotter/internal/term"
)

// pickSample prefers the probability sample, because only that one generalises
// beyond the endpoints actually visited.
func pickSample(r Report) *SampleReport {
	if r.Ranked != nil {
		return r.Ranked
	}
	return r.Curated
}

func bar(pct float64, width int) string {
	n := int(pct/100*float64(width) + 0.5)
	if n > width {
		n = width
	}
	return strings.Repeat("█", n) + strings.Repeat(" ", width-n)
}

func pctColor(pct float64) string {
	switch {
	case pct >= 75:
		return term.Green
	case pct >= 40:
		return term.Amber
	case pct >= 15:
		return term.Blue
	default:
		return term.Red
	}
}

func PrintSurveyReport(r Report, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return code + s + term.Reset
	}

	fmt.Printf("\n%s\n", c(term.Bold, "Post-quantum key exchange adoption — "+r.GeneratedAt))
	fmt.Printf("%s\n", c(term.Dim, strings.Repeat("=", 70)))

	if p := r.Population; p != nil {
		fmt.Printf("\n  %s\n", c(term.Bold, "population estimate (stratified random sample)"))
		fmt.Printf("    %s of reachable endpoints in the top 1M offer a post-quantum group\n",
			c(term.Bold, fmt.Sprintf("%.1f%%  (95%% CI %.1f–%.1f)", p.Pct, p.CILo, p.CIHi)))
		fmt.Printf("    %s\n\n", c(term.Dim, fmt.Sprintf("n=%d drawn, %d reachable, source %s, seed %d",
			p.Sampled, p.Reachable, p.Source, p.Seed)))
		for _, s := range p.Strata {
			if s.Reachable == 0 {
				fmt.Printf("    %-10s %s   %s\n", s.Name,
					strings.Repeat(" ", 16), c(term.Dim, "no reachable endpoints"))
				continue
			}
			fmt.Printf("    %-10s %s %s  %s\n",
				s.Name, c(pctColor(s.Pct), bar(s.Pct, 16)),
				fmt.Sprintf("%5.1f%%", s.Pct),
				c(term.Dim, fmt.Sprintf("CI %.0f–%.0f · n=%d · %.0f%% reachable",
					s.CILo, s.CIHi, s.Reachable, s.ReachPct)))
		}
	}

	if cu := r.Curated; cu != nil {
		fmt.Printf("\n  %s\n", c(term.Bold, "curated sample (purposive, sector-tagged)"))
		fmt.Printf("    %s of %d reachable endpoints\n",
			c(term.Bold, fmt.Sprintf("%.0f%% (%d)  CI %.0f–%.0f", cu.PQPct, cu.PQ, cu.CILo, cu.CIHi)), cu.Reachable)
		fmt.Printf("    %s are accruing retroactively decryptable traffic\n",
			c(term.Red, fmt.Sprintf("%d", cu.Exposed)))
		if cu.NoTLS13 > 0 {
			fmt.Printf("    %d cannot migrate at all, lacking TLS 1.3\n", cu.NoTLS13)
		}
		section(c, "by sector", cu.BySector)
	}

	// The terminator breakdown is drawn from the probability sample where one
	// exists, because only that sample generalises.
	src := pickSample(r)
	label := "by TLS terminator (random sample)"
	if r.Ranked == nil {
		label = "by TLS terminator (curated sample)"
	}
	if src != nil {
		if len(src.ByClass) > 0 {
			names := map[string]string{
				"cdn":       "CDN sets the default",
				"appliance": "operator configures an LB",
				"software":  "operator runs the server",
			}
			var ordered []Bucket
			for _, k := range []string{"cdn", "appliance", "software"} {
				if bk := src.classBucket(k); bk != nil {
					bk.Name = names[k]
					ordered = append(ordered, *bk)
				}
			}
			section(c, "who decides the configuration", ordered)
		}
		section(c, label, src.ByTerminator)
		fmt.Printf("\n  %s\n", c(term.Bold, "attribution quality"))
		fmt.Printf("    %d of %d reachable terminators identified at high confidence\n",
			src.HighConfidence, src.Reachable)
		fmt.Printf("    %d unidentified (%.0f%%)\n", src.Unidentified,
			100*float64(src.Unidentified)/float64(max(1, src.Reachable)))
		fmt.Printf("    %d targets redirected to another host; %d had an apex without TLS 1.3 "+
			"while the canonical host had it\n", src.Redirected, src.ApexWorse)
		if src.Downgrades > 0 {
			fmt.Printf("    %s %d redirected to plaintext http:// on the way\n",
				c(term.Red, "!"), src.Downgrades)
		}
	}

	all := r.combined()
	if t := tallyBasis(r); t.Stated() {
		fmt.Printf("\n  %s\n", c(term.Bold, "what the negatives rest on"))
		fmt.Printf("    %d refused every hybrid group and accepted the control\n", t.Refused)
		fmt.Printf("    %d negotiate nothing newer than TLS 1.2\n", t.TLS12)
		fmt.Printf("    %d said nothing to the bare probe, and took the classical share from a browser's hello\n", t.PassedOver)
		if t.Unmeasured > 0 {
			fmt.Printf("    %s\n", c(term.Dim, fmt.Sprintf("%d more speak TLS 1.3 but would not answer the probe; "+
				"counted as not measured", t.Unmeasured)))
		}
	}
	if src != nil && src.Reachable > 0 {
		hybrid, classical, unanswered := tallyChoice(src.Rows)
		fmt.Printf("\n  %s\n", c(term.Bold, "how far a verdict reaches ("+strings.TrimPrefix(label, "by TLS terminator (")))
		fmt.Printf("    %d of the %d that accept a hybrid group also choose it from a browser's hello\n",
			hybrid, hybrid+classical+unanswered)
		if classical > 0 {
			fmt.Printf("    %s %d accept it and choose a classical group instead\n", c(term.Amber, "!"), classical)
		}
		fmt.Printf("    %d names answered from more than one address; at %d the addresses disagree\n",
			src.MultiAddress, src.Mixed)
		fmt.Printf("    %d send browsers on to a different site, %d of them without a hybrid group\n",
			src.OffSite, src.OffSiteNoPQ)
	}
	if v := r.Validation; v != nil {
		fmt.Printf("\n  %s\n", c(term.Bold, "checked against a browser"))
		for _, vs := range []struct {
			name string
			got  *ValidationSample
		}{{"curated", v.Curated}, {"random", v.Ranked}} {
			if vs.got != nil {
				fmt.Printf("    %-8s %d of the %d hosts that answered %s agreed with the probe\n",
					vs.name, vs.got.Agree, vs.got.Answered, v.Browser)
			}
		}
	}
	if g := capabilityGap(all); g.Missing > 0 {
		fmt.Printf("\n  %s\n", c(term.Bold, "managed edges without post-quantum"))
		fmt.Printf("    %d of %d endpoints behind a managed edge offer no hybrid group\n", g.Missing, g.Managed)
		if n := g.ByCause[causeCeiling]; n > 0 {
			fmt.Printf("    %s %d are one setting away: TLS capped below 1.3 on a capable edge\n", c(term.Amber, "!"), n)
		}
		if n := g.ByCause[causeException]; n > 0 {
			fmt.Printf("    %s %d have TLS 1.3 on a capable edge and still no hybrid group\n", c(term.Amber, "!"), n)
		}
		if n := g.ByCause[causeProvider]; n > 0 {
			fmt.Printf("    %s %d are waiting on a provider that offers it to almost nobody\n", c(term.Red, "X"), n)
		}
	}
	if r.Vantage != nil {
		if s := summarizeRegional(all); s.Checked > 0 {
			fmt.Printf("\n  %s\n", c(term.Bold, "regional check"))
			fmt.Printf("    %d endpoints checked across %d regions; %d are handed different addresses by region\n",
				s.Checked, len(r.Vantage.Regions), s.Varies)
			if d := s.EdgesAgree + s.EdgesDiffer; d > 0 {
				fmt.Printf("    %s of regional edges matched the original measurement (%d of %d)\n",
					c(term.Bold, fmt.Sprintf("%.1f%%", 100*float64(s.EdgesAgree)/float64(d))), s.EdgesAgree, d)
			}
			if len(s.Differ) > 0 {
				fmt.Printf("    %s %d endpoints answer differently in different regions\n", c(term.Amber, "!"), len(s.Differ))
			}
			fmt.Printf("    %s\n", c(term.Dim, fmt.Sprintf("%d are handed the same addresses everywhere (anycast or "+
				"single-homed); one network cannot test those", s.SameAnswer)))
		}
	}
	fmt.Println()
}

func section(c func(string, string) string, title string, bs []Bucket) {
	if len(bs) == 0 {
		return
	}
	fmt.Printf("\n  %s\n", c(term.Bold, title))
	for _, b := range bs {
		fmt.Printf("    %-26s %s %s  %s\n",
			term.Truncate(b.Name, 26), c(pctColor(b.Pct), bar(b.Pct, 16)),
			fmt.Sprintf("%5.1f%%", b.Pct),
			c(term.Dim, fmt.Sprintf("CI %.0f–%.0f · n=%d", b.CILo, b.CIHi, b.Total)))
	}
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ---- markdown ----

func MarkdownReport(r Report) string {
	var b strings.Builder

	fmt.Fprintf(&b, "# Post-quantum key exchange adoption — %s\n\n", r.GeneratedAt)

	if p := r.Population; p != nil {
		fmt.Fprintf(&b, "**An estimated %.1f%% of reachable endpoints in the top 1M offer a "+
			"post-quantum key exchange group (95%% CI %.1f–%.1f).**\n\n", p.Pct, p.CILo, p.CIHi)
	} else if cu := r.Curated; cu != nil {
		fmt.Fprintf(&b, "**%.0f%% of %d reachable endpoints offer a post-quantum key exchange "+
			"group.**\n\n", cu.PQPct, cu.Reachable)
	}

	if r.NamesHidden {
		b.WriteString("Site names are not shown, to protect the sites that were measured. Each " +
			"site has a number in their place, such as `site-0001`, and the same number in the " +
			"data published with this report. What a server offers can be seen by anyone who " +
			"connects to it, and a list of names would still single sites out over something each " +
			"of them can fix.\n\n")
	}

	// Who decides the configuration is the finding, so it leads.
	if src := pickSample(r); src != nil && src.classBucket("cdn") != nil {
		cdn := src.classBucket("cdn")
		fmt.Fprintf(&b, "## The divide is over who decides the configuration\n\n"+
			"| Terminator is | Post-quantum | 95%% CI | Endpoints |\n|---|---|---|---|\n")
		labels := []struct{ key, desc string }{
			{"cdn", "A CDN that sets the default"},
			{"appliance", "A load balancer or proxy the operator configures"},
			{"software", "A server the operator runs"},
		}
		for _, l := range labels {
			if bk := src.classBucket(l.key); bk != nil {
				fmt.Fprintf(&b, "| %s | **%.1f%%** | %.1f–%.1f | %d |\n",
					l.desc, bk.Pct, bk.CILo, bk.CIHi, bk.Total)
			}
		}
		b.WriteString("\n")

		own := src.classBucket("software")
		if own != nil {
			fmt.Fprintf(&b, "A factor of %.1f between the two ends. This is the result that "+
				"matters, and it is not a statement about security maturity: almost nobody in "+
				"either group made a decision about post-quantum cryptography. One group is "+
				"covered because their CDN changed a default on their behalf; the other is "+
				"exposed because nobody changed anything. Adoption so far has been delivered "+
				"*to* operators rather than undertaken *by* them.\n\n",
				cdn.Pct/math.Max(own.Pct, 0.01))
			b.WriteString("The middle row is the one worth dwelling on. A load balancer or WAF " +
				"is managed infrastructure, so it is easy to assume it is somebody else's " +
				"problem — but its TLS policy is the customer's to set, and these sit far closer " +
				"to the self-hosted figure than to the CDN one. Being on managed infrastructure " +
				"is not the same as being migrated by it.\n\n")
		}
		if r.Population != nil && len(r.Population.Strata) > 1 {
			first := r.Population.Strata[0]
			last := r.Population.Strata[len(r.Population.Strata)-1]
			fmt.Fprintf(&b, "The same reading explains why rank barely matters. Adoption runs "+
				"%.0f%% in the %s band and %.0f%% in the %s band — a spread of %.0f points across "+
				"three orders of magnitude of traffic. A small site on a CDN's free tier is about "+
				"as protected as one of the largest sites on the internet, and a self-hosted server "+
				"is exposed at either end.\n\n",
				first.Pct, first.Name, last.Pct, last.Name, math.Abs(first.Pct-last.Pct))
		}
	}

	b.WriteString("## Why this matters\n\nConfidentiality is retroactive. Traffic recorded today " +
		"from an endpoint without a post-quantum group can be decrypted whenever a sufficient " +
		"quantum computer arrives, and upgrading afterwards does not protect copies already taken. " +
		"The 2 December 2026 NSA/CISA/ONCD advisory names this as its reason for urgency: " +
		"*\"Adversaries are already collecting encrypted information to decrypt once the " +
		"capabilities become available.\"*\n\nAuthentication is different. A forged signature has " +
		"to be used live, so weak certificate algorithms are urgent rather than retroactive — but " +
		"they are also the slower half of the migration, needing reissued certificates and a trust " +
		"anchor that is itself no longer vulnerable.\n\n")

	b.WriteString("## Method\n\nSupported groups are enumerated by sending one TLS 1.3 ClientHello " +
		"per candidate group with an empty `key_share`, so a server that supports the group must " +
		"answer with a HelloRetryRequest naming it. That probe carries no key share at all, so " +
		"there is nothing it could decrypt. It does not use the local TLS library, which matters because ML-KEM " +
		"needs OpenSSL 3.5+ or Go 1.24+ and a scanner limited to what its own stack supports " +
		"would be useless for this job.\n\n" +
		"A few choices do most of the work in making the numbers trustworthy:\n\n" +
		"1. **Redirects are followed before measuring.** Measuring a bare apex understates " +
		"readiness badly. ")
	if names, more := apexExamples(r, 8); len(names) > 0 && r.NamesHidden {
		fmt.Fprintf(&b, "In this run %d sites answered nothing newer than TLS 1.2 at the apex "+
			"while the host they redirect to negotiates TLS 1.3. ", len(names)+more)
	} else if len(names) > 0 {
		others := ""
		if more > 0 {
			others = fmt.Sprintf(", and %d more", more)
		}
		fmt.Fprintf(&b, "In this run %s%s answered nothing newer than TLS 1.2 at the apex while the "+
			"host they redirect to negotiates TLS 1.3. ", codeList(names), others)
	}
	b.WriteString("An earlier version of this survey judged a government site by its " +
		"redirector and reported it as unable to migrate, which was wrong. ")
	if r.NamesHidden {
		b.WriteString("Nor is the target always `www`. Each hop is recorded by the scan, and " +
			"left out of what is published because a hop is a name.\n\n")
	} else {
		if from, to := notWWW(r); from != "" {
			fmt.Fprintf(&b, "Nor is the target always `www`: `%s` redirects to `%s`. ", from, to)
		}
		b.WriteString("Each hop is recorded.\n\n")
	}
	b.WriteString("" +
		"   A redirect that leaves the site is not followed. A browser would go on, but the " +
		"destination may be another organisation's host, and for some sites it depends on the " +
		"country the request comes from: following it would attribute one operator's cryptography " +
		"to another and write where the survey was run from into its own data. The host that was " +
		"asked for is measured instead.")
	if src := pickSample(r); src != nil && src.OffSite > 0 {
		which := "random"
		if r.Ranked == nil {
			which = "curated"
		}
		fmt.Fprintf(&b, " %d of the %d endpoints measured in the %s sample answer that way, %d of "+
			"them without a hybrid group.", src.OffSite, src.Reachable, which, src.OffSiteNoPQ)
	}
	b.WriteString("\n" +
		"2. **A negative has to be earned.** \"No hybrid group\" says something about a server " +
		"only if the probe works on that server and the server answered it. ")
	if t := tallyBasis(r); t.Stated() {
		fmt.Fprintf(&b, "So each endpoint recorded without one is recorded on one of three grounds, "+
			"and the ground is stored with the row as `pq_basis`. Of the %d here:\n\n"+
			"   - **%d refused.** Every hybrid group was turned down with an answer of its own, and "+
			"the identical probe for a classical group was accepted. That second probe is the "+
			"control: it shows the method works on that server.\n"+
			"   - **%d negotiate nothing newer than TLS 1.2** in an ordinary handshake, made twice. "+
			"They cannot carry a hybrid group at all.\n"+
			"   - **%d said nothing, and then chose.** They gave no answer whatever to a hello "+
			"offering only a hybrid group, five times, while accepting the control both before and "+
			"after. Some TLS stacks drop a hello whose only group they do not recognise instead of "+
			"refusing it. Sent a browser's hello, which carries a classical key share next to the "+
			"hybrid one, each of them answered and took the classical share.\n\n",
			t.Negatives, t.Refused, t.TLS12, t.PassedOver)
		switch {
		case t.Unmeasured == 1:
			b.WriteString("   One further endpoint completes a TLS 1.3 handshake and still told " +
				"the probe nothing that can be read: it would not answer even for the classical " +
				"groups every server has, or answered neither the bare probe nor a browser's hello. " +
				"Nothing was learned about its key exchange, so it is counted as not measured and " +
				"is in no percentage here.\n\n")
		case t.Unmeasured > 1:
			fmt.Fprintf(&b, "   A further %d endpoints complete a TLS 1.3 handshake and still told "+
				"the probe nothing that can be read: they would not answer it even for the "+
				"classical groups every server has, or answered neither the bare probe nor a "+
				"browser's hello. Nothing was learned about their key exchange, so they are counted "+
				"as not measured and are in no percentage here.\n\n", t.Unmeasured)
		}
		b.WriteString("   An earlier version of this survey recorded a negative whenever no hybrid " +
			"probe succeeded, and took one refusal as an answer for every group. Lost connections " +
			"became findings: about a dozen endpoints that do offer a hybrid group, two national " +
			"government sites among them, were published as not offering one.\n")
	} else {
		b.WriteString("The rows in this file were collected before the ground for each negative " +
			"was recorded, so they should be read with more caution than a current run: a probe " +
			"that was lost in transit is counted in them as a refusal.\n")
	}
	b.WriteString("3. **A positive has to hold for a browser.** The probe shows that a server will " +
		"accept a hybrid group when nothing else is on offer. A browser offers a classical key " +
		"share beside the hybrid one, and a server is free to take that instead. So every endpoint " +
		"that accepted a hybrid group was also sent a browser's hello: X25519MLKEM768 and x25519 " +
		"both offered, the hybrid first, with a key share for each. Neither share can be used. " +
		"The ML-KEM half is a well-formed key that no private key stands behind, and the x25519 " +
		"half is a real public value whose private half is discarded as it is made, so the " +
		"handshake cannot be completed and nothing is decrypted. The x25519 value has to be a " +
		"real one. An earlier run sent random bytes in its place, some TLS stacks check that the " +
		"value is a point on the curve, and fifteen endpoints that do offer the hybrid group " +
		"refused that hello with an alert.")
	if hybrid, classical, unanswered := tallyChoice(r.combined()); hybrid+classical+unanswered > 0 {
		fmt.Fprintf(&b, " Of the %d endpoints that accepted a hybrid group, %d took the hybrid "+
			"share, %d took the classical one and %d gave that hello no answer.",
			hybrid+classical+unanswered, hybrid, classical, unanswered)
	}
	b.WriteString("\n" +
		"4. **A verdict is about an address, and a name can have several.** Each host is pinned " +
		"to one address, and everything above is said about that one. A browser sent to the same " +
		"name may be given another. So every other address in the resolver's answer, up to " +
		fmt.Sprint(scan.MaxAddresses-1) + " of them, was sent one browser's hello.")
	if multi, mixed := tallyAddresses(r.combined()); multi > 0 {
		fmt.Fprintf(&b, " %d names answered from more than one address, and at %d of them the "+
			"addresses disagree: some offer the hybrid group and some do not.", multi, mixed)
		if mixed > 0 {
			b.WriteString(" Those are listed further down.")
		}
	}
	b.WriteString(" The figures in this report count each name by the address that was measured.\n" +
		"5. **A target that fails is tried again**, with only a few others in flight. A " +
		"survey run at speed from an ordinary connection drops some handshakes, and a dropped " +
		"handshake is not an unreachable site.")
	if st := r.SecondAttempt; st != nil {
		fmt.Fprintf(&b, " In this run %d targets failed in the main pass and %d of them answered "+
			"on the second attempt.", st.Tried, st.Answered)
	}
	b.WriteString("\n" +
		"6. **Terminators are attributed from ranked evidence**, not from one header. DNS " +
		"delegation and load-balancer cookies cannot be stripped the way `Server` can; every " +
		"attribution carries the evidence that produced it and a confidence level.\n")
	switch {
	case r.Resolution == "":
		b.WriteString("\n")
	case r.Resolution == (scan.SystemResolver{}).Label():
		b.WriteString("7. **Names were resolved by the resolver of the machine the survey ran on**, " +
			"and each host was pinned to the address it resolved to. That resolver can answer for " +
			"a name itself, so each row records whether the server presented a certificate " +
			"covering its name. A survey meant for publication should be run with `--dns public`.\n\n")
	default:
		fmt.Fprintf(&b, "7. **Names are resolved by a public resolver, and each host is pinned to "+
			"one address.** The resolver an access network hands out answers for some names "+
			"itself. An earlier run of this survey asked it, was pointed at the provider's notice "+
			"page in place of two sites, and reported one of them, a large exchange that offers a "+
			"hybrid group, as unable to migrate at all. Addresses now come from `%s` over HTTPS, "+
			"every connection made for a host goes to the address it was resolved to, and each "+
			"row records whether the server presented a certificate covering its name.\n\n",
			r.Resolution)
	}
	b.WriteString("Further checks address what a single pass cannot: whether the result depends " +
		"on where the survey was run from, whether an endpoint behind a capable edge is actually " +
		"using the capability")
	if r.Validation != nil {
		b.WriteString(", and whether a real browser sees what the probe saw")
	}
	b.WriteString(". Each has its own section below.\n\n")

	if p := r.Population; p != nil {
		fmt.Fprintf(&b, "## Population estimate\n\nDrawn from %s with seed %d: %d domains per rank "+
			"band, sampled without replacement. Bands are weighted by their true size for the "+
			"overall figure, so the long tail is not over-represented by the equal allocation that "+
			"gives the small bands their precision.\n\n", p.Source, p.Seed, perBand(p))
		b.WriteString("Adoption is measured among **reachable** endpoints. Non-response is not " +
			"random here — a parked domain deep in the tail differs systematically from a live " +
			"one — so the reachable share is reported per band and the estimate claims only to " +
			"describe reachable endpoints, not all registered domains.\n\n")

		// A seed is worthless without the list it indexes into. Tranco keeps
		// every list permanently addressable by id, which is the reason for
		// preferring it to a list that is only ever "today's".
		if id := trancoID(p.Source); id != "" && r.NamesHidden {
			curated := ""
			if r.Curated != nil {
				curated = " The hand-picked list is a list of names and is not published, so " +
					"that sample cannot be drawn again by anyone else."
			}
			fmt.Fprintf(&b, "### Reproducing this\n\nThe source list is permanently addressable, "+
				"so the random draw can be repeated exactly:\n\n```sh\n"+
				"curl -o tranco.csv https://tranco-list.eu/download/%s/1000000\n"+
				"kemspotter --sample tranco.csv --regional --per-band %d --seed %d \\\n"+
				"       --markdown report.md --json-out rows.json\n"+
				"```\n\n%s Every row behind every number here is in `survey.json` with its "+
				"name hidden, including the per-region outcomes, so the analysis can be "+
				"re-checked without rescanning anyone:\n\n```sh\n"+
				"kemspotter --from-json survey.json --markdown report.md\n```\n\n",
				id, perBand(p), p.Seed, strings.TrimSpace(curated))
		} else if id != "" {
			fmt.Fprintf(&b, "### Reproducing this\n\nThe source list is permanently addressable, "+
				"so the draw can be repeated exactly:\n\n```sh\n"+
				"curl -o tranco.csv https://tranco-list.eu/download/%s/1000000\n"+
				"kemspotter --survey targets.csv --sample tranco.csv \\\n"+
				"       --regional --per-band %d --seed %d \\\n"+
				"       --markdown PQC-ADOPTION.md --json-out survey.json\n"+
				"```\n\nEvery row behind every number here is in `survey.json`, including the "+
				"signals each terminator attribution was computed from, the redirect chain for each "+
				"host and the per-region outcomes, so the analysis can be re-checked without "+
				"rescanning anyone:\n\n```sh\n"+
				"kemspotter --from-json survey.json --markdown PQC-ADOPTION.md\n```\n\n",
				id, perBand(p), p.Seed)
		}
		b.WriteString("| Rank band | Population | Post-quantum | 95% CI | Sampled | Reachable |\n")
		b.WriteString("|---|---|---|---|---|---|\n")
		for _, s := range p.Strata {
			if s.Reachable == 0 {
				fmt.Fprintf(&b, "| %s | %d | — | — | %d | 0 |\n", s.Name, s.Size, s.Sampled)
				continue
			}
			fmt.Fprintf(&b, "| %s | %d | %.1f%% | %.1f–%.1f | %d | %d (%.0f%%) |\n",
				s.Name, s.Size, s.Pct, s.CILo, s.CIHi, s.Sampled, s.Reachable, s.ReachPct)
		}
		fmt.Fprintf(&b, "| **weighted total** | %d | **%.1f%%** | **%.1f–%.1f** | %d | %d |\n\n",
			1_000_000, p.Pct, p.CILo, p.CIHi, p.Sampled, p.Reachable)

		if r.Ranked != nil {
			if line := nonResponse(r.Ranked.Rows); line != "" {
				fmt.Fprintf(&b, "The %d that were not measured: %s.\n\n", p.Sampled-p.Reachable, line)
			}
		}

		// How much rides on counting servers that answer for a name without
		// holding a certificate for it.
		if r.Ranked != nil {
			if n, alt := withoutUnnamed(r.Ranked.Rows, p); n > 0 {
				fmt.Fprintf(&b, "%d of the %d reachable endpoints presented a certificate that "+
					"does not cover their own name. Those are parked domains and default virtual "+
					"hosts for the most part: something answers on port 443, but not a site a "+
					"browser would load without a warning. They are counted above, because the "+
					"question is what the server at that name negotiates. Leaving them out gives "+
					"%.1f%% (95%% CI %.1f–%.1f), so the estimate does not depend on the choice.\n\n",
					n, p.Reachable, alt.Pct, alt.CILo, alt.CIHi)
			}
			if n, alt := chosenOnly(r.Ranked.Rows, p); n > 0 {
				fmt.Fprintf(&b, "%d of the endpoints counted above accept a hybrid group and still "+
					"took the classical key share from a browser's hello. A visitor to those gets no "+
					"post-quantum protection today. Counting an endpoint only when it takes the hybrid "+
					"share gives %.1f%% (95%% CI %.1f–%.1f).\n\n", n, alt.Pct, alt.CILo, alt.CIHi)
			}
			if multi, mixed := tallyAddresses(reachable(r.Ranked.Rows)); mixed > 0 {
				every, some := byAddress(r.Ranked.Rows, p)
				fmt.Fprintf(&b, "%d of the reachable endpoints answered from more than one address, "+
					"and at %d of those the addresses disagree. The estimate counts each name by the "+
					"address measured. Counting such a name only when every address offers a hybrid "+
					"group gives %.1f%%, and counting it when any address does gives ",
					multi, mixed, every.Pct)
				if fmt.Sprintf("%.1f", every.Pct) == fmt.Sprintf("%.1f", some.Pct) {
					b.WriteString("the same figure to one decimal place.\n\n")
				} else {
					fmt.Fprintf(&b, "%.1f%%.\n\n", some.Pct)
				}
			}
		}
	}

	if cu := r.Curated; cu != nil {
		fmt.Fprintf(&b, "## By sector\n\nFrom the curated sample: %d endpoints chosen to make "+
			"sector comparison possible. This is a purposive sample, deliberately weighted towards "+
			"large and consequential organisations, so it supports comparison between sectors but "+
			"not a claim about the web as a whole.\n\n", cu.Total)
		b.WriteString("| Sector | Post-quantum | 95% CI | Endpoints |\n|---|---|---|---|\n")
		for _, x := range cu.BySector {
			fmt.Fprintf(&b, "| %s | %.0f%% | %.0f–%.0f | %d |\n", x.Name, x.Pct, x.CILo, x.CIHi, x.Total)
		}
		b.WriteString("\n")
	}

	src, srcLabel := r.Ranked, "random sample"
	if src == nil {
		src, srcLabel = r.Curated, "curated sample"
	}
	if src != nil {
		fmt.Fprintf(&b, "## What answered, and who has to act\n\nFrom the %s. Post-quantum "+
			"readiness is overwhelmingly a property of whatever terminates TLS: an edge that "+
			"enables a hybrid group covers every site behind it at once, while a self-hosted "+
			"server has to be upgraded by hand. The table at the top compares those kinds. This "+
			"report gives no rates by named provider or product.\n\n", srcLabel)
		b.WriteString(whoHasToAct)
		fmt.Fprintf(&b, "Terminator identified at high confidence for %d of %d reachable "+
			"endpoints; %d (%.0f%%) could not be identified at all.\n\n",
			src.HighConfidence, src.Reachable, src.Unidentified,
			100*float64(src.Unidentified)/float64(max(1, src.Reachable)))
	}

	writeCapabilityGap(&b, r)

	// Endpoints that cannot migrate at all, from whichever samples ran.
	answeredBy := r.answeredBy()
	var blocked []scan.SurveyRow
	seen := map[string]bool{}
	for _, set := range []*SampleReport{r.Curated, r.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			if row.Error == "" && !row.TLS13 && !seen[row.Domain] {
				seen[row.Domain] = true
				blocked = append(blocked, row)
			}
		}
	}
	if len(blocked) > 0 {
		sort.Slice(blocked, func(i, j int) bool {
			if blocked[i].Sector != blocked[j].Sector {
				return blocked[i].Sector > blocked[j].Sector
			}
			return blocked[i].Domain < blocked[j].Domain
		})
		fmt.Fprintf(&b, "## %d endpoints cannot migrate at all\n\n", len(blocked))
		b.WriteString("Both samples combined, deduplicated. " +
			"Hybrid key exchange is a TLS 1.3 feature. These endpoints negotiate no " +
			"higher than TLS 1.2 on the canonical host a browser reaches, so post-quantum " +
			"cryptography is not a configuration change away — it needs a protocol upgrade first. " +
			"US federal systems face a key-establishment deadline of 31 December 2030.\n\n" +
			"These are measured after redirect resolution, so a legacy apex in front of a modern " +
			"site does not appear here. The Terminator column shows where the setting lives, and " +
			"the protocol version is the operator's to raise (see *Who has to act* above).\n\n")
		b.WriteString("| Endpoint | Measured host | Sector | Terminator | Confidence |\n|---|---|---|---|---|\n")
		for _, row := range blocked {
			sec := row.Sector
			switch {
			case sec != "":
			case row.Rank > 0:
				sec = fmt.Sprintf("rank %d", row.Rank)
			default:
				sec = "rank " + row.Stratum
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n",
				row.Domain, r.elsewhere(row.Domain, row.Measured), sec, answeredBy(row.Terminator), row.Confidence)
		}
		b.WriteString("\n")
	}

	// Redirectors that are weaker than the site behind them.
	var weakApex []scan.SurveyRow
	seenApex := map[string]bool{}
	for _, set := range []*SampleReport{r.Curated, r.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			// Deduplicated: a domain drawn into both samples must not be
			// counted twice in a heading that states a total.
			if row.Redirected && row.ApexMeasured && !row.ApexTLS13 && row.TLS13 && !seenApex[row.Domain] {
				seenApex[row.Domain] = true
				weakApex = append(weakApex, row)
			}
		}
	}
	if len(weakApex) > 0 {
		sort.Slice(weakApex, func(i, j int) bool { return weakApex[i].Domain < weakApex[j].Domain })
		fmt.Fprintf(&b, "## %d apex redirectors are weaker than the site they point to\n\n", len(weakApex))
		b.WriteString("Both samples combined, deduplicated. " +
			"These domains serve a modern canonical host but keep the apex on a legacy " +
			"redirector that cannot do TLS 1.3. Every session still begins with a request to that " +
			"redirector, so the first hop — including the full URL a user typed or followed — is " +
			"protected by weaker cryptography than everything after it. It is also the cheapest " +
			"thing on this page to fix.\n\n")
		b.WriteString("| Apex (no TLS 1.3) | Redirects to | Also downgrades to http |\n|---|---|---|\n")
		for _, row := range weakApex {
			d := "no"
			if row.Downgrade {
				d = "**yes**"
			}
			fmt.Fprintf(&b, "| %s | %s | %s |\n", row.Domain, r.elsewhere(row.Domain, row.Measured), d)
		}
		b.WriteString("\n")
	}

	writeMixed(&b, r)
	writeValidation(&b, r)

	vantageCaveat := writeRegional(&b, r)

	b.WriteString("## Caveats\n\n" +
		"- A hybrid group means recorded traffic stays safe even if the elliptic-curve half " +
		"falls, because the ML-KEM half carries the security independently. That is why it is the " +
		"highest-value single change available.\n" +
		"- This measures **key exchange only**. Certificate chains are still almost universally " +
		"classical.\n" +
		publishedCaveat(r) +
		"- Which hosts belong to one site is decided by a rule of thumb and a short list, not " +
		"the full Public Suffix List. A registry suffix that both miss makes its registrants look " +
		"like one site, and a redirect from one of them to another would be followed. The rule " +
		"covers the second-level labels registries commonly use under a country code" +
		chainCaveat(r) +
		"- A host that sends browsers on to a different site is measured as it stands. For such a " +
		"host the row describes the redirector, which carries the first request of a visit, and " +
		"says nothing about the site the visitor ends up on.\n" +
		"- Rank bands come from a single day's list. Tranco aggregates 30 days across five " +
		"providers, which makes it stable, but rank is still a proxy for importance.\n" +
		"- The unit of analysis is a **TLS endpoint**, not an organisation or a website. A ranked " +
		"domain list contains a great deal of infrastructure — CDN, API and ad-serving hostnames " +
		"— which are legitimate endpoints but are not " +
		"sites anyone visits, and which inherit their operator's configuration wholesale. That " +
		"inflates the apparent adoption of large operators relative to a sample of distinct " +
		"organisations, and it is part of why the sector table above is drawn from the curated " +
		"sample instead.\n" +
		"- One organisation can appear as several endpoints with different answers. The apex and " +
		"canonical host are reported as one row here, but a login host or API subdomain may well " +
		"differ from both.\n" +
		vantageCaveat +
		"- Connections were made over IPv4. An endpoint's IPv6 configuration is not " +
		"necessarily the same.\n" +
		"- Resolving names through a public resolver stops the access network answering in a " +
		"site's place. It does not stop interference on the path: a network that resets " +
		"connections by server name makes those sites unreachable from it, which appears here " +
		"as non-response rather than as a wrong answer.\n" +
		"- The first probe asks what a server is *willing* to negotiate, with a small ClientHello " +
		"and no key share. Endpoints that accepted were then sent a hello of the size a " +
		"post-quantum browser sends, and answered it from this network. A network whose own " +
		"middleboxes mishandle that larger hello is a problem on the client's side of the " +
		"connection, and nothing here measures it.\n" +
		storedCaveat(r))

	return b.String()
}

// publishedCaveat says what is published about a site, which depends on
// whether its name is.
func publishedCaveat(r Report) string {
	if r.NamesHidden {
		return "- **No site is named.** Adoption status can be seen by anyone with " +
			"`openssl s_client` and is not remotely exploitable today, but the names are withheld " +
			"all the same, to protect the sites. Hiding a name is not anonymity: a row still says " +
			"which sector a site is in and who serves it, and for a company that runs its own " +
			"network that can be enough for someone who knows it to recognise it. Exploitable " +
			"misconfiguration is never published per site, named or numbered.\n"
	}
	return "- Adoption status is published per host. It is observable by anyone with " +
		"`openssl s_client`, it is not remotely exploitable today, and the adoption curve is what " +
		"this is meant to move. Exploitable misconfiguration is treated differently and is never " +
		"published per host.\n"
}

// chainCaveat ends the caveat about the site rule. With names shown, the
// redirect chains are in the data for anyone to check the rule against.
func chainCaveat(r Report) string {
	if r.NamesHidden {
		return ".\n"
	}
	return ", and the chain of hosts for every redirected row is in the data to be checked.\n"
}

// storedCaveat says what a row keeps.
func storedCaveat(r Report) string {
	if r.NamesHidden {
		return "- **What is stored about each endpoint is deliberately reduced.** A published " +
			"row has no name, no exact rank, no redirect chain, no address and no error text. It " +
			"keeps the provider that was identified and how sure that is, and leaves out the " +
			"signals the identification was computed from, because for a company that runs its " +
			"own network those signals carry its domain. So the attributions here cannot be " +
			"re-derived from the published rows, and everything else in this report can.\n"
	}
	return "- **What is stored about each endpoint is deliberately reduced.** The published data " +
		"keeps a provider's DNS suffix, the *names* of vendor headers and cookie prefixes, and " +
		"product names — never request ids, full reverse-DNS names, addresses or error text. " +
		"Those describe the network a survey was run from as much as the endpoint: a CDN request " +
		"id ends in the code of the edge location that answered. Server version numbers are " +
		"dropped for a different reason: attached to a named host, they are the start of a target " +
		"list. Attribution is computed only from what survives the reduction, so the stored " +
		"signals are sufficient to re-derive every attribution here.\n"
}

// whoHasToAct is printed before the tables that name a service or a product
// beside an endpoint, so that a name is not read as blame.
const whoHasToAct = "**Who has to act.** Some tables below name the service or software that " +
	"answered for an endpoint. The name shows where the setting lives. It is no verdict on that " +
	"company or product. Where an endpoint lacks a hybrid group, the fix is in most cases the " +
	"site operator's to make: a self-hosted server and a load balancer are configured by whoever " +
	"runs them, and for endpoints behind a CDN the next section sorts the cases by who can fix " +
	"them. The name itself is inferred from public signals and can be wrong for an endpoint.\n\n"

// answeredBy gives the name to print for what answers an endpoint, in a table
// that lists endpoints one by one. A provider or a product with fewer than
// MinNamed endpoints in the survey is not named there. The table would put
// its name beside a result, and a handful of sites cannot carry that.
func (r Report) answeredBy() func(terminator string) string {
	count := map[string]int{}
	for _, row := range r.combined() {
		count[row.Terminator]++
	}
	return func(name string) string {
		if name == "" || name == "unidentified" || count[name] >= MinNamed {
			return name
		}
		return fmt.Sprintf("other (fewer than %d in the survey)", MinNamed)
	}
}

// ---- capability gap ----

func writeCapabilityGap(b *strings.Builder, r Report) {
	g := capabilityGap(r.combined())
	if g.Managed == 0 || g.Missing == 0 {
		return
	}

	fmt.Fprintf(b, "## A managed edge is a capability, not a guarantee\n\n"+
		"%d of the %d endpoints behind a CDN or platform edge offer no post-quantum group (both "+
		"samples, deduplicated). \"Put it behind a CDN\" is therefore not the whole instruction. "+
		"The exceptions fall into groups that need different people to act:\n\n", g.Missing, g.Managed)

	b.WriteString("| What is in the way | Endpoints | Who can fix it |\n|---|---|---|\n")
	for _, c := range []struct{ key, what, who string }{
		{causeCeiling, "TLS is capped below 1.3, on an edge that negotiates a hybrid group for " +
			"nearly all of its other customers", "The customer, with one setting"},
		{causeException, "TLS 1.3 is on and the hybrid group is still absent, on such an edge",
			"The customer or the provider: an opt-out, or a platform the default has not reached"},
		{causeProvider, "The provider does not turn it on: almost none of its customers in the " +
			"sample have it", "The provider, or the customer if it exists there as an opt-in"},
		{causeMixed, "The provider offers it to some customers and not to others",
			"Depends on the product or plan"},
		{causeUnclear, "Too few endpoints on that provider to tell", "Unknown"},
	} {
		if n := g.ByCause[c.key]; n > 0 {
			fmt.Fprintf(b, "| %s | %d | %s |\n", c.what, n, c.who)
		}
	}
	b.WriteString("\n")

	fmt.Fprintf(b, "Hybrid key exchange is a TLS 1.3 feature, so an edge's default is judged on its "+
		"TLS 1.3 endpoints alone. An edge counts as offering the hybrid group by default when the "+
		"95%% lower bound on the rate among those endpoints clears %.0f%%, and as leaving it off "+
		"when the upper bound is under %.0f%%: bounds rather than point estimates, so that three "+
		"endpoints out of three do not count as proof. Nothing is said of an edge with fewer than "+
		"%d TLS 1.3 endpoints in the sample. These are readings of the sample, not of anyone's "+
		"documentation, and this report does not list them by provider.\n\n",
		100*onLowerBound, 100*offUpperBound, MinNamed)

	// The edge is named beside an endpoint only where the list says the edge
	// can already do this and the customer's setting is in the way. Where the
	// list says the edge leaves it off, the edge is not named.
	gapTable := func(rows []GapRow, edge bool) {
		if edge {
			b.WriteString("| Endpoint | Measured host | Edge |\n|---|---|---|\n")
		} else {
			b.WriteString("| Endpoint | Measured host |\n|---|---|\n")
		}
		for _, x := range rows {
			if edge {
				fmt.Fprintf(b, "| %s | %s | %s |\n", x.Domain, r.elsewhere(x.Domain, x.Measured), x.Provider)
			} else {
				fmt.Fprintf(b, "| %s | %s |\n", x.Domain, r.elsewhere(x.Domain, x.Measured))
			}
		}
		b.WriteString("\n")
	}

	if rows := g.rowsWith(causeCeiling); len(rows) > 0 {
		fmt.Fprintf(b, "### %d endpoints are one setting away\n\n"+
			"Each of these sits behind an edge that already negotiates a hybrid group for nearly "+
			"every other customer, and negotiates no higher than TLS 1.2 itself. Nothing needs to "+
			"be deployed, bought or upgraded: the capability is there and a protocol ceiling is "+
			"switching it off. Of everything in this report, this is the cheapest list to "+
			"clear.\n\n", len(rows))
		gapTable(rows, true)

		// Name the setting where the provider's documentation was read.
		seen := map[string]bool{}
		var notes []string
		for _, x := range rows {
			if f, ok := scan.EdgeFacts[x.Provider]; ok && !seen[x.Provider] {
				seen[x.Provider] = true
				notes = append(notes, fmt.Sprintf("- **%s.** %s %s ([documentation](%s))\n",
					x.Provider, f.Default, f.Ceiling, f.Source))
			}
		}
		if len(notes) > 0 {
			sort.Strings(notes)
			b.WriteString("Where the provider's documentation was read, the setting is:\n\n")
			for _, n := range notes {
				b.WriteString(n)
			}
			b.WriteString("\nFor the other providers the default is inferred from the sample " +
				"alone, and the setting is whatever caps the endpoint's TLS version.\n\n")
		}
	}

	if rows := g.rowsWith(causeException); len(rows) > 0 {
		fmt.Fprintf(b, "### %d endpoints have TLS 1.3 and still no hybrid group\n\n"+
			"Same kind of edge, and here the protocol is not the obstacle. The likely "+
			"explanations are an explicit opt-out, a legacy platform or certificate type the "+
			"default has not reached, or a second device in front of the one identified. These "+
			"are worth a support ticket rather than a guess.\n\n", len(rows))
		gapTable(rows, true)
	}

	if rows := g.rowsWith(causeProvider); len(rows) > 0 {
		fmt.Fprintf(b, "### %d endpoints are waiting on their provider\n\n"+
			"These are behind managed edges on which almost no customer in the sample is offered "+
			"a hybrid group. Their operators delegated TLS to someone else, exactly as the covered "+
			"majority did, and are exposed for the same reason the majority is protected: the "+
			"provider's default. Unless the provider offers it as an opt-in, nothing in the "+
			"customer's own configuration will change it.\n\n",
			len(rows))
		gapTable(rows, false)
	}
}

// ---- regional check ----

// writeRegional writes the section on how far a single vantage point can be
// trusted, and returns the matching bullet for the caveats.
func writeRegional(b *strings.Builder, r Report) string {
	const untested = "- Every measurement was taken from a **single network vantage point** at one " +
		"point in time. A large CDN answers from whichever edge location is nearest the client, " +
		"and configuration can differ between them, so a geographically distributed re-run could " +
		"reasonably produce different numbers for the same hosts. This run did not include the " +
		"regional check (`--regional`) that tests how much that matters.\n"

	if r.Vantage == nil {
		return untested
	}
	rows := r.combined()
	s := summarizeRegional(rows)
	if s.Checked == 0 {
		return untested
	}

	pct := func(n, d int) float64 { return 100 * float64(n) / float64(max(1, d)) }

	subnets, cities := 0, 0
	for _, rg := range r.Vantage.Regions {
		if rg.Subnet != "" {
			subnets++
		} else {
			cities++
		}
	}
	scouts := scan.ScoutCount
	if scouts > cities {
		scouts = cities
	}

	b.WriteString("## Does the answer depend on where you ask from?\n\n" +
		"Every measurement above was made from one network. A large provider answers each " +
		"client from an edge near that client, so the fair objection is that the same survey run " +
		"from another continent might have met differently configured servers. That was tested " +
		"rather than left as a caveat.\n\n" +
		"Providers choose the edge a visitor is sent to in three ways, and each needs a " +
		"different test:\n\n")
	fmt.Fprintf(b, "1. **By the visitor's network.** The provider's name server is told which "+
		"subnet the question is asked on behalf of (EDNS Client Subnet, RFC 7871) and answers "+
		"for that subnet. Tested by asking `%s` about each endpoint on behalf of a published "+
		"cloud subnet in each of %d regions.\n"+
		"2. **By where the visitor's resolver is.** The name server ignores the subnet and "+
		"answers for the location of the resolver that asked. Tested by asking public resolvers "+
		"that are themselves located in %d cities, over DNS-over-HTTPS (RFC 8484).\n"+
		"3. **By routing (anycast).** Every location shares one address and the network "+
		"delivers each visitor to the nearest one. No name server is involved, so there is "+
		"nothing to ask, and from one network only one location can be reached. This check "+
		"cannot test those endpoints, and they are counted separately below.\n\n",
		r.Vantage.Resolver, subnets, cities)
	fmt.Fprintf(b, "An endpoint counts as regional only when regions were actually handed "+
		"different addresses. A name server marking its answer as specific to a subnet is not "+
		"taken as evidence: several anycast providers do that while giving every subnet the "+
		"same address. Each endpoint was asked about from the %d subnets and from %d of the "+
		"cities. Where the subnets all received one answer and the cities did not, the remaining "+
		"cities were asked as well and the subnet answers set aside, because they are then a "+
		"single observation repeated %d times.\n\n"+
		"Where regions were handed different addresses, one address per region was probed "+
		"directly: the same empty-`key_share` ClientHello, sent to that address with the site's "+
		"name as SNI. Which groups a server negotiates is configured per server and per site "+
		"name, not per client, so this reaches the configuration a visitor there would meet "+
		"without being there. Only the outcome per region is stored. The addresses are not.\n\n",
		subnets, scouts, subnets)

	b.WriteString("| | Endpoints |\n|---|---|\n")
	fmt.Fprintf(b, "| Checked (both samples, deduplicated) | %d |\n", s.Checked)
	fmt.Fprintf(b, "| Regions are handed different addresses | %d (%.0f%%) |\n", s.Varies, pct(s.Varies, s.Checked))
	fmt.Fprintf(b, "| — every regional edge agreed with the original measurement | %d |\n", s.Consistent)
	fmt.Fprintf(b, "| — at least one regional edge disagreed | %d |\n", len(s.Differ))
	if s.Inconclusive > 0 {
		fmt.Fprintf(b, "| — no regional edge gave a definitive answer | %d |\n", s.Inconclusive)
	}
	fmt.Fprintf(b, "| Every region is handed the same addresses | %d (%.0f%%) |\n", s.SameAnswer, pct(s.SameAnswer, s.Checked))
	if s.NoAnswer > 0 {
		fmt.Fprintf(b, "| No resolver returned an address | %d |\n", s.NoAnswer)
	}
	b.WriteString("\n")

	if s.Edges > 0 {
		definitive := s.EdgesAgree + s.EdgesDiffer
		fmt.Fprintf(b, "Across the %d endpoints whose regions are handed different addresses, %d "+
			"distinct regional edges were probed. %d gave a definitive answer and **%d of those (%.1f%%) "+
			"matched the original measurement**; %d did not answer definitively and are counted "+
			"as neither.\n\n",
			s.Varies, s.Edges, definitive, s.EdgesAgree, pct(s.EdgesAgree, definitive), s.EdgesUnknown)
	}

	if len(s.Differ) == 0 {
		b.WriteString("No endpoint changed its answer with the region it was asked from.\n\n")
	} else {
		fmt.Fprintf(b, "### %d endpoints answer differently in different regions\n\n"+
			"For these, whether a visitor gets post-quantum key exchange depends on where the "+
			"visitor is. The original measurement is one row of the truth, not the whole of "+
			"it.\n\n", len(s.Differ))
		b.WriteString("| Endpoint | Edge | Original measurement | Regions offering a hybrid group | Regions not offering one |\n")
		b.WriteString("|---|---|---|---|---|\n")
		for _, row := range s.Differ {
			var yes, no []string
			for _, rg := range r.Vantage.Regions {
				switch row.Regional.ByRegion[rg.Code] {
				case scan.EdgePQ:
					yes = append(yes, rg.Code)
				case scan.EdgeNoPQ:
					no = append(no, rg.Code)
				}
			}
			orig := "no hybrid group"
			if row.PQ {
				orig = "hybrid group"
			}
			dash := func(s []string) string {
				if len(s) == 0 {
					return "—"
				}
				return strings.Join(s, ", ")
			}
			fmt.Fprintf(b, "| %s | %s | %s | %s | %s |\n",
				r.shown(row), r.answeredBy()(row.Terminator), orig, dash(yes), dash(no))
		}
		b.WriteString("\n")
	}

	if n := len(s.MultiProvider); n > 0 {
		fmt.Fprintf(b, "### %d endpoints are served by different providers in different regions\n\n"+
			"A second way the vantage point matters: the name resolves to one company's edge in "+
			"some regions and another's elsewhere, so even the terminator attributed above is the "+
			"one seen from where the survey ran.\n\n", n)
		b.WriteString("| Endpoint | Providers seen across regions | Regional edges offering a hybrid group |\n|---|---|---|\n")
		for _, row := range s.MultiProvider {
			rc := row.Regional
			share := "not probed"
			if rc.Edges > 0 {
				share = fmt.Sprintf("%d of %d", rc.PQ, rc.PQ+rc.NoPQ)
			}
			fmt.Fprintf(b, "| %s | %s | %s |\n", r.shown(row), strings.Join(rc.Providers, ", "), share)
		}
		b.WriteString("\n")
	}

	fmt.Fprintf(b, "### What this does not settle\n\n"+
		"- **Anycast.** %d endpoints are handed the same addresses in every region. Some are "+
		"simply hosted in one place, where there is nothing to vary. The rest are on anycast "+
		"networks, where every location shares one address and the network decides which "+
		"location answers; %d of them sit behind a managed edge. From a single network only one "+
		"of those locations can ever be reached, so this check is silent about the others, and "+
		"only the same sample measured from other networks could speak for them. The draw is "+
		"published and seeded for that reason.\n"+
		"- **The regions are approximations.** A cloud subnet or a public resolver in a region "+
		"stands in for a visitor there. A provider that steers by network rather than geography "+
		"may send a residential connection in the same city somewhere else.\n"+
		"- **The probes still leave from one network.** Each regional edge is reached directly, "+
		"but the connection arrives from where the survey ran. An edge that chose its key "+
		"exchange groups by the client's address would not be caught. That is not how TLS is "+
		"normally configured, and it is not excluded.\n"+
		"- **One day.** Both passes describe the day they ran.\n\n",
		s.SameAnswer, s.SameAnswerManaged)

	b.WriteString("| Region code | Stands for | How it was asked |\n|---|---|---|\n")
	for _, rg := range r.Vantage.Regions {
		how := fmt.Sprintf("client subnet `%s` via `%s`", rg.Subnet, r.Vantage.Resolver)
		if rg.Subnet == "" {
			name := rg.Resolver
			if u, err := url.Parse(rg.Resolver); err == nil && u.Host != "" {
				name = u.Host
			}
			how = fmt.Sprintf("public resolver located there, `%s`", name)
		}
		fmt.Fprintf(b, "| %s | %s | %s |\n", rg.Code, rg.Name, how)
	}
	b.WriteString("\n")

	definitive := s.EdgesAgree + s.EdgesDiffer
	return fmt.Sprintf("- The headline figures come from a **single network vantage point**. The "+
		"regional check above bounds how much that matters where it can be tested: of %d regional "+
		"edges that answered, %.1f%% matched the original measurement. It cannot speak for the "+
		"other locations of anycast networks, nor for another day. A re-run of the published "+
		"sample from other networks is the only complete answer.\n",
		definitive, pct(s.EdgesAgree, definitive))
}

// basisTally counts what the negatives in a report rest on, over both samples
// with each measured host counted once.
type basisTally struct {
	Negatives  int // endpoints recorded without a hybrid group
	Refused    int
	PassedOver int
	TLS12      int
	Unmeasured int // TLS 1.3 endpoints that would not answer the probe at all
}

// Stated reports whether the rows record a basis at all. Data collected before
// the basis was stored has none, and must not be described as if it had.
func (t basisTally) Stated() bool {
	return t.Negatives > 0 && t.Refused+t.PassedOver+t.TLS12 == t.Negatives
}

func tallyBasis(r Report) basisTally {
	var t basisTally
	for _, row := range r.combined() {
		if row.PQ {
			continue
		}
		t.Negatives++
		switch row.Basis {
		case scan.BasisRefused:
			t.Refused++
		case scan.BasisPassedOver:
			t.PassedOver++
		case scan.BasisTLS12:
			t.TLS12++
		}
	}
	seen := map[string]bool{}
	for _, set := range []*SampleReport{r.Curated, r.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			if row.Error == "probe" && !seen[row.Host()] {
				seen[row.Host()] = true
				t.Unmeasured++
			}
		}
	}
	return t
}

// tallyChoice counts what the endpoints that accepted a hybrid group did with
// a browser's hello.
func tallyChoice(rows []scan.SurveyRow) (hybrid, classical, unanswered int) {
	for _, row := range rows {
		if row.Error != "" || !row.PQ {
			continue
		}
		switch row.Chosen {
		case scan.ChoseHybrid:
			hybrid++
		case scan.ChoseClassical:
			classical++
		default:
			unanswered++
		}
	}
	return hybrid, classical, unanswered
}

// tallyAddresses counts the names more than one of whose addresses answered,
// and those among them whose addresses disagree.
func tallyAddresses(rows []scan.SurveyRow) (multi, mixed int) {
	for _, row := range rows {
		if row.Error != "" {
			continue
		}
		if row.Addrs > 1 {
			multi++
		}
		if row.Mixed() {
			mixed++
		}
	}
	return multi, mixed
}

// reachable returns the rows that were measured.
func reachable(rows []scan.SurveyRow) []scan.SurveyRow {
	var out []scan.SurveyRow
	for _, row := range rows {
		if row.Error == "" {
			out = append(out, row)
		}
	}
	return out
}

// byAddress re-estimates adoption under the two other ways a name with
// several addresses could be counted: only when every address that answered
// offers a hybrid group, and when any of them does.
func byAddress(rows []scan.SurveyRow, p *PopulationEstimate) (every, some PopulationEstimate) {
	all := make([]scan.SurveyRow, len(rows))
	any := make([]scan.SurveyRow, len(rows))
	for i, row := range rows {
		all[i], any[i] = row, row
		if row.Error == "" && row.Addrs > 1 {
			all[i].PQ = row.AddrsPQ == row.Addrs
			any[i].PQ = row.AddrsPQ > 0
		}
	}
	return EstimatePopulation(all, p.Bands, p.Source, p.Seed), EstimatePopulation(any, p.Bands, p.Source, p.Seed)
}

// chosenOnly re-estimates adoption counting an endpoint only when it does not
// pass the hybrid group over for a classical one, and says how many endpoints
// that leaves out.
func chosenOnly(rows []scan.SurveyRow, p *PopulationEstimate) (int, PopulationEstimate) {
	out := make([]scan.SurveyRow, len(rows))
	n := 0
	for i, row := range rows {
		out[i] = row
		if row.Error == "" && row.PQ && row.Chosen == scan.ChoseClassical {
			out[i].PQ = false
			n++
		}
	}
	return n, EstimatePopulation(out, p.Bands, p.Source, p.Seed)
}

// apexExamples names up to n targets whose apex answered nothing newer than
// TLS 1.2 while the host it redirects to negotiates TLS 1.3, in list order and
// the curated sample first, because those are the names a reader knows. more
// is how many others there were.
func apexExamples(r Report, n int) (names []string, more int) {
	seen := map[string]bool{}
	for _, set := range []*SampleReport{r.Curated, r.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			if row.Error == "" && row.Redirected && row.ApexMeasured && !row.ApexTLS13 && row.TLS13 &&
				!seen[row.Domain] {
				seen[row.Domain] = true
				names = append(names, row.Domain)
			}
		}
	}
	if len(names) > n {
		names, more = names[:n], len(names)-n
	}
	return names, more
}

// notWWW finds a target whose site lives on a host other than its www, to
// show that guessing www would not do.
func notWWW(r Report) (from, to string) {
	for _, set := range []*SampleReport{r.Curated, r.Ranked} {
		if set == nil {
			continue
		}
		for _, row := range set.Rows {
			if row.Error == "" && row.Redirected && row.Measured != "" &&
				!strings.EqualFold(row.Measured, "www."+row.Domain) &&
				!strings.EqualFold("www."+row.Measured, row.Domain) {
				return row.Domain, row.Measured
			}
		}
	}
	return "", ""
}

// codeList writes names as an English list of code spans.
func codeList(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = "`" + n + "`"
	}
	switch len(quoted) {
	case 0:
		return ""
	case 1:
		return quoted[0]
	}
	return strings.Join(quoted[:len(quoted)-1], ", ") + " and " + quoted[len(quoted)-1]
}

// ---- names whose addresses disagree ----

func writeMixed(b *strings.Builder, r Report) {
	var rows []scan.SurveyRow
	for _, row := range r.combined() {
		if row.Mixed() {
			rows = append(rows, row)
		}
	}
	if len(rows) == 0 {
		return
	}
	sort.SliceStable(rows, func(i, j int) bool { return rows[i].Host() < rows[j].Host() })

	fmt.Fprintf(b, "## %d names are served from addresses that disagree\n\n"+
		"Both samples combined, deduplicated. Each of these names resolves to several addresses, "+
		"and some of them offer a hybrid group while others do not. Whether a visitor's traffic is "+
		"protected then depends on which address the visitor is given, and every other figure in "+
		"this report describes only the address this survey was given. The usual causes are two "+
		"providers behind one name, or a rollout that has reached part of a fleet.\n\n", len(rows))
	b.WriteString("| Endpoint | Addresses that answered | Offering a hybrid group | The address measured |\n|---|---|---|---|\n")
	for _, row := range rows {
		measured := "no hybrid group"
		if row.PQ {
			measured = "hybrid group"
		}
		fmt.Fprintf(b, "| %s | %d | %d | %s |\n", r.shown(row), row.Addrs, row.AddrsPQ, measured)
	}
	b.WriteString("\n")
}

// ---- the browser check ----

func writeValidation(b *strings.Builder, r Report) {
	v := r.Validation
	if v == nil {
		return
	}
	scripts := "with scripts disabled"
	if v.Scripts {
		scripts = "with scripts enabled"
	}
	resolver := ""
	if v.Resolver != "" {
		resolver = fmt.Sprintf(", resolving names through `%s` as the survey does", v.Resolver)
	}
	fmt.Fprintf(b, "## Does a browser see what the probe sees?\n\n"+
		"The probe is this project's own code, so its verdicts were compared with a complete TLS "+
		"implementation that had no part in producing them. On %s, %s was pointed at every host "+
		"measured here, %s and HTTP/3 off%s. What it negotiated with each host was set against the "+
		"row: a hybrid group where the row says one is offered and chosen, a classical group where "+
		"it says not, TLS 1.2 where it says nothing newer was found.\n\n",
		v.Date, v.Browser, scripts, resolver)

	b.WriteString("| Sample | Hosts | Answered the browser | Agreed with the probe | Differed |\n|---|---|---|---|---|\n")
	samples := []struct {
		name string
		got  *ValidationSample
	}{{"Curated", v.Curated}, {"Random", v.Ranked}}
	var differ, differMixed, offSite, gains, loses, onward, onwardDiffers int
	for _, vs := range samples {
		if vs.got == nil {
			continue
		}
		g := vs.got
		fmt.Fprintf(b, "| %s | %d | %d | **%d** (%.1f%%) | %d |\n", vs.name, g.Hosts, g.Answered,
			g.Agree, 100*float64(g.Agree)/float64(max(1, g.Answered)), g.Differ)
		differ, differMixed = differ+g.Differ, differMixed+g.DifferMixed
		offSite, gains, loses = offSite+g.OffSite, gains+g.OffSiteGains, loses+g.OffSiteLoses
		onward, onwardDiffers = onward+g.OnwardSameSite, onwardDiffers+g.OnwardSameSiteDiffers
	}
	b.WriteString("\nA host that did not answer the browser is one that resets or stalls an " +
		"automated browser, or whose certificate the browser would not accept. Nothing is concluded " +
		"from those.\n\n")
	switch {
	case differ == 0:
		b.WriteString("No host that answered gave the browser a different result from the one " +
			"recorded.\n\n")
	case differ == 1 && differMixed == 1:
		b.WriteString("The one difference is at a name whose addresses are recorded above as " +
			"disagreeing with each other. The browser and the survey were given different " +
			"addresses of the same name, and each reported its own correctly.\n\n")
	case differMixed == differ:
		fmt.Fprintf(b, "Every one of the %d differences is at a name whose addresses are recorded "+
			"above as disagreeing with each other. The browser and the survey were given different "+
			"addresses of the same name, and each reported its own correctly.\n\n", differ)
	case differMixed == 0 && differ == 1:
		b.WriteString("The one difference is at a name whose addresses agree with each other, so " +
			"nothing recorded here accounts for it. It is unexplained.\n\n")
	case differMixed == 0:
		fmt.Fprintf(b, "None of the %d differences is at a name whose addresses disagree with each "+
			"other, so nothing recorded here accounts for them. They are unexplained.\n\n", differ)
	default:
		at, rest := "are at names", fmt.Sprintf("The other %d are", differ-differMixed)
		if differMixed == 1 {
			at = "is at a name"
		}
		if differ-differMixed == 1 {
			rest = "The other one is"
		}
		fmt.Fprintf(b, "%d of the %d differences %s whose addresses are recorded above as "+
			"disagreeing with each other, where the browser and the survey may have been given "+
			"different addresses. %s unexplained.\n\n", differMixed, differ, at, rest)
	}
	fmt.Fprintf(b, "The same run shows where the method stops. A browser follows every redirect, "+
		"and this survey stops at one that leaves the site. From %d of the hosts the browser was "+
		"sent on to a different site. At %d of those the destination offered a hybrid group though "+
		"the host measured does not, and at %d it was the other way round. From %d more it was sent "+
		"to another host of the same site that the survey had not followed it to",
		offSite, gains, loses, onward)
	if onwardDiffers == 0 {
		b.WriteString(", and in every such case the answer there was the same.\n\n")
	} else {
		fmt.Fprintf(b, ", and in %d of those the answer there was different.\n\n", onwardDiffers)
	}
	b.WriteString("Only these counts are kept. The per-host results include where the browser was " +
		"finally sent, which for some sites depends on the country it asked from. The check is " +
		"`validate/browsercheck.js`")
	if r.NamesHidden {
		b.WriteString(". It needs the rows with their names, which are not published.\n\n")
	} else {
		b.WriteString(", and it can be run again against `survey.json`.\n\n")
	}
}

// nonResponse describes why the rows that were not measured were not, most
// common cause first.
func nonResponse(rows []scan.SurveyRow) string {
	label := map[string]string{
		"dns":     "the name did not resolve",
		"timeout": "the connection timed out",
		"refused": "the connection was refused",
		"reset":   "the connection was dropped",
		"tls":     "no TLS handshake completed",
		"probe":   "an ordinary handshake completed but the probe was not answered",
		"other":   "another failure",
	}
	count := map[string]int{}
	for _, row := range rows {
		if row.Error != "" {
			count[row.Error]++
		}
	}
	var kinds []string
	for k := range count {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool {
		if count[kinds[i]] != count[kinds[j]] {
			return count[kinds[i]] > count[kinds[j]]
		}
		return kinds[i] < kinds[j]
	})
	var parts []string
	for _, k := range kinds {
		what := label[k]
		if what == "" {
			what = label["other"]
		}
		parts = append(parts, fmt.Sprintf("%s (%d)", what, count[k]))
	}
	return strings.Join(parts, ", ")
}

// withoutUnnamed re-estimates adoption treating every endpoint whose
// certificate does not cover its name as unreachable. It returns how many
// such endpoints there were, and the estimate without them.
func withoutUnnamed(rows []scan.SurveyRow, p *PopulationEstimate) (int, PopulationEstimate) {
	alt := make([]scan.SurveyRow, len(rows))
	n := 0
	for i, row := range rows {
		alt[i] = row
		if row.Error == "" && row.NameMismatch {
			alt[i].Error = "other"
			n++
		}
	}
	return n, EstimatePopulation(alt, p.Bands, p.Source, p.Seed)
}

// trancoID recovers the list identifier from a filename such as
// tranco-94LZ2.csv, so the report can print a URL that resolves to the exact
// list used rather than to whatever is current.
func trancoID(source string) string {
	base := strings.TrimSuffix(source, ".csv")
	i := strings.LastIndex(strings.ToLower(base), "tranco")
	if i < 0 {
		return ""
	}
	id := strings.Trim(base[i+len("tranco"):], "-_. ")
	// Tranco ids are short alphanumeric codes; anything else is not one.
	if id == "" || len(id) > 12 {
		return ""
	}
	for _, c := range id {
		if !('a' <= c && c <= 'z') && !('A' <= c && c <= 'Z') && !('0' <= c && c <= '9') {
			return ""
		}
	}
	return id
}

func perBand(p *PopulationEstimate) int {
	n := 0
	for _, s := range p.Strata {
		if s.Sampled > n {
			n = s.Sampled
		}
	}
	return n
}
