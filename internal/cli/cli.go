package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/kemspotter/kemspotter/internal/checker"
	"github.com/kemspotter/kemspotter/internal/scan"
	"github.com/kemspotter/kemspotter/internal/survey"
	"github.com/kemspotter/kemspotter/internal/version"
)

// Main reads the command line and does what it asks. It ends the program
// itself, with status 1 on a failure.
func Main() {
	var (
		asJSON    = flag.Bool("json", false, "emit machine-readable output")
		retain    = flag.Float64("retain-years", 10, "years this endpoint's data must stay confidential")
		timeout   = flag.Duration("timeout", 6*time.Second, "per-probe timeout")
		noColor   = flag.Bool("no-color", false, "disable ANSI colour")
		surveyCSV = flag.String("survey", "", "curated sample: a CSV of domain,sector targets")
		ranked    = flag.String("sample", "", "probability sample: a rank,domain CSV such as a Tranco list")
		perBand   = flag.Int("per-band", 250, "domains drawn from each rank band")
		seed      = flag.Int64("seed", 20261203, "seed for the sample draw, for reproducibility")
		conc      = flag.Int("concurrency", 24, "concurrent targets during a survey")
		markdown  = flag.String("markdown", "", "write the survey report to this path")
		jsonOut   = flag.String("json-out", "", "write the full machine-readable report to this path")
		fromJSON  = flag.String("from-json", "", "re-render a report from stored data, without rescanning")
		regional  = flag.Bool("regional", false, "also check each endpoint as clients in other world regions would resolve it")
		dnsMode   = flag.String("dns", "auto", "who resolves names: public, system, or auto (public for a survey, system for named hosts)")
		resolver  = flag.String("resolver", scan.DefaultResolver, "public resolver's JSON DNS endpoint, used by --dns public and --regional")
		siteData  = flag.String("site-data", "", "write the survey's summary as a script a web page can load, to this path")
		checked   = flag.String("validation", "", "fold a browser check summary (validate/browsercheck.js) into the report")
		hide      = flag.Bool("hide-names", false, "number the sites of a survey instead of naming them, in the report and the data")
		floorArg  = flag.String("fail-below", "", "exit with status 1 when a server grades below this (A, B, C, D or F) or cannot be measured")
		serveAt   = flag.String("serve", "", "run the web page that checks public sites, listening on this address, such as 127.0.0.1:8080")
		proxies   = flag.Int("behind-proxies", 0, "with --serve: how many reverse proxies stand in front, so visitors are told apart by X-Forwarded-For")
		origin    = flag.String("allow-origin", "", "with --serve: one other site, such as https://www.example.com, whose pages may call the checker")
		pinned    = flag.String("pinned", "", "with --serve: sites to show under the box as searches to try, separated by commas, such as example.com,example.org")
		public    = flag.String("public-url", "", "with --serve: the address visitors use, such as https://check.example.com/, so the page can carry its canonical address and the picture a shared link shows")
		showVer   = flag.Bool("version", false, "print the version and exit")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "kemspotter %s - post-quantum readiness and harvest exposure\n\n", version.Version)
		fmt.Fprintf(os.Stderr, "usage: kemspotter [flags] host[:port] [host[:port] ...]\n")
		fmt.Fprintf(os.Stderr, "       kemspotter --fail-below B host[:port] ...     (for a build pipeline)\n")
		fmt.Fprintf(os.Stderr, "       kemspotter --survey targets.csv [--sample tranco.csv] [--regional] [--markdown report.md]\n")
		fmt.Fprintf(os.Stderr, "       kemspotter --from-json survey.json [--regional] [--validation validation.json] [--markdown report.md]\n")
		fmt.Fprintf(os.Stderr, "       kemspotter --serve 127.0.0.1:8080             (a web page that checks public sites)\n\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nFound a wrong result or a fault? The source is open: report it, or send a fix.\n")
		fmt.Fprintf(os.Stderr, "  https://github.com/kemspotter/kemspotter/issues\n")
	}
	flag.Parse()

	if *showVer {
		fmt.Println("kemspotter " + version.Version)
		return
	}

	fail := func(err error) {
		fmt.Fprintf(os.Stderr, "kemspotter: %v\n", err)
		os.Exit(1)
	}

	// A survey asks a public resolver, because its rows are published and the
	// access network's resolver answers for some names itself. A host named on
	// the command line is resolved the way this machine resolves everything,
	// because that is how hosts inside a private network are reached.
	surveying := *surveyCSV != "" || *ranked != ""
	var sc *scan.Scanner
	switch {
	case *dnsMode == "public", *dnsMode == "auto" && surveying:
		sc = &scan.Scanner{DNS: scan.NewPublicResolver(*resolver, *timeout), Timeout: *timeout}
	case *dnsMode == "system", *dnsMode == "auto":
		sc = &scan.Scanner{DNS: scan.SystemResolver{Timeout: *timeout}, Timeout: *timeout}
	default:
		fail(fmt.Errorf("--dns must be public, system or auto, not %q", *dnsMode))
	}

	// write puts a finished report wherever it was asked to go. Both the
	// scanning path and the re-rendering path end here, so the stored data and
	// the published report cannot disagree about what the rows say.
	if *serveAt != "" {
		if surveying || *fromJSON != "" || flag.NArg() > 0 {
			fail(fmt.Errorf("--serve runs on its own: leave out the hosts and the survey flags"))
		}
		fail(checker.Serve(*serveAt, sc, *retain, *proxies, *origin, *public, *pinned))
	}

	write := func(rep survey.Report) {
		if *checked != "" {
			v, err := survey.LoadValidation(*checked)
			if err == nil {
				err = v.Fits(rep)
			}
			if err != nil {
				fail(err)
			}
			rep.Validation = v
		}
		if *hide {
			rep = survey.HideNames(rep)
		}
		if *markdown != "" {
			if err := os.WriteFile(*markdown, []byte(survey.MarkdownReport(rep)), 0o644); err != nil {
				fail(err)
			}
			fmt.Fprintf(os.Stderr, "  report written to %s\n", *markdown)
		}
		if *jsonOut != "" {
			buf, err := json.MarshalIndent(rep, "", "  ")
			if err == nil {
				err = os.WriteFile(*jsonOut, append(buf, '\n'), 0o644)
			}
			if err != nil {
				fail(err)
			}
			fmt.Fprintf(os.Stderr, "  data written to %s\n", *jsonOut)
		}
		if *siteData != "" {
			if err := os.WriteFile(*siteData, survey.SiteDataJS(rep), 0o644); err != nil {
				fail(err)
			}
			fmt.Fprintf(os.Stderr, "  site data written to %s\n", *siteData)
		}
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			enc.Encode(rep)
			return
		}
		survey.PrintSurveyReport(rep, !*noColor)
	}

	// Re-render from stored data. Collection and analysis are separable on
	// purpose: refining the wording of a finding should never mean sending
	// another ten thousand connections at other people's servers.
	if *fromJSON != "" {
		buf, err := os.ReadFile(*fromJSON)
		if err != nil {
			fail(err)
		}
		var rep survey.Report
		if err := json.Unmarshal(buf, &rep); err != nil {
			fail(fmt.Errorf("%s: %v", *fromJSON, err))
		}

		// Bring rows written by any earlier version up to the current format
		// before anything is derived from them or written back out. Rows whose
		// names are hidden were brought up to date when they were written, and
		// no longer carry the signals an attribution is recomputed from.
		if rep.NamesHidden && *regional {
			fail(fmt.Errorf("%s carries no site names, so there is nothing in it to ask again", *fromJSON))
		}
		for _, set := range []*survey.SampleReport{rep.Curated, rep.Ranked} {
			if set != nil && !rep.NamesHidden {
				survey.Normalize(set.Rows)
			}
		}

		// The optional second pass adds the regional check to stored rows. It
		// never re-measures post-quantum support at the original vantage point.
		if *regional {
			survey.SecondPass(&rep, survey.PassOptions{Concurrency: *conc, Timeout: *timeout, Resolver: *resolver})
		}

		// Recompute every derived figure from the stored rows rather than
		// trusting the aggregates in the file, so a hand-edited summary cannot
		// quietly survive into a published report. The exception is the count
		// of hosts that redirect off-site, which the rows deliberately do not
		// record: see SampleReport.
		if rep.Curated != nil {
			rep.Curated = survey.Redescribe(rep.Curated, 5, survey.MinNamed)
		}
		if rep.Ranked != nil {
			rep.Ranked = survey.Redescribe(rep.Ranked, 0, survey.MinNamed)
			if rep.Population != nil {
				strata := rep.Population.Bands
				if len(strata) == 0 {
					// Data from before bands were recorded: fall back, but say
					// so rather than silently assuming a top-1M sample.
					strata = survey.DefaultStrata
					fmt.Fprintf(os.Stderr,
						"kemspotter: %s records no rank bands; assuming the defaults\n", *fromJSON)
				}
				est := survey.EstimatePopulation(rep.Ranked.Rows, strata, rep.Population.Source, rep.Population.Seed)
				rep.Population = &est
			}
		}
		write(rep)
		return
	}

	if *surveyCSV != "" || *ranked != "" {
		rep := survey.Report{
			GeneratedAt: time.Now().UTC().Format("2006-01-02"), RetainYears: *retain,
			Resolution: sc.DNS.Label(),
		}

		var strata []survey.Stratum
		retried := &scan.RetryStats{}
		rep.SecondAttempt = retried
		if *surveyCSV != "" {
			targets, err := survey.LoadTargets(*surveyCSV)
			if err != nil {
				fail(err)
			}
			rows, st := sc.RunTargets("curated", targets, *conc)
			retried.Tried, retried.Answered = retried.Tried+st.Tried, retried.Answered+st.Answered
			rep.Curated = &survey.SampleReport{Rows: rows}

			// A curated target that sends browsers to another site has usually
			// moved, and the list should name where it went. This is said to
			// whoever is running the survey, and is not written to the report.
			var moved []string
			for _, row := range rows {
				if row.Error == "" && row.OffSite {
					moved = append(moved, row.Domain)
				}
			}
			if len(moved) > 0 {
				fmt.Fprintf(os.Stderr, "  %d curated targets redirect to a different site and were measured as they "+
					"stand; check whether the list is out of date: %s\n", len(moved), strings.Join(moved, ", "))
			}
		}
		if *ranked != "" {
			byRank, maxRank, err := survey.LoadRanked(*ranked)
			if err != nil {
				fail(err)
			}
			strata = survey.ApplicableStrata(maxRank)
			fmt.Fprintf(os.Stderr, "  loaded %d ranked domains (max rank %d), %d bands\n",
				len(byRank), maxRank, len(strata))

			rows, st := sc.RunTargets("random", survey.StratifiedSample(byRank, strata, *perBand, *seed), *conc)
			retried.Tried, retried.Answered = retried.Tried+st.Tried, retried.Answered+st.Answered
			rep.Ranked = &survey.SampleReport{Rows: rows}
		}

		if *regional {
			survey.SecondPass(&rep, survey.PassOptions{Concurrency: *conc, Timeout: *timeout, Resolver: *resolver})
		}

		// Sector buckets need at least a handful of endpoints to compare;
		// terminator buckets in the curated sample are descriptive only.
		if rep.Curated != nil {
			rep.Curated = survey.Describe(rep.Curated.Rows, 5, survey.MinNamed)
		}
		if rep.Ranked != nil {
			rep.Ranked = survey.Describe(rep.Ranked.Rows, 0, survey.MinNamed)
			est := survey.EstimatePopulation(rep.Ranked.Rows, strata, filepath.Base(*ranked), *seed)
			rep.Population = &est
		}
		write(rep)
		return
	}

	targets := flag.Args()
	if len(targets) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	floor := ""
	if *floorArg != "" {
		var err error
		if floor, err = parseFloor(*floorArg); err != nil {
			fmt.Fprintln(os.Stderr, "kemspotter:", err)
			os.Exit(2)
		}
	}

	var results []scan.Assessment
	for _, t := range targets {
		a := sc.Scan(t, *retain)
		if *regional && a.Grade != "?" {
			// Start from the group this vantage point found, if any.
			var hint uint16
			for _, g := range scan.Groups {
				if g.Kind == "pq-hybrid" && slices.Contains(a.Offered, g.Name) {
					hint = g.ID
					break
				}
			}
			a.Regional = scan.NewVantage(*resolver, *timeout).Check(a.Host, a.Port, hint, *timeout)
		}
		results = append(results, a)
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		enc.Encode(results)
	} else {
		for _, r := range results {
			printReport(r, !*noColor)
		}
	}
	if floor == "" {
		return
	}
	if failed := belowFloor(results, floor); len(failed) > 0 {
		for _, line := range failed {
			fmt.Fprintln(os.Stderr, "kemspotter:", line)
		}
		os.Exit(1)
	}
}
