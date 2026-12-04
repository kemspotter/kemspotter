package survey

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// Checking the probe against a browser.
//
// Every verdict in a survey comes from this tool's own hand-built hellos. That
// is necessary, because no stock TLS library will say which groups a server
// refuses, and it is also a reason for doubt: the same code that might be
// wrong is the code reporting the result. So the hosts a survey measured can
// be handed to a real browser, which has a complete TLS implementation and no
// part in producing the rows, and what it negotiates with each host can be set
// against what the row says. validate/browsercheck.js does that and writes a
// summary; this file reads the summary into a report.
//
// Only counts are stored. The per-host results stay on the machine that ran
// the check, because they include where the browser was finally sent, and for
// some sites that depends on the country it was asked from.

// Validation is the summary of one browser check.
type Validation struct {
	Browser  string `json:"browser"`            // product and version
	Date     string `json:"date"`               // the day the check ran
	Resolver string `json:"resolver,omitempty"` // who resolved names for the browser
	Scripts  bool   `json:"scripts"`            // whether pages were allowed to run scripts

	Curated *ValidationSample `json:"curated,omitempty"`
	Ranked  *ValidationSample `json:"ranked,omitempty"`
}

// ValidationSample is the outcome for one sample's measured hosts.
type ValidationSample struct {
	Hosts    int `json:"hosts"`    // measured hosts the browser was pointed at
	Answered int `json:"answered"` // of those, how many answered it
	Agree    int `json:"agree"`    // same TLS version ceiling, same answer on a hybrid group
	Differ   int `json:"differ"`

	// DifferMixed counts the differing hosts whose addresses are recorded as
	// disagreeing with each other. The browser and the survey may have been
	// given different addresses of the same name.
	DifferMixed int `json:"differ_mixed"`

	// Where the browser ended up, when that was not the measured host.
	// OnwardSameSite: another host of the same site. OffSite: a different
	// site, which a survey does not follow. Gains and Loses count the off-site
	// destinations that offered a hybrid group where the measured host does
	// not, and the reverse.
	OnwardSameSite        int `json:"onward_same_site"`
	OnwardSameSiteDiffers int `json:"onward_same_site_differs"`
	OffSite               int `json:"off_site"`
	OffSiteGains          int `json:"off_site_gains"`
	OffSiteLoses          int `json:"off_site_loses"`
}

func LoadValidation(path string) (*Validation, error) {
	buf, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var v Validation
	if err := json.Unmarshal(buf, &v); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if strings.TrimSpace(v.Browser) == "" || (v.Curated == nil && v.Ranked == nil) {
		return nil, fmt.Errorf("%s: not a browser check summary", path)
	}
	return &v, nil
}

// measuredHosts counts the distinct hosts a sample measured.
func measuredHosts(set *SampleReport) int {
	if set == nil {
		return 0
	}
	seen := map[string]bool{}
	for _, row := range set.Rows {
		if row.Error == "" {
			seen[row.Host()] = true
		}
	}
	return len(seen)
}

// Fits reports whether a browser check was made against this report's rows. A
// summary of some other run's hosts must not be quoted beside these.
func (v *Validation) Fits(r Report) error {
	for _, c := range []struct {
		name string
		got  *ValidationSample
		set  *SampleReport
	}{{"curated", v.Curated, r.Curated}, {"random", v.Ranked, r.Ranked}} {
		if c.got == nil {
			continue
		}
		if want := measuredHosts(c.set); c.got.Hosts != want {
			return fmt.Errorf("the browser check covers %d hosts of the %s sample and this survey measured %d: "+
				"it was made against different data", c.got.Hosts, c.name, want)
		}
		if c.got.Agree+c.got.Differ != c.got.Answered || c.got.Answered > c.got.Hosts {
			return fmt.Errorf("the browser check's counts for the %s sample do not add up", c.name)
		}
	}
	return nil
}
