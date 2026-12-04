package scan

import (
	"strings"
	"testing"
)

func TestCapabilityFinding(t *testing.T) {
	base := Assessment{Attribution: Attribution{Edge: "Cloudflare", Terminator: "Cloudflare", Confidence: "high"}}

	// Capped below TLS 1.3 behind a capable edge: name the setting.
	f, ok := capabilityFinding(base)
	if !ok {
		t.Fatal("no finding for an endpoint capped below TLS 1.3 behind Cloudflare")
	}
	if f.Surface != "protocol" || !strings.Contains(f.Fix, "TLS 1.3") {
		t.Errorf("finding = %+v, want a protocol finding whose fix names TLS 1.3", f)
	}
	if !strings.Contains(f.Fix, "https://") {
		t.Error("the fix should cite the provider's documentation")
	}

	// TLS 1.3 on, hybrid group absent: a different finding and a different fix.
	withTLS := base
	withTLS.TLS13 = true
	f2, ok := capabilityFinding(withTLS)
	if !ok || f2.Surface != "key-exchange" || f2.Fix == f.Fix {
		t.Errorf("TLS 1.3 without a hybrid group gave %+v (ok=%v)", f2, ok)
	}

	// Already protected: nothing to say.
	covered := withTLS
	covered.PQKeyExchange = true
	if _, ok := capabilityFinding(covered); ok {
		t.Error("an endpoint that already offers a hybrid group has no capability gap")
	}

	// An edge whose documentation was not read gets no console advice.
	other := base
	other.Attribution.Edge = "Some Other CDN"
	if _, ok := capabilityFinding(other); ok {
		t.Error("advice was given for an edge with no documented facts")
	}

	// Telling someone which setting to change is only useful if the edge was
	// identified properly.
	weak := base
	weak.Attribution.Confidence = "low"
	if _, ok := capabilityFinding(weak); ok {
		t.Error("advice was given on a low-confidence attribution")
	}
}

// Every documented fact must carry its source, and must be about an edge the
// rules can actually name.
func TestEdgeFactsAreSourcedAndReachable(t *testing.T) {
	stacks := map[string]bool{}
	for _, r := range edgeRules {
		stacks[r.stack] = true
	}
	for name, f := range EdgeFacts {
		if !stacks[name] {
			t.Errorf("edgeFacts[%q] names an edge no rule produces", name)
		}
		if Classify(name, name) != "cdn" {
			t.Errorf("edgeFacts[%q] is not a managed edge", name)
		}
		if !strings.HasPrefix(f.Source, "https://") {
			t.Errorf("edgeFacts[%q] has no source", name)
		}
		if f.Default == "" || f.Ceiling == "" || f.Missing == "" {
			t.Errorf("edgeFacts[%q] is incomplete", name)
		}
	}
}
