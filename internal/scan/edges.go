package scan

// EdgeFact is what a provider's own documentation says about post-quantum key
// exchange on connections from visitors, for the providers where that
// documentation was read. It is used to turn "your edge could do this" into
// the actual setting to change.
//
// Defaults move. These were checked in December 2026 and each carries its
// source; when the sample disagrees with one of them, the sample is what the
// report shows.
type EdgeFact struct {
	Default string // what the provider does unless told otherwise
	Ceiling string // what to change when the endpoint is capped below TLS 1.3
	Missing string // what to check when TLS 1.3 is on and the hybrid group is not
	Source  string
}

var EdgeFacts = map[string]EdgeFact{
	"Cloudflare": {
		Default: "Cloudflare negotiates hybrid post-quantum key agreement with visitors on every zone, " +
			"on every plan, with no setting to turn on. It is a TLS 1.3 feature.",
		Ceiling: "Turn TLS 1.3 on for the zone (SSL/TLS, Edge Certificates, TLS 1.3). Nothing else needs deploying.",
		Missing: "Cloudflare has no per-zone switch for this, so a TLS 1.3 endpoint without it is unexpected. " +
			"Confirm that Cloudflare's standard edge is what terminates this hostname.",
		Source: "https://developers.cloudflare.com/ssl/post-quantum-cryptography/pqc-cloudflare-products/",
	},
	"Akamai": {
		Default: "Akamai enables post-quantum key exchange between clients and the edge by default; the " +
			"\"PQC client to edge\" behavior switches it off per property. It needs TLS 1.3 to be enabled in " +
			"the certificate's deployment settings.",
		Ceiling: "Enable TLS 1.3 in the deployment settings of the certificate this hostname uses.",
		Missing: "Look for a \"PQC client to edge\" behavior set to off in the property's rules.",
		Source:  "https://techdocs.akamai.com/property-mgr/docs/pqc-client-to-edge",
	},
}

// capabilityFinding turns a missing post-quantum group into a specific
// instruction when the endpoint's own edge is documented to provide it. It
// stays silent on weak attributions: telling someone which console setting to
// change is only helpful if it is the right console.
func capabilityFinding(a Assessment) (Finding, bool) {
	if a.PQKeyExchange {
		return Finding{}, false
	}
	fact, ok := EdgeFacts[a.Attribution.Edge]
	if !ok || (a.Attribution.Confidence != "high" && a.Attribution.Confidence != "medium") {
		return Finding{}, false
	}
	f := Finding{
		Risk:  RiskFlagged,
		Title: "Capability gap: " + a.Attribution.Edge + " can already do this",
	}
	if !a.TLS13 {
		f.Surface = "protocol"
		f.Detail = fact.Default + " This endpoint is capped below TLS 1.3, which is what switches it off: " +
			"the edge in front of it is capable and the configuration is holding it back."
		f.Fix = fact.Ceiling
	} else {
		f.Surface = "key-exchange"
		f.Detail = fact.Default + " This endpoint negotiates TLS 1.3 and still offers no hybrid group."
		f.Fix = fact.Missing
	}
	f.Fix += " (" + fact.Source + ")"
	return f, true
}
