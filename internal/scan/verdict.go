package scan

// Risk classes, ordered worst to best.
const (
	RiskCritical = "critical" // harvestable today, no quantum resistance
	RiskFlagged  = "flagged"  // called out by the Dec 2026 NSA advisory
	RiskInterim  = "interim"  // acceptable as a bridge, not a destination
	RiskGood     = "good"     // quantum-resistant
)

// Group is a TLS supported_groups entry we probe for.
//
// Risk reflects the 2 December 2026 joint NSA/CISA/ONCD advisory, which asks
// operators to flag "elliptic curves other than P-384 or P-521", EdDSA, DSA,
// deprecated Diffie-Hellman groups, and pairing-based cryptography. The
// reading that 256-bit curves specifically are weakened is Filippo Valsorda's
// inference from that wording, not a confirmed government statement.
type Group struct {
	ID   uint16
	Name string
	Kind string
	Risk string
	Why  string
}

var Groups = []Group{
	{0x11EC, "X25519MLKEM768", "pq-hybrid", RiskGood,
		"ML-KEM-768 with X25519; RFC 10024. The NSA advisory points here for hybrids."},
	{0x11EB, "SecP256r1MLKEM768", "pq-hybrid", RiskGood,
		"ML-KEM-768 with P-256; the ML-KEM half carries the security."},
	{0x11ED, "SecP384r1MLKEM1024", "pq-hybrid", RiskGood,
		"ML-KEM-1024 with P-384; CNSA 2.0 security level."},
	{0x6399, "X25519Kyber768Draft00", "pq-hybrid-draft", RiskInterim,
		"Pre-standard Kyber draft. Not interoperable with ML-KEM; migrate to 0x11EC."},

	{0x0018, "secp384r1 (P-384)", "ecdh", RiskInterim,
		"Not flagged by the advisory. Usable as a bridge, but still quantum-vulnerable."},
	{0x0019, "secp521r1 (P-521)", "ecdh", RiskInterim,
		"Not flagged by the advisory. Usable as a bridge, but still quantum-vulnerable."},

	{0x001D, "x25519", "ecdh", RiskFlagged,
		"256-bit curve. Excluded from the advisory's approved list; inferred to be weakened."},
	{0x0017, "secp256r1 (P-256)", "ecdh", RiskFlagged,
		"256-bit curve. Excluded from the advisory's approved list; inferred to be weakened."},
	{0x001E, "x448", "ecdh", RiskInterim,
		"448-bit curve, outside the flagged range, but not NIST-approved either."},

	{0x0100, "ffdhe2048", "ffdhe", RiskFlagged,
		"Finite-field Diffie-Hellman; the advisory asks you to flag deprecated DH groups."},
	{0x0101, "ffdhe3072", "ffdhe", RiskFlagged,
		"Finite-field Diffie-Hellman; the advisory asks you to flag deprecated DH groups."},
	{0x0102, "ffdhe4096", "ffdhe", RiskFlagged,
		"Finite-field Diffie-Hellman; the advisory asks you to flag deprecated DH groups."},
}

type Finding struct {
	Surface string `json:"surface"` // "key-exchange" | "authentication" | "protocol"
	Risk    string `json:"risk"`
	Title   string `json:"title"`
	Detail  string `json:"detail"`
	Fix     string `json:"fix,omitempty"`
}

type Assessment struct {
	Host string `json:"host"`
	Port string `json:"port"`

	TLS13         bool     `json:"tls13"`
	PQKeyExchange bool     `json:"pq_key_exchange"`
	Offered       []string `json:"groups_supported"`
	Flagged       []string `json:"groups_flagged"`

	// Basis says what the verdict on hybrid key exchange rests on: accepted,
	// refused, passed-over or tls12. See basis.go.
	Basis string `json:"pq_basis,omitempty"`

	// Chosen is what the server did with a browser's hello, which offers a
	// hybrid and a classical key share together: "hybrid" or "classical".
	Chosen string `json:"pq_chosen,omitempty"`

	// Addresses and AddressesPQ say how many of the name's addresses answered,
	// the measured one included, and how many of those offer a hybrid group.
	// Set when more than one answered.
	Addresses   int `json:"addresses,omitempty"`
	AddressesPQ int `json:"addresses_pq,omitempty"`

	Chain []CertInfo `json:"chain,omitempty"`

	// Protocol is what the server does with older protocol versions. It is
	// asked for the web page only, and the grade does not use it.
	Protocol *Protocol `json:"protocol,omitempty"`

	Attribution Attribution `json:"attribution"`
	Canonical   Canonical   `json:"canonical"`

	// Regional is filled in by --regional: whether the answer holds when the
	// hostname is resolved as clients elsewhere in the world would resolve it.
	Regional *RegionalCheck `json:"regional,omitempty"`

	Grade string `json:"grade"`

	// ExposureYears is how long data recorded from this endpoint today stays
	// decryptable by a future adversary, given the retention you declared.
	ExposureYears float64 `json:"exposure_years"`

	Findings []Finding `json:"findings"`
}

// assess turns raw probe results into a grade, an exposure window and findings.
//
// The central asymmetry it encodes: confidentiality is retroactive, so a
// missing PQ key exchange puts every byte recorded today at risk forever.
// Authentication is not harvestable - a forged signature has to be used live -
// so weak signature algorithms are an urgent but not retroactive problem.
func assess(host, port string, supported []Group, tls13 bool, chain []CertInfo, retainYears float64) Assessment {
	a := Assessment{Host: host, Port: port, TLS13: tls13, Chain: chain, ExposureYears: 0}

	for _, g := range supported {
		a.Offered = append(a.Offered, g.Name)
		if g.Kind == "pq-hybrid" {
			a.PQKeyExchange = true
		}
		if g.Risk == RiskFlagged {
			a.Flagged = append(a.Flagged, g.Name)
		}
	}

	if !tls13 {
		a.Findings = append(a.Findings, Finding{
			Surface: "protocol", Risk: RiskCritical,
			Title:  "No TLS 1.3",
			Detail: "Hybrid post-quantum key exchange requires TLS 1.3. This endpoint cannot be made quantum-resistant as configured.",
			Fix:    "Enable TLS 1.3 on the terminator, then add X25519MLKEM768.",
		})
	}

	if a.PQKeyExchange {
		a.Findings = append(a.Findings, Finding{
			Surface: "key-exchange", Risk: RiskGood,
			Title:  "Post-quantum key exchange available",
			Detail: "Recorded traffic is protected against later decryption. In a hybrid group the ML-KEM half holds even if the elliptic-curve half falls, which is why this is the single highest-value change available.",
		})
	} else if tls13 {
		a.ExposureYears = retainYears
		a.Findings = append(a.Findings, Finding{
			Surface: "key-exchange", Risk: RiskCritical,
			Title:  "Classical-only key exchange: traffic is harvestable",
			Detail: "Everything captured from this endpoint today can be decrypted once a sufficient quantum computer exists. The advisory's stated reason for urgency is that adversaries are already collecting. Upgrading later does not protect copies already taken.",
			Fix:    "Add X25519MLKEM768 (RFC 10024). OpenSSL 3.5+ and Go 1.24+ offer it by default; nginx inherits it from the OpenSSL it is built against, and Caddy 2.10+ from Go.",
		})
	}

	if len(a.Flagged) > 0 {
		a.Findings = append(a.Findings, Finding{
			Surface: "key-exchange", Risk: RiskFlagged,
			Title:  "Key exchange uses curves the advisory excludes",
			Detail: "Offered: " + join(a.Flagged) + ". The 2 Dec 2026 advisory's inventory list approves only P-384 and P-521 among curves. Whether 256-bit curves are actually weakened is unconfirmed inference.",
			Fix:    "Prefer a hybrid group; keep P-384 rather than P-256 as the classical fallback.",
		})
	}

	// One finding for the whole chain: a chain is only as strong as its weakest
	// link, and repeating the same advice per certificate buries the point.
	if worstRisk, names := weakestLink(chain); worstRisk != "" {
		a.Findings = append(a.Findings, Finding{
			Surface: "authentication", Risk: worstRisk,
			Title: "Certificate chain is not quantum-resistant",
			Detail: names + ". Authentication is not harvestable - a forged signature has to be used live - so this is urgent rather than retroactive. " +
				"It is also the slower half of the migration: it needs reissued certificates and a trust anchor that is itself no longer vulnerable, " +
				"which is why the advisory offers RSA-3072 and P-384 roots as an interim step.",
			Fix: "Move private PKI to ML-DSA now. For WebPKI, track your CA's ML-DSA timeline and make sure your TLS and ACME stack can rotate without a code change.",
		})
	}

	a.Grade = grade(a, chain)
	return a
}

func grade(a Assessment, chain []CertInfo) string {
	if !a.TLS13 {
		return "F"
	}
	// A hybrid group the server accepts and then passes over protects nobody
	// who offers a classical one beside it, and every browser does.
	if !a.PQKeyExchange || a.Chosen == ChoseClassical {
		if len(a.Flagged) > 0 {
			return "D"
		}
		return "C"
	}
	// Protection that depends on which address a visitor is handed is not
	// protection the operator can count on.
	if a.Addresses > 1 && a.AddressesPQ < a.Addresses {
		return "C"
	}
	authOK := true
	for _, c := range chain {
		if c.Risk == RiskFlagged || c.Risk == RiskCritical {
			authOK = false
		}
	}
	if authOK {
		return "A"
	}
	return "B"
}

// weakestLink returns the worst risk in the chain and a human description of
// which certificates carry it.
func weakestLink(chain []CertInfo) (string, string) {
	worst := ""
	var names []string
	for _, c := range chain {
		if c.Risk == RiskGood || c.Risk == "" {
			continue
		}
		if worse(c.Risk, worst) {
			worst, names = c.Risk, nil
		}
		if c.Risk == worst {
			names = append(names, c.Role+" "+c.KeyType)
		}
	}
	if worst == "" {
		return "", ""
	}
	return worst, join(names)
}

func join(s []string) string {
	out := ""
	for i, v := range s {
		if i > 0 {
			out += ", "
		}
		out += v
	}
	return out
}
