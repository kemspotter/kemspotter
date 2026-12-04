package scan

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"time"
)

type CertInfo struct {
	Role    string `json:"role"` // leaf | intermediate
	Subject string `json:"subject"`
	KeyType string `json:"key_type"`
	SigAlg  string `json:"signature_algorithm"`
	Risk    string `json:"risk"`
	Why     string `json:"why"`

	// Who issued it and when it is valid, as the certificate itself says.
	// Nothing here is checked against a clock or a list of trusted issuers.
	Issuer     string `json:"issuer,omitempty"`
	ValidFrom  string `json:"valid_from,omitempty"`  // UTC
	ValidUntil string `json:"valid_until,omitempty"` // UTC
}

// Handshake is what one completed TLS handshake showed.
type Handshake struct {
	Chain []CertInfo
	TLS13 bool

	// Version and Cipher are what the handshake settled on.
	Version uint16
	Cipher  uint16

	// NameOK reports whether the leaf certificate covers the name that was
	// asked for. It is not a trust decision: the chain is not validated and
	// expiry is not checked. It answers a narrower question that matters more
	// here, which is whether the server that answered is one that was set up
	// to serve this name at all. A network's notice page is not.
	NameOK bool
}

// FetchChain completes a real handshake to read the presented certificate
// chain. Verification is skipped on purpose: we are inventorying algorithms,
// not deciding whether to trust the peer.
func FetchChain(addr, sni string, timeout time.Duration) (Handshake, error) {
	d := newDialer(timeout)
	c, err := tls.DialWithDialer(d, "tcp", addr, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS10,
	})
	if err != nil {
		return Handshake{}, err
	}
	defer c.Close()

	st := c.ConnectionState()
	hs := Handshake{TLS13: st.Version == tls.VersionTLS13, Version: st.Version, Cipher: st.CipherSuite}
	if len(st.PeerCertificates) > 0 {
		hs.NameOK = st.PeerCertificates[0].VerifyHostname(sni) == nil
	}
	var out []CertInfo
	for i, crt := range st.PeerCertificates {
		role := "intermediate"
		if i == 0 {
			role = "leaf"
		}
		ci := CertInfo{
			Role:       role,
			Subject:    crt.Subject.CommonName,
			SigAlg:     crt.SignatureAlgorithm.String(),
			Issuer:     crt.Issuer.CommonName,
			ValidFrom:  crt.NotBefore.UTC().Format(time.RFC3339),
			ValidUntil: crt.NotAfter.UTC().Format(time.RFC3339),
		}
		ci.KeyType, ci.Risk, ci.Why = classifyKey(crt.PublicKey)
		if r, why := classifySigAlg(crt.SignatureAlgorithm); r != "" && worse(r, ci.Risk) {
			ci.Risk, ci.Why = r, why
		}
		out = append(out, ci)
	}
	hs.Chain = out
	return hs, nil
}

func classifyKey(pub any) (kind, risk, why string) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		kind = fmt.Sprintf("RSA-%d", bits)
		switch {
		case bits < 2048:
			return kind, RiskCritical, "Below the minimum size for any current use."
		case bits < 3072:
			return kind, RiskInterim, "The advisory names RSA-3072 as the base size for roots, with 2048 kept only for legacy support. Notably, RSA is not on the advisory's flag list."
		default:
			return kind, RiskInterim, "Acceptable as a bridge. Still quantum-vulnerable, and deprecated by NIST in 2030."
		}
	case *ecdsa.PublicKey:
		size := k.Curve.Params().BitSize
		kind = fmt.Sprintf("ECDSA %s", k.Curve.Params().Name)
		if size <= 256 {
			return kind, RiskFlagged, "A 256-bit curve, excluded from the advisory's approved list of P-384 and P-521."
		}
		return kind, RiskInterim, "Outside the flagged range. Still quantum-vulnerable."
	case ed25519.PublicKey:
		return "Ed25519", RiskFlagged, "EdDSA is named explicitly on the advisory's flag list, and Ed25519 is the only EdDSA variant in the NIST specifications."
	default:
		return "unknown", RiskInterim, "Key type not recognised by this build."
	}
}

func classifySigAlg(sa x509.SignatureAlgorithm) (risk, why string) {
	switch sa {
	case x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return RiskCritical, "Signed with a broken hash or a flagged algorithm."
	case x509.DSAWithSHA256:
		return RiskFlagged, "DSA is named explicitly on the advisory's flag list."
	case x509.PureEd25519:
		return RiskFlagged, "EdDSA is named explicitly on the advisory's flag list."
	case x509.ECDSAWithSHA256:
		return RiskFlagged, "ECDSA over a 256-bit curve sits outside the advisory's approved set."
	}
	return "", ""
}

var riskOrder = map[string]int{RiskGood: 0, RiskInterim: 1, RiskFlagged: 2, RiskCritical: 3, "": -1}

func worse(a, b string) bool { return riskOrder[a] > riskOrder[b] }
