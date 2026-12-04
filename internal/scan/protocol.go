package scan

import (
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"time"
)

// What a server does with the older ways of connecting.
//
// The grade is about one thing: whether traffic recorded from a browser today
// can be opened later. None of what is here changes it. It is asked for the
// web page, which shows a visitor everything a check can see, and it is left
// out of a survey, where four more connections to every site would buy
// nothing the survey reports.
//
// Each question is one handshake that offers a single protocol version, the
// way an old client would. "Accepted" is certain: the handshake completed.
// "Refused" means the server turned down what this program offered, which is
// every suite Go's TLS library has for that version. A server that keeps an
// old version alive only for suites that library lacks would be recorded as
// refusing it. No answer in time is recorded as unknown, never as a refusal.

const (
	sayAccepted = "accepted"
	sayRefused  = "refused"
	sayUnknown  = "unknown"
)

// Protocol is what the web page shows about protocol versions.
type Protocol struct {
	// Version and Cipher are what an ordinary handshake settled on.
	Version string `json:"version,omitempty"`
	Cipher  string `json:"cipher_suite,omitempty"`

	TLS12 string `json:"tls12"`
	TLS11 string `json:"tls11"`
	TLS10 string `json:"tls10"`

	// StaticRSA is whether, at TLS 1.2, the server accepts a key exchange in
	// which the client sends the secret under the server's RSA key. Nothing
	// about such a connection is forward secret.
	StaticRSA string `json:"static_rsa"`
}

// The key exchanges at TLS 1.2 and below that have no forward secrecy.
var staticRSASuites = []uint16{
	tls.TLS_RSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA256,
	tls.TLS_RSA_WITH_AES_128_CBC_SHA,
	tls.TLS_RSA_WITH_AES_256_CBC_SHA,
	tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
}

// suitesFor is every suite the TLS library has for one protocol version, the
// ones it no longer offers by default included. The question is whether the
// server accepts the version at all, so the offer is as wide as it can be.
func suitesFor(version uint16) []uint16 {
	var out []uint16
	for _, list := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, s := range list {
			for _, v := range s.SupportedVersions {
				if v == version {
					out = append(out, s.ID)
					break
				}
			}
		}
	}
	return out
}

// offerOnly makes one handshake that offers a single protocol version and the
// given suites, and says what the server did with it.
func offerOnly(addr, sni string, version uint16, suites []uint16, timeout time.Duration) string {
	c, err := tls.DialWithDialer(newDialer(timeout), "tcp", addr, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true, // nothing is trusted: the handshake is the answer
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       suites,
	})
	if err == nil {
		c.Close()
		return sayAccepted
	}
	// Not reaching the server, or not hearing from it in time, says nothing
	// about what it accepts.
	var timed net.Error
	if errors.As(err, &timed) && timed.Timeout() {
		return sayUnknown
	}
	var op *net.OpError
	if errors.As(err, &op) && op.Op == "dial" {
		return sayUnknown
	}
	return sayRefused
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return ""
}

// protocolOf asks the four questions at once. hs is the ordinary handshake
// the scan has already made.
func protocolOf(addr, sni string, hs Handshake, timeout time.Duration) *Protocol {
	p := &Protocol{Version: versionName(hs.Version)}
	if hs.Version != 0 {
		p.Cipher = tls.CipherSuiteName(hs.Cipher)
	}
	var wg sync.WaitGroup
	ask := func(into *string, version uint16, suites []uint16) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			*into = offerOnly(addr, sni, version, suites, timeout)
		}()
	}
	ask(&p.TLS12, tls.VersionTLS12, suitesFor(tls.VersionTLS12))
	ask(&p.TLS11, tls.VersionTLS11, suitesFor(tls.VersionTLS11))
	ask(&p.TLS10, tls.VersionTLS10, suitesFor(tls.VersionTLS10))
	ask(&p.StaticRSA, tls.VersionTLS12, staticRSASuites)
	wg.Wait()
	return p
}

// protocolFindings says what is worth changing among the older ways of
// connecting. They are listed after the findings the grade rests on.
func protocolFindings(p *Protocol) []Finding {
	var out []Finding
	var old []string
	if p.TLS10 == sayAccepted {
		old = append(old, "TLS 1.0")
	}
	if p.TLS11 == sayAccepted {
		old = append(old, "TLS 1.1")
	}
	if len(old) > 0 {
		out = append(out, Finding{
			Surface: "protocol", Risk: RiskFlagged,
			Title: "Retired TLS versions are still accepted",
			Detail: "The server completes a handshake at " + strings.Join(old, " and ") + ". " +
				"TLS 1.0 and TLS 1.1 were retired in 2021 (RFC 8996), and browsers no longer use them. " +
				"This does not change the grade, which is about traffic recorded from today's browsers.",
			Fix: "Set the server's minimum version to TLS 1.2.",
		})
	}
	if p.StaticRSA == sayAccepted {
		out = append(out, Finding{
			Surface: "protocol", Risk: RiskFlagged,
			Title: "A key exchange without forward secrecy is still accepted",
			Detail: "At TLS 1.2 the server accepts an RSA key exchange. A connection made that way can " +
				"be opened later by anyone who obtains the server's private key, and no quantum computer " +
				"is needed for it. Browsers ask for something better and get it, so this concerns old " +
				"clients. It does not change the grade.",
			Fix: "Remove the cipher suites whose names start with TLS_RSA_WITH, and keep the ECDHE ones.",
		})
	}
	return out
}
