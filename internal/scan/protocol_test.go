package scan

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// rsaCert is a throwaway certificate with an RSA key, which is the only kind
// an RSA key exchange can use.
func rsaCert(t *testing.T, name string) tls.Certificate {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		Issuer:       pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(90 * 24 * time.Hour),
		DNSNames:     []string{name},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// tlsListener runs a TLS server that completes handshakes and does nothing
// else, and returns its address.
func tlsListener(t *testing.T, conf *tls.Config) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", conf)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(3 * time.Second))
				c.(*tls.Conn).Handshake()
			}()
		}
	}()
	return ln.Addr().String()
}

// A server set up the modern way refuses the retired versions and the key
// exchange without forward secrecy. One left as it was years ago accepts them.
func TestProtocolQuestions(t *testing.T) {
	cert := rsaCert(t, "site.example")
	modern := tlsListener(t, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	old := tlsListener(t, &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS10,
		CipherSuites: suitesFor(tls.VersionTLS12),
	})

	hs, err := FetchChain(modern, "site.example", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if got := protocolOf(modern, "site.example", hs, 3*time.Second); *got != (Protocol{
		Version: "TLS 1.3", Cipher: tls.CipherSuiteName(hs.Cipher),
		TLS12: sayAccepted, TLS11: sayRefused, TLS10: sayRefused, StaticRSA: sayRefused,
	}) {
		t.Errorf("a modern server: %+v", *got)
	}
	if !strings.HasPrefix(tls.CipherSuiteName(hs.Cipher), "TLS_") {
		t.Errorf("the handshake's suite has no name: %#x", hs.Cipher)
	}

	hs, err = FetchChain(old, "site.example", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	p := protocolOf(old, "site.example", hs, 3*time.Second)
	if p.TLS12 != sayAccepted || p.TLS11 != sayAccepted || p.TLS10 != sayAccepted || p.StaticRSA != sayAccepted {
		t.Errorf("an old server: %+v", *p)
	}

	// What gets said about each.
	if f := protocolFindings(&Protocol{TLS12: sayAccepted, TLS11: sayRefused, TLS10: sayRefused, StaticRSA: sayRefused}); len(f) != 0 {
		t.Errorf("a modern server has findings: %+v", f)
	}
	f := protocolFindings(p)
	if len(f) != 2 || !strings.Contains(f[0].Detail, "TLS 1.0 and TLS 1.1") || f[0].Fix == "" || !strings.Contains(f[1].Title, "forward secrecy") {
		t.Errorf("an old server's findings: %+v", f)
	}
	if f := protocolFindings(&Protocol{TLS11: sayAccepted, TLS10: sayUnknown}); len(f) != 1 || !strings.Contains(f[0].Detail, "at TLS 1.1.") {
		t.Errorf("a server that accepts TLS 1.1 alone: %+v", f)
	}
}

// No answer is not a refusal. A server that says nothing in time, and one
// that cannot be reached, are recorded as unknown.
func TestProtocolSilenceIsNotRefusal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close() // held open, and never answered
		}
	}()
	if got := offerOnly(ln.Addr().String(), "site.example", tls.VersionTLS12, suitesFor(tls.VersionTLS12), 300*time.Millisecond); got != sayUnknown {
		t.Errorf("a silent server = %s, want %s", got, sayUnknown)
	}

	gone, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := gone.Addr().String()
	gone.Close()
	if got := offerOnly(addr, "site.example", tls.VersionTLS12, suitesFor(tls.VersionTLS12), time.Second); got != sayUnknown {
		t.Errorf("a server that is not there = %s, want %s", got, sayUnknown)
	}
}

// The certificate's own dates and issuer are read with the rest of it.
func TestChainCarriesDatesAndIssuer(t *testing.T) {
	addr := tlsListener(t, &tls.Config{Certificates: []tls.Certificate{rsaCert(t, "site.example")}})
	hs, err := FetchChain(addr, "site.example", 3*time.Second)
	if err != nil || len(hs.Chain) != 1 {
		t.Fatalf("chain = %+v, %v", hs.Chain, err)
	}
	leaf := hs.Chain[0]
	from, e1 := time.Parse(time.RFC3339, leaf.ValidFrom)
	until, e2 := time.Parse(time.RFC3339, leaf.ValidUntil)
	if e1 != nil || e2 != nil || leaf.Issuer != "site.example" {
		t.Fatalf("leaf = %+v", leaf)
	}
	if days := until.Sub(from).Hours() / 24; days < 90 || days > 91 {
		t.Errorf("the certificate is valid for %.1f days, want 90", days)
	}
}

// The page is told each group's number on the wire and what kind it is.
func TestGroupsAreDescribed(t *testing.T) {
	rows := DescribeGroups([]string{"X25519MLKEM768", "x25519", "not a group"})
	if len(rows) != 2 || rows[0].ID != "0x11EC" || rows[0].Kind != "pq-hybrid" || rows[0].Risk != RiskGood || rows[0].Note == "" || rows[1].ID != "0x001D" {
		t.Errorf("rows = %+v", rows)
	}
}
