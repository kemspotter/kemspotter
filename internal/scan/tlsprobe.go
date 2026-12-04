package scan

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// HelloRetryRequest is a ServerHello whose random field is this fixed value
// (RFC 8446 section 4.1.3). We use it to tell HRR apart from a real ServerHello.
var hrrRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

const (
	recHandshake = 0x16
	recAlert     = 0x15

	hsServerHello = 0x02

	extServerName        = 0x0000
	extSupportedGroups   = 0x000a
	extSignatureAlgs     = 0x000d
	extKeyShare          = 0x0033
	extSupportedVersions = 0x002b
)

// buf is a minimal big-endian writer with length-prefixed sections, which is
// all the TLS wire format needs.
type buf struct{ b []byte }

func (w *buf) u8(v uint8)   { w.b = append(w.b, v) }
func (w *buf) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *buf) raw(p []byte) { w.b = append(w.b, p...) }
func (w *buf) str(s string) { w.b = append(w.b, s...) }
func (w *buf) zeros(n int)  { w.b = append(w.b, make([]byte, n)...) }
func (w *buf) len() int     { return len(w.b) }
func (w *buf) patch(at int, n int, v int) {
	switch n {
	case 1:
		w.b[at] = byte(v)
	case 2:
		binary.BigEndian.PutUint16(w.b[at:], uint16(v))
	case 3:
		w.b[at] = byte(v >> 16)
		w.b[at+1] = byte(v >> 8)
		w.b[at+2] = byte(v)
	}
}

// section writes an n-byte length prefix, runs f, then backfills the length.
func (w *buf) section(n int, f func()) {
	at := w.len()
	w.zeros(n)
	start := w.len()
	f()
	w.patch(at, n, w.len()-start)
}

// clientHello builds a TLS 1.3 ClientHello that offers exactly one supported
// group and an empty key_share list. A server that supports the group must
// answer with a HelloRetryRequest naming it; one that does not must alert.
// This probes support without generating any key material.
func clientHello(sni string, group uint16) []byte {
	return buildHello(sni, []uint16{group}, nil)
}

// keyShare is one entry of a hello's key_share extension.
type keyShare struct {
	group uint16
	key   []byte
}

// Sizes in the X25519MLKEM768 client share (RFC 10024): an ML-KEM-768
// encapsulation key, which is 1152 bytes of packed coefficients and a 32-byte
// seed, followed by a 32-byte x25519 share.
const (
	mlkemCoefficientBytes = 1152
	mlkemModulus          = 3329
	hybridShareBytes      = mlkemCoefficientBytes + 32 + 32
)

// browserHello builds a hello shaped like a current browser's as far as key
// exchange goes: X25519MLKEM768 and x25519 both on offer, the hybrid first,
// with a key share for each, and the two NIST curves listed after them.
//
// The shares are placeholders. The ML-KEM half of the hybrid one is a
// well-formed ML-KEM-768 encapsulation key filled with random coefficients: it
// passes the checks a server makes on receipt (FIPS 203, section 7.2), and no
// private key for it exists anywhere. The x25519 values are real public
// values whose private halves are discarded as they are made. The server can
// answer the hello, nothing sent here could complete the handshake, and the
// connection is closed as soon as the server has said which group it picked.
func browserHello(sni string) []byte {
	hybrid := make([]byte, mlkemCoefficientBytes+32, hybridShareBytes)
	rand.Read(hybrid)
	// Coefficients are packed two to every three bytes, twelve bits each, and
	// each has to be below the modulus.
	for i := 0; i < mlkemCoefficientBytes; i += 3 {
		a := (uint16(hybrid[i]) | uint16(hybrid[i+1]&0x0f)<<8) % mlkemModulus
		b := (uint16(hybrid[i+1]>>4) | uint16(hybrid[i+2])<<4) % mlkemModulus
		hybrid[i] = byte(a)
		hybrid[i+1] = byte(a>>8) | byte(b&0x0f)<<4
		hybrid[i+2] = byte(b >> 4)
	}
	hybrid = append(hybrid, x25519Share()...)
	return buildHello(sni,
		[]uint16{0x11EC, 0x001D, 0x0017, 0x0018},
		[]keyShare{{0x11EC, hybrid}, {0x001D, x25519Share()}})
}

// x25519Share returns an x25519 public value, made the way a client makes
// one, and keeps nothing of the private half.
//
// Thirty-two random bytes would do by the letter of RFC 7748, and an earlier
// version sent exactly that. Some stacks check that a share is a point on the
// curve, though, and half of all 32-byte strings are not. In one run fifteen
// endpoints that accept the hybrid group answered the hello with an alert, and
// eight of them were on one vendor's edge. That was the placeholder being
// turned away. No browser would have been.
func x25519Share() []byte {
	if k, err := ecdh.X25519().GenerateKey(rand.Reader); err == nil {
		return k.PublicKey().Bytes()
	}
	base := make([]byte, 32) // the curve's base point, u = 9
	base[0] = 9
	return base
}

// buildHello builds a TLS 1.3 ClientHello that offers groups, most preferred
// first, and carries the given key shares.
func buildHello(sni string, offered []uint16, shares []keyShare) []byte {
	ch := &buf{}
	ch.u16(0x0303) // legacy_version

	var rnd [32]byte
	rand.Read(rnd[:])
	ch.raw(rnd[:])

	// legacy_session_id: non-empty for middlebox compatibility
	var sid [32]byte
	rand.Read(sid[:])
	ch.section(1, func() { ch.raw(sid[:]) })

	// cipher_suites: the three TLS 1.3 suites
	ch.section(2, func() {
		ch.u16(0x1301) // TLS_AES_128_GCM_SHA256
		ch.u16(0x1302) // TLS_AES_256_GCM_SHA384
		ch.u16(0x1303) // TLS_CHACHA20_POLY1305_SHA256
	})

	ch.section(1, func() { ch.u8(0x00) }) // legacy_compression_methods: null

	ch.section(2, func() { // extensions
		if sni != "" && net.ParseIP(sni) == nil {
			ch.u16(extServerName)
			ch.section(2, func() {
				ch.section(2, func() {
					ch.u8(0x00) // host_name
					ch.section(2, func() { ch.str(sni) })
				})
			})
		}

		ch.u16(extSupportedVersions)
		ch.section(2, func() {
			ch.section(1, func() { ch.u16(0x0304) }) // TLS 1.3
		})

		ch.u16(extSupportedGroups)
		ch.section(2, func() {
			ch.section(2, func() {
				for _, g := range offered {
					ch.u16(g)
				}
			})
		})

		// With no client shares at all, a server that supports a group has to
		// ask for one, in a HelloRetryRequest.
		ch.u16(extKeyShare)
		ch.section(2, func() {
			ch.section(2, func() {
				for _, sh := range shares {
					ch.u16(sh.group)
					ch.section(2, func() { ch.raw(sh.key) })
				}
			})
		})

		ch.u16(extSignatureAlgs)
		ch.section(2, func() {
			ch.section(2, func() {
				for _, sa := range []uint16{
					0x0403, 0x0503, 0x0603, // ecdsa_secp{256,384,521}r1_sha{256,384,512}
					0x0807,                 // ed25519
					0x0809, 0x080a, 0x080b, // rsa_pss_pss_sha{256,384,512}
					0x0804, 0x0805, 0x0806, // rsa_pss_rsae_sha{256,384,512}
					0x0401, 0x0501, 0x0601, // rsa_pkcs1_sha{256,384,512}
					0x0904, 0x0905, 0x0906, // ML-DSA-44 / -65 / -87
				} {
					ch.u16(sa)
				}
			})
		})
	})

	// Wrap in a handshake message, then a TLS record.
	hs := &buf{}
	hs.u8(0x01) // ClientHello
	hs.section(3, func() { hs.raw(ch.b) })

	rec := &buf{}
	rec.u8(recHandshake)
	rec.u16(0x0301)
	rec.section(2, func() { rec.raw(hs.b) })
	return rec.b
}

type probeResult struct {
	Supported bool
	TLS13     bool
	Note      string

	// Definitive marks an answer that came from the server rather than from a
	// timeout: a TLS alert, or a ServerHello below TLS 1.3. Such a negative
	// needs no confirming retry, which matters because retrying every negative
	// at a doubled deadline is the slowest thing a survey does.
	Definitive bool
}

func readRecord(c net.Conn) (byte, []byte, error) {
	var hdr [5]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := int(binary.BigEndian.Uint16(hdr[3:]))
	if n > 1<<14+256 {
		return 0, nil, errors.New("oversized TLS record")
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(c, body); err != nil {
		return 0, nil, err
	}
	return hdr[0], body, nil
}

// probeGroup opens one connection and reports whether the server accepts group.
func probeGroup(addr, sni string, group uint16, timeout time.Duration) probeResult {
	c, err := DialTimeout("tcp", addr, timeout)
	if err != nil {
		return probeResult{Note: "dial: " + err.Error()}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))

	if _, err := c.Write(clientHello(sni, group)); err != nil {
		return probeResult{Note: "write: " + err.Error()}
	}

	for {
		typ, body, err := readRecord(c)
		if err != nil {
			// A silent close is how some stacks refuse an unsupported group.
			return probeResult{Note: "no response"}
		}
		switch typ {
		case recAlert:
			// The server parsed the ClientHello and refused the group. That is
			// an answer, not a failure to get one.
			return probeResult{Note: alertName(body), Definitive: true}
		case recHandshake:
			if len(body) < 4 || body[0] != hsServerHello {
				return probeResult{Note: fmt.Sprintf("unexpected handshake 0x%02x", body[0])}
			}
			res := parseServerHello(body[4:], group)
			res.Definitive = true
			return res
		default:
			continue // skip ChangeCipherSpec and friends
		}
	}
}

// helloAnswer is what a server did with a browser's hello.
type helloAnswer struct {
	Group uint16 // the group named for the key exchange
	Named bool   // a TLS 1.3 ServerHello or HelloRetryRequest named Group
	Below bool   // the server answered with a ServerHello below TLS 1.3
}

// chosenGroup sends the browser's hello and reports which group the server
// picks for the key exchange when a hybrid and a classical group are both on
// offer. The zero answer means the server said nothing that can be read: an
// alert, silence, or something other than a ServerHello.
func chosenGroup(addr, sni string, timeout time.Duration) helloAnswer {
	c, err := DialTimeout("tcp", addr, timeout)
	if err != nil {
		return helloAnswer{}
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(timeout))

	if _, err := c.Write(browserHello(sni)); err != nil {
		return helloAnswer{}
	}
	for {
		typ, body, err := readRecord(c)
		if err != nil || typ == recAlert {
			return helloAnswer{}
		}
		if typ != recHandshake {
			continue
		}
		if len(body) < 4 || body[0] != hsServerHello {
			return helloAnswer{}
		}
		return readHelloAnswer(body[4:])
	}
}

// readHelloAnswer reads the key exchange group out of a ServerHello or a
// HelloRetryRequest.
func readHelloAnswer(sh []byte) helloAnswer {
	r := reader(sh)
	if _, ok := r.take(2 + 32); !ok { // legacy_version, random
		return helloAnswer{}
	}
	if _, ok := r.vector(1); !ok { // legacy_session_id_echo
		return helloAnswer{}
	}
	if _, ok := r.take(2 + 1); !ok { // cipher_suite, legacy_compression_method
		return helloAnswer{}
	}
	// A complete ServerHello from here on. Below TLS 1.3 it may carry no
	// extensions at all.
	var ans helloAnswer
	tls13, named := false, false
	if exts, ok := r.vector(2); ok {
		er := reader(exts)
		for {
			typ, ok := er.u16()
			if !ok {
				break
			}
			body, ok := er.vector(2)
			if !ok {
				break
			}
			br := reader(body)
			switch typ {
			case extSupportedVersions:
				v, ok := br.u16()
				tls13 = ok && v == 0x0304
			case extKeyShare:
				ans.Group, named = br.u16()
			}
		}
	}
	ans.Named = tls13 && named
	ans.Below = !tls13
	if !ans.Named {
		ans.Group = 0
	}
	return ans
}

func parseServerHello(sh []byte, want uint16) probeResult {
	r := reader(sh)
	if _, ok := r.u16(); !ok { // legacy_version
		return probeResult{Note: "truncated ServerHello"}
	}
	rnd, ok := r.take(32)
	if !ok {
		return probeResult{Note: "truncated ServerHello"}
	}
	isHRR := [32]byte(rnd) == hrrRandom

	if _, ok := r.vector(1); !ok { // legacy_session_id_echo
		return probeResult{Note: "truncated ServerHello"}
	}
	if _, ok := r.u16(); !ok { // cipher_suite
		return probeResult{Note: "truncated ServerHello"}
	}
	if _, ok := r.u8(); !ok { // legacy_compression_method
		return probeResult{Note: "truncated ServerHello"}
	}

	exts, ok := r.vector(2)
	if !ok {
		return probeResult{Note: "no extensions"}
	}

	res := probeResult{}
	er := reader(exts)
	for {
		typ, ok := er.u16()
		if !ok {
			break
		}
		body, ok := er.vector(2)
		if !ok {
			break
		}
		br := reader(body)
		switch typ {
		case extSupportedVersions:
			if v, ok := br.u16(); ok && v == 0x0304 {
				res.TLS13 = true
			}
		case extKeyShare:
			if g, ok := br.u16(); ok && isHRR {
				res.Supported = g == want
				if !res.Supported {
					res.Note = fmt.Sprintf("server chose 0x%04x instead", g)
				}
			}
		}
	}

	if !isHRR {
		res.Supported = false
		if !res.TLS13 {
			res.Note = "server fell back below TLS 1.3"
		} else if res.Note == "" {
			res.Note = "no HelloRetryRequest"
		}
	}
	return res
}

// reader is a bounds-checked big-endian cursor over a byte slice.
type reader []byte

func (r *reader) take(n int) ([]byte, bool) {
	if len(*r) < n {
		return nil, false
	}
	out := (*r)[:n]
	*r = (*r)[n:]
	return out, true
}

func (r *reader) u8() (uint8, bool) {
	b, ok := r.take(1)
	if !ok {
		return 0, false
	}
	return b[0], true
}

func (r *reader) u16() (uint16, bool) {
	b, ok := r.take(2)
	if !ok {
		return 0, false
	}
	return binary.BigEndian.Uint16(b), true
}

// vector reads an n-byte length prefix and then that many bytes.
func (r *reader) vector(n int) ([]byte, bool) {
	var ln int
	switch n {
	case 1:
		v, ok := r.u8()
		if !ok {
			return nil, false
		}
		ln = int(v)
	case 2:
		v, ok := r.u16()
		if !ok {
			return nil, false
		}
		ln = int(v)
	}
	return r.take(ln)
}

func alertName(body []byte) string {
	if len(body) < 2 {
		return "alert"
	}
	switch body[1] {
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 112:
		return "unrecognized_name"
	default:
		return fmt.Sprintf("alert %d", body[1])
	}
}
