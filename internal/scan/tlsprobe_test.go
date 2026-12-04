package scan

import (
	"encoding/binary"
	"testing"
)

// The ClientHello builder and the ServerHello parser are where a silent bug
// would corrupt every result in the survey rather than producing a visible
// error, so the wire format is asserted field by field.

// parseClientHello walks a built record independently of the builder, so a
// length-prefix mistake cannot cancel itself out.
func parseClientHello(t *testing.T, rec []byte) (groups []uint16, keyShareLen int, versions []uint16) {
	t.Helper()
	if len(rec) < 5 {
		t.Fatalf("record is %d bytes, too short for a header", len(rec))
	}
	if rec[0] != recHandshake {
		t.Errorf("record type = 0x%02x, want 0x16 (handshake)", rec[0])
	}
	if v := binary.BigEndian.Uint16(rec[1:3]); v != 0x0301 {
		t.Errorf("record version = 0x%04x, want 0x0301", v)
	}
	recLen := int(binary.BigEndian.Uint16(rec[3:5]))
	if recLen != len(rec)-5 {
		t.Fatalf("record length field = %d, actual payload = %d", recLen, len(rec)-5)
	}

	hs := rec[5:]
	if hs[0] != 0x01 {
		t.Errorf("handshake type = 0x%02x, want 0x01 (ClientHello)", hs[0])
	}
	hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	if hsLen != len(hs)-4 {
		t.Fatalf("handshake length field = %d, actual body = %d", hsLen, len(hs)-4)
	}

	r := reader(hs[4:])
	if v, ok := r.u16(); !ok || v != 0x0303 {
		t.Errorf("legacy_version = 0x%04x, want 0x0303", v)
	}
	if _, ok := r.take(32); !ok {
		t.Fatal("missing random")
	}
	sid, ok := r.vector(1)
	if !ok {
		t.Fatal("missing legacy_session_id")
	}
	if len(sid) != 32 {
		t.Errorf("session id is %d bytes; 32 is expected for middlebox compatibility", len(sid))
	}
	suites, ok := r.vector(2)
	if !ok || len(suites) == 0 {
		t.Fatal("missing cipher_suites")
	}
	if len(suites)%2 != 0 {
		t.Errorf("cipher_suites length %d is not even", len(suites))
	}
	comp, ok := r.vector(1)
	if !ok || len(comp) != 1 || comp[0] != 0x00 {
		t.Errorf("legacy_compression_methods = %v, want [0]", comp)
	}

	exts, ok := r.vector(2)
	if !ok {
		t.Fatal("missing extensions")
	}
	keyShareLen = -1
	er := reader(exts)
	for {
		typ, ok := er.u16()
		if !ok {
			break
		}
		body, ok := er.vector(2)
		if !ok {
			t.Fatalf("extension 0x%04x has a bad length prefix", typ)
		}
		br := reader(body)
		switch typ {
		case extSupportedGroups:
			g, ok := br.vector(2)
			if !ok {
				t.Fatal("supported_groups has a bad inner length")
			}
			for i := 0; i+1 < len(g); i += 2 {
				groups = append(groups, binary.BigEndian.Uint16(g[i:]))
			}
		case extKeyShare:
			ks, ok := br.vector(2)
			if !ok {
				t.Fatal("key_share has a bad inner length")
			}
			keyShareLen = len(ks)
		case extSupportedVersions:
			v, ok := br.vector(1)
			if !ok {
				t.Fatal("supported_versions has a bad inner length")
			}
			for i := 0; i+1 < len(v); i += 2 {
				versions = append(versions, binary.BigEndian.Uint16(v[i:]))
			}
		}
	}
	return groups, keyShareLen, versions
}

func TestClientHelloWireFormat(t *testing.T) {
	const want = 0x11EC // X25519MLKEM768
	groups, keyShareLen, versions := parseClientHello(t, clientHello("example.com", want))

	if len(groups) != 1 || groups[0] != want {
		t.Errorf("supported_groups = %#v, want exactly [0x%04x]", groups, want)
	}
	// The empty key_share is the entire mechanism: it is what forces the
	// server to answer with a HelloRetryRequest naming its chosen group.
	if keyShareLen != 0 {
		t.Errorf("client_shares length = %d, want 0 to force a HelloRetryRequest", keyShareLen)
	}
	if len(versions) != 1 || versions[0] != 0x0304 {
		t.Errorf("supported_versions = %#v, want [0x0304]", versions)
	}
}

// An IP literal must not appear in SNI, which is both invalid and a give-away
// that the scanner is confused about its target.
func TestClientHelloOmitsServerNameForIPLiteral(t *testing.T) {
	withName := clientHello("example.com", 0x001D)
	withIP := clientHello("93.184.216.34", 0x001D)
	if len(withIP) >= len(withName) {
		t.Errorf("IP literal produced a ClientHello of %d bytes, not smaller than %d for a hostname",
			len(withIP), len(withName))
	}
}

func TestClientHelloEveryGroupBuildsCleanly(t *testing.T) {
	for _, g := range Groups {
		gs, ksLen, _ := parseClientHello(t, clientHello("example.com", g.ID))
		if len(gs) != 1 || gs[0] != g.ID {
			t.Errorf("%s: supported_groups = %#v, want [0x%04x]", g.Name, gs, g.ID)
		}
		if ksLen != 0 {
			t.Errorf("%s: client_shares length = %d, want 0", g.Name, ksLen)
		}
	}
}

// serverHello assembles a response body as parseServerHello receives it: the
// handshake message with its 4-byte header already stripped.
func serverHello(random [32]byte, exts []byte) []byte {
	b := &buf{}
	b.u16(0x0303)
	b.raw(random[:])
	b.section(1, func() { b.zeros(32) }) // legacy_session_id_echo
	b.u16(0x1301)                        // cipher_suite
	b.u8(0x00)                           // legacy_compression_method
	b.section(2, func() { b.raw(exts) })
	return b.b
}

func extension(typ uint16, body []byte) []byte {
	b := &buf{}
	b.u16(typ)
	b.section(2, func() { b.raw(body) })
	return b.b
}

func u16bytes(v uint16) []byte {
	return []byte{byte(v >> 8), byte(v)}
}

func TestParseServerHelloAcceptsHelloRetryRequest(t *testing.T) {
	const g = 0x11EC
	exts := append(
		extension(extSupportedVersions, u16bytes(0x0304)),
		extension(extKeyShare, u16bytes(g))...,
	)
	res := parseServerHello(serverHello(hrrRandom, exts), g)

	if !res.Supported {
		t.Errorf("Supported = false for a HelloRetryRequest naming the requested group (note %q)", res.Note)
	}
	if !res.TLS13 {
		t.Error("TLS13 = false despite supported_versions carrying 0x0304")
	}
}

// A HelloRetryRequest naming a different group means the server did not accept
// the one offered, and must not be counted as support.
func TestParseServerHelloRejectsDifferentGroup(t *testing.T) {
	exts := append(
		extension(extSupportedVersions, u16bytes(0x0304)),
		extension(extKeyShare, u16bytes(0x0017))...,
	)
	res := parseServerHello(serverHello(hrrRandom, exts), 0x11EC)
	if res.Supported {
		t.Error("Supported = true although the server chose another group")
	}
	if res.Note == "" {
		t.Error("no Note explaining the mismatch")
	}
}

// A real ServerHello, rather than a retry, means the server ignored the empty
// key_share; it is not evidence that the group is supported.
func TestParseServerHelloRejectsRealServerHello(t *testing.T) {
	var notHRR [32]byte
	for i := range notHRR {
		notHRR[i] = byte(i)
	}
	exts := extension(extSupportedVersions, u16bytes(0x0304))
	res := parseServerHello(serverHello(notHRR, exts), 0x11EC)
	if res.Supported {
		t.Error("Supported = true for a ServerHello that was not a HelloRetryRequest")
	}
}

func TestParseServerHelloDetectsPreTLS13(t *testing.T) {
	var notHRR [32]byte
	res := parseServerHello(serverHello(notHRR, nil), 0x11EC)
	if res.TLS13 {
		t.Error("TLS13 = true with no supported_versions extension")
	}
	if res.Supported {
		t.Error("Supported = true for a pre-TLS 1.3 ServerHello")
	}
	if res.Note == "" {
		t.Error("no Note explaining the fallback")
	}
}

// Truncation is the normal case for a hostile or broken peer, and must not
// panic the scanner mid-survey.
func TestParseServerHelloSurvivesTruncation(t *testing.T) {
	exts := append(
		extension(extSupportedVersions, u16bytes(0x0304)),
		extension(extKeyShare, u16bytes(0x11EC))...,
	)
	full := serverHello(hrrRandom, exts)
	for n := 0; n <= len(full); n++ {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Fatalf("panic on %d-byte ServerHello: %v", n, r)
				}
			}()
			parseServerHello(full[:n], 0x11EC)
		}()
	}
}

func TestReaderBoundsChecks(t *testing.T) {
	r := reader([]byte{0x01, 0x02, 0x03})
	if _, ok := r.take(4); ok {
		t.Error("take(4) succeeded on a 3-byte slice")
	}
	if v, ok := r.u16(); !ok || v != 0x0102 {
		t.Errorf("u16() = (0x%04x, %v), want (0x0102, true)", v, ok)
	}
	if _, ok := r.u16(); ok {
		t.Error("second u16() succeeded with one byte left")
	}

	empty := reader(nil)
	if _, ok := empty.u8(); ok {
		t.Error("u8() succeeded on an empty slice")
	}
	if _, ok := empty.vector(2); ok {
		t.Error("vector(2) succeeded on an empty slice")
	}

	// A length prefix longer than the remaining bytes must fail rather than
	// read past the end.
	lying := reader([]byte{0x00, 0xFF, 0x01})
	if _, ok := lying.vector(2); ok {
		t.Error("vector(2) accepted a 255-byte length with 1 byte available")
	}
}

func TestBufSectionBackfillsLengths(t *testing.T) {
	b := &buf{}
	b.section(2, func() {
		b.u8(0xAA)
		b.section(1, func() { b.raw([]byte{0x01, 0x02, 0x03}) })
	})
	want := []byte{0x00, 0x05, 0xAA, 0x03, 0x01, 0x02, 0x03}
	if len(b.b) != len(want) {
		t.Fatalf("got %d bytes %v, want %d %v", len(b.b), b.b, len(want), want)
	}
	for i := range want {
		if b.b[i] != want[i] {
			t.Fatalf("got %v, want %v", b.b, want)
		}
	}
}

func TestAlertNames(t *testing.T) {
	cases := map[byte]string{40: "handshake_failure", 47: "illegal_parameter", 71: "insufficient_security"}
	for code, want := range cases {
		if got := alertName([]byte{0x02, code}); got != want {
			t.Errorf("alertName(%d) = %q, want %q", code, got, want)
		}
	}
	if got := alertName([]byte{0x02}); got != "alert" {
		t.Errorf("alertName of a truncated body = %q, want %q", got, "alert")
	}
}

// Every group in the table needs a distinct code point and a risk the verdict
// engine knows how to order, or findings silently go missing.
func TestGroupTableIsWellFormed(t *testing.T) {
	seen := map[uint16]string{}
	for _, g := range Groups {
		if prev, dup := seen[g.ID]; dup {
			t.Errorf("code point 0x%04x used by both %q and %q", g.ID, prev, g.Name)
		}
		seen[g.ID] = g.Name

		if _, ok := riskOrder[g.Risk]; !ok {
			t.Errorf("%s has risk %q, which riskOrder does not rank", g.Name, g.Risk)
		}
		if g.Why == "" {
			t.Errorf("%s has no explanation, so a finding about it would be unactionable", g.Name)
		}
	}
	// surveyGroups indexes into groups by position; if the table is reordered
	// the survey would silently probe classical groups as though they were
	// post-quantum.
	for i, g := range surveyGroups {
		if g.Kind != "pq-hybrid" && g.Kind != "pq-hybrid-draft" {
			t.Errorf("surveyGroups[%d] = %s has kind %q, not a hybrid", i, g.Name, g.Kind)
		}
	}
}
