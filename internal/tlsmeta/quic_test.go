package tlsmeta

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"
)

func readHex(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// Key derivation against RFC 9001 A.1 and RFC 9369 A.1.
func TestClientInitialKeys(t *testing.T) {
	dcid := mustHex("8394c8f03e515708")
	cases := []struct {
		version     uint32
		key, iv, hp string
	}{
		{0x00000001, "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"},
		{0x6b3343cf, "8b1a0bc121284290a29e0971b5cd045d", "91f73e2351d8fa91660e909f", "45b95e15235d6f45a6b19cbcb0294ba9"},
	}
	for _, c := range cases {
		key, iv, hp, err := clientInitialKeys(quicVersions[c.version], dcid)
		if err != nil {
			t.Fatal(err)
		}
		if hex.EncodeToString(key) != c.key || hex.EncodeToString(iv) != c.iv || hex.EncodeToString(hp) != c.hp {
			t.Errorf("version %#x: key=%x iv=%x hp=%x", c.version, key, iv, hp)
		}
	}
}

// The protected client Initial packets from RFC 9001 A.2 and RFC 9369 A.2.
func TestQUICSNIRFCVectors(t *testing.T) {
	for _, name := range []string{"rfc9001-client-initial.hex", "rfc9369-client-initial.hex"} {
		pkt := readHex(t, name)
		orig := append([]byte(nil), pkt...)
		if got := NewQUICSNI().Feed("f", pkt); got != "example.com" {
			t.Errorf("%s: SNI = %q, want example.com", name, got)
		}
		if string(pkt) != string(orig) {
			t.Errorf("%s: Feed modified the datagram", name)
		}
	}
}

func TestQUICSNIRejects(t *testing.T) {
	pkt := readHex(t, "rfc9001-client-initial.hex")
	tampered := append([]byte(nil), pkt...)
	tampered[len(tampered)-1] ^= 1 // breaks the AEAD tag
	unknown := append([]byte(nil), pkt...)
	unknown[4] = 0x02 // unknown version
	for name, b := range map[string][]byte{
		"nil":       nil,
		"short hdr": {0x40, 1, 2, 3, 4, 5, 6, 7, 8},
		"truncated": pkt[:100],
		"tampered":  tampered,
		"version":   unknown,
		"tls":       clientHello("example.com"),
	} {
		if got := NewQUICSNI().Feed("f", b); got != "" {
			t.Errorf("%s: SNI = %q, want empty", name, got)
		}
	}
}

// sealInitial builds a protected QUIC v1 client Initial packet carrying the
// given frames, the inverse of quicInitialCrypto.
func sealInitial(t *testing.T, dcid []byte, pn uint16, frames []byte) []byte {
	t.Helper()
	for len(frames) < 32 {
		frames = append(frames, 0) // PADDING, so the header protection sample exists
	}
	key, iv, hpKey, err := clientInitialKeys(quicVersions[1], dcid)
	if err != nil {
		t.Fatal(err)
	}
	length := 2 + len(frames) + 16
	hdr := []byte{0xc1, 0, 0, 0, 1, byte(len(dcid))} // long header, Initial, 2-byte packet number
	hdr = append(hdr, dcid...)
	hdr = append(hdr, 0, 0) // no source connection ID, no token
	hdr = append(hdr, byte(0x40|length>>8), byte(length))
	pnOff := len(hdr)
	hdr = binary.BigEndian.AppendUint16(hdr, pn)

	nonce := append([]byte(nil), iv...)
	nonce[10] ^= byte(pn >> 8)
	nonce[11] ^= byte(pn)
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	pkt := aead.Seal(append([]byte(nil), hdr...), nonce, frames, hdr)

	hp, _ := aes.NewCipher(hpKey)
	mask := make([]byte, 16)
	hp.Encrypt(mask, pkt[pnOff+4:pnOff+20])
	pkt[0] ^= mask[0] & 0x0f
	pkt[pnOff] ^= mask[1]
	pkt[pnOff+1] ^= mask[2]
	return pkt
}

func cryptoFrame(off int, data []byte) []byte {
	f := []byte{0x06, byte(0x80), 0, 0, 0, byte(0x40 | len(data)>>8), byte(len(data))}
	binary.BigEndian.PutUint32(f[1:5], uint32(off)|0x80000000) // 4-byte varint
	return append(f, data...)
}

// goClientHello returns the ClientHello that crypto/tls sends for QUIC. Its
// default key shares include X25519MLKEM768, so it does not fit in one
// Initial packet.
func goClientHello(t *testing.T, host string) []byte {
	t.Helper()
	c := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{ServerName: host, NextProtos: []string{"h3"}, MinVersion: tls.VersionTLS13}})
	c.SetTransportParameters([]byte{0x01, 0x01, 0x00}) // any bytes will do
	if err := c.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	var out []byte
	for {
		e := c.NextEvent()
		if e.Kind == tls.QUICNoEvent {
			break
		}
		if e.Kind == tls.QUICWriteData && e.Level == tls.QUICEncryptionLevelInitial {
			out = append(out, e.Data...)
		}
	}
	if len(out) < 4 || out[0] != 0x01 {
		t.Fatalf("no ClientHello from crypto/tls (%d bytes)", len(out))
	}
	return out
}

// A ClientHello split over two Initial packets, arriving tail first, with an
// ACK and PING mixed in, the way browsers send large ClientHellos.
func TestQUICSNIReassembly(t *testing.T) {
	ch := goClientHello(t, "www.youtube.com")
	if len(ch) < 1200 {
		t.Errorf("ClientHello is %d bytes; expected a post-quantum key share", len(ch))
	}
	dcid := mustHex("0011223344556677")
	// Cut through the middle of the host name so neither packet alone has it.
	half := bytes.Index(ch, []byte("www.youtube.com")) + 3
	if half < 3 {
		t.Fatal("host name not in the ClientHello")
	}

	var tail []byte
	tail = append(tail, 0x02, 0x00, 0x00, 0x00, 0x00) // ACK 0, no delay, no extra ranges
	tail = append(tail, cryptoFrame(half, ch[half:])...)
	tail = append(tail, 0x01) // PING
	var head []byte
	q := half / 2
	head = append(head, cryptoFrame(q, ch[q:half])...)
	head = append(head, cryptoFrame(0, ch[:q])...)

	s := NewQUICSNI()
	// Retransmissions must not count against the per-connection buffer cap.
	for i := 0; i < 2*quicMaxStream/len(tail); i++ {
		if got := s.Feed("f", sealInitial(t, dcid, uint16(1+i), tail)); got != "" {
			t.Fatalf("tail alone: SNI = %q, want empty", got)
		}
	}
	if c := s.conns["f|"+string(dcid)]; c == nil || c.size != len(ch)-half {
		t.Fatal("retransmitted CRYPTO frames were buffered twice")
	}
	if got := NewQUICSNI().Feed("f", sealInitial(t, dcid, 0, head)); got != "" {
		t.Fatalf("head alone: SNI = %q, want empty", got)
	}
	if got := s.Feed("other", sealInitial(t, dcid, 0, head)); got != "" {
		t.Fatalf("head under another scope: SNI = %q, want empty", got)
	}
	if got := s.Feed("f", sealInitial(t, dcid, 0, head)); got != "www.youtube.com" {
		t.Fatalf("SNI = %q, want www.youtube.com", got)
	}
	if _, ok := s.conns["f|"+string(dcid)]; ok {
		t.Fatal("connection state kept after the SNI was found")
	}
}

func TestQUICSNIBounded(t *testing.T) {
	s := NewQUICSNI()
	frag := cryptoFrame(100, []byte("x")) // never contiguous, so never completes
	for i := 0; i < quicMaxConns+10; i++ {
		dcid := []byte{byte(i >> 8), byte(i), 0, 0, 0, 0, 0, 0}
		s.Feed("f", sealInitial(t, dcid, 0, frag))
	}
	if len(s.conns) != quicMaxConns {
		t.Fatalf("tracking %d connections, want %d", len(s.conns), quicMaxConns)
	}
	if _, ok := s.conns["f|"+string([]byte{0, 0, 0, 0, 0, 0, 0, 0})]; ok {
		t.Fatal("oldest connection not evicted")
	}
}

func TestQUICSNIExpires(t *testing.T) {
	s := NewQUICSNI()
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	s.Feed("f", sealInitial(t, []byte{1, 2, 3, 4, 5, 6, 7, 8}, 0, cryptoFrame(100, []byte("x"))))
	now = now.Add(quicMaxAge + time.Second)
	s.Feed("f", sealInitial(t, []byte{9, 9, 9, 9, 9, 9, 9, 9}, 0, cryptoFrame(100, []byte("x"))))
	if len(s.conns) != 1 {
		t.Fatalf("tracking %d connections, want 1 (the stale one dropped)", len(s.conns))
	}
	now = now.Add(quicMaxAge + time.Second)
	s.Expire()
	if len(s.conns) != 0 {
		t.Fatalf("tracking %d connections after Expire, want 0", len(s.conns))
	}
}
