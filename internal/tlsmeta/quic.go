package tlsmeta

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"sort"
	"time"
)

// QUIC carries the TLS ClientHello in CRYPTO frames inside Initial packets.
// Initial packets are encrypted, but with keys derived from the destination
// connection ID in the clear header (RFC 9001 section 5.2), so any observer
// can decrypt them. Nothing after the Initial packets can be read.

type quicVersion struct {
	salt              []byte
	initialType       byte // long-header packet type bits for Initial
	keyLabel, ivLabel string
	hpLabel           string
}

var quicVersions = map[uint32]quicVersion{
	// QUIC v1, RFC 9000 / RFC 9001.
	0x00000001: {
		salt:        []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a},
		initialType: 0,
		keyLabel:    "quic key", ivLabel: "quic iv", hpLabel: "quic hp",
	},
	// QUIC v2, RFC 9369.
	0x6b3343cf: {
		salt:        []byte{0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9},
		initialType: 1,
		keyLabel:    "quicv2 key", ivLabel: "quicv2 iv", hpLabel: "quicv2 hp",
	},
}

// cryptoFrag is one CRYPTO frame: a slice of the TLS handshake stream.
type cryptoFrag struct {
	off  uint64
	data []byte
}

// expandLabel is HKDF-Expand-Label from RFC 8446 section 7.1 with an empty
// context.
func expandLabel(secret []byte, label string, n int) ([]byte, error) {
	full := "tls13 " + label
	info := make([]byte, 0, 4+len(full))
	info = append(info, byte(n>>8), byte(n), byte(len(full)))
	info = append(info, full...)
	info = append(info, 0)
	return hkdf.Expand(sha256.New, secret, string(info), n)
}

// clientInitialKeys derives the client's Initial AEAD key, IV, and header
// protection key from the destination connection ID. The connection ID comes
// from the network, so errors (FIPS 140-only mode rejects short secrets) are
// returned, never panicked on.
func clientInitialKeys(v quicVersion, dcid []byte) (key, iv, hp []byte, err error) {
	initial, err := hkdf.Extract(sha256.New, dcid, v.salt)
	if err != nil {
		return nil, nil, nil, err
	}
	client, err := expandLabel(initial, "client in", 32)
	if err != nil {
		return nil, nil, nil, err
	}
	if key, err = expandLabel(client, v.keyLabel, 16); err != nil {
		return nil, nil, nil, err
	}
	if iv, err = expandLabel(client, v.ivLabel, 12); err != nil {
		return nil, nil, nil, err
	}
	if hp, err = expandLabel(client, v.hpLabel, 16); err != nil {
		return nil, nil, nil, err
	}
	return key, iv, hp, nil
}

// varint reads a QUIC variable-length integer (RFC 9000 section 16).
func varint(b []byte) (v uint64, n int, ok bool) {
	if len(b) == 0 {
		return 0, 0, false
	}
	n = 1 << (b[0] >> 6)
	if len(b) < n {
		return 0, 0, false
	}
	v = uint64(b[0] & 0x3f)
	for _, c := range b[1:n] {
		v = v<<8 | uint64(c)
	}
	return v, n, true
}

// quicInitialCrypto decrypts the first packet of a UDP datagram if it is a
// client Initial packet, and returns its destination connection ID and the
// CRYPTO frames it carries. The datagram is not modified.
func quicInitialCrypto(b []byte) (dcid []byte, frags []cryptoFrag, ok bool) {
	if len(b) < 7 || b[0]&0x80 == 0 { // short header: not an Initial
		return nil, nil, false
	}
	v, known := quicVersions[binary.BigEndian.Uint32(b[1:5])]
	if !known || (b[0]>>4)&0x03 != v.initialType {
		return nil, nil, false
	}
	p := 5
	dl := int(b[p])
	p++
	if dl > 20 || len(b) < p+dl+1 {
		return nil, nil, false
	}
	dcid = b[p : p+dl]
	p += dl
	sl := int(b[p])
	p++
	if sl > 20 || len(b) < p+sl {
		return nil, nil, false
	}
	p += sl
	tokLen, n, ok := varint(b[p:])
	if !ok || uint64(len(b)-p-n) < tokLen {
		return nil, nil, false
	}
	p += n + int(tokLen)
	length, n, ok := varint(b[p:])
	if !ok {
		return nil, nil, false
	}
	p += n
	pnOff := p
	// Header protection samples 16 bytes starting 4 bytes after the packet
	// number offset; the payload must also hold the 16-byte AEAD tag.
	if length < 20 || uint64(len(b)-pnOff) < length {
		return nil, nil, false
	}
	end := pnOff + int(length)

	key, iv, hpKey, err := clientInitialKeys(v, dcid)
	if err != nil {
		return nil, nil, false
	}
	hp, err := aes.NewCipher(hpKey)
	if err != nil {
		return nil, nil, false
	}
	mask := make([]byte, aes.BlockSize)
	hp.Encrypt(mask, b[pnOff+4:pnOff+4+aes.BlockSize])

	first := b[0] ^ mask[0]&0x0f
	pnLen := int(first&0x03) + 1
	hdr := make([]byte, pnOff+pnLen)
	copy(hdr, b)
	hdr[0] = first
	nonce := append([]byte(nil), iv...)
	for i := 0; i < pnLen; i++ {
		hdr[pnOff+i] ^= mask[1+i]
		nonce[len(nonce)-pnLen+i] ^= hdr[pnOff+i]
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, false
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, false
	}
	plain, err := aead.Open(nil, nonce, b[pnOff+pnLen:end], hdr)
	if err != nil {
		return nil, nil, false
	}
	// Only copies of the CRYPTO frames survive; plain is dropped here.
	return append([]byte(nil), dcid...), cryptoFrames(plain), true
}

// cryptoFrames collects the CRYPTO frames of a decrypted Initial payload. It
// skips the other frames a client may put in an Initial packet and stops at
// the first frame it does not know.
func cryptoFrames(p []byte) []cryptoFrag {
	var out []cryptoFrag
	for len(p) > 0 {
		ft, n, ok := varint(p)
		if !ok {
			return out
		}
		p = p[n:]
		switch ft {
		case 0x00, 0x01: // PADDING, PING
		case 0x02, 0x03: // ACK, ACK with ECN counts
			// largest acknowledged, ack delay, then the range count
			if p = skipVarints(p, 2); p == nil {
				return out
			}
			count, n, ok := varint(p)
			if !ok || count > 256 {
				return out
			}
			p = p[n:]
			fields := 1 + 2*int(count) // first range, then gap/length pairs
			if ft == 0x03 {
				fields += 3
			}
			if p = skipVarints(p, fields); p == nil {
				return out
			}
		case 0x06: // CRYPTO
			off, n, ok := varint(p)
			if !ok {
				return out
			}
			p = p[n:]
			l, n, ok := varint(p)
			if !ok || uint64(len(p)-n) < l {
				return out
			}
			p = p[n:]
			// Copy, so the rest of the decrypted packet is not kept alive.
			out = append(out, cryptoFrag{off: off, data: append([]byte(nil), p[:l]...)})
			p = p[l:]
		case 0x1c: // CONNECTION_CLOSE
			return out
		default:
			return out
		}
	}
	return out
}

// skipVarints drops n varints from p, or returns nil if p is too short.
func skipVarints(p []byte, n int) []byte {
	for i := 0; i < n; i++ {
		_, k, ok := varint(p)
		if !ok {
			return nil
		}
		p = p[k:]
	}
	return p
}

const (
	quicMaxConns  = 256      // pending handshakes tracked at once
	quicMaxStream = 16 << 10 // CRYPTO bytes buffered per handshake
	// quicMaxAge drops a handshake whose ClientHello never completes. The
	// packets of one ClientHello leave the client back to back.
	quicMaxAge = 10 * time.Second
)

type quicConn struct {
	frags []cryptoFrag
	size  int
	seq   uint64
	added time.Time
}

// QUICSNI recovers SNI hostnames from QUIC client Initial packets. A
// ClientHello often spans several Initial packets (post-quantum key shares make
// it larger than one datagram) and browsers split and reorder its CRYPTO
// frames, so the stream is reassembled per connection before parsing. It is
// not safe for concurrent use.
type QUICSNI struct {
	conns map[string]*quicConn
	seq   uint64
	now   func() time.Time
}

// NewQUICSNI returns an empty reassembler.
func NewQUICSNI() *QUICSNI {
	return &QUICSNI{conns: map[string]*quicConn{}, now: time.Now}
}

// Feed takes one UDP payload sent by a client. scope separates connections
// that happen to pick the same connection ID (pass the flow key). It returns
// the SNI host once the server_name extension has arrived, and "" otherwise.
func (q *QUICSNI) Feed(scope string, datagram []byte) string {
	dcid, frags, ok := quicInitialCrypto(datagram)
	if !ok || len(frags) == 0 {
		return ""
	}
	q.Expire()
	now := q.now()
	k := scope + "|" + string(dcid)
	c := q.conns[k]
	if c == nil {
		if len(q.conns) >= quicMaxConns {
			q.evictOldest()
		}
		q.seq++
		c = &quicConn{seq: q.seq, added: now}
		q.conns[k] = c
	}
	for _, f := range frags {
		if c.has(f) { // retransmitted Initial
			continue
		}
		if f.off > quicMaxStream || c.size+len(f.data) > quicMaxStream {
			delete(q.conns, k)
			return ""
		}
		c.frags = append(c.frags, f)
		c.size += len(f.data)
	}

	hs := c.contiguous()
	if sni := clientHelloSNI(hs); sni != "" {
		delete(q.conns, k)
		return sni
	}
	// Not a ClientHello, or all of it is here without a usable server_name.
	if len(hs) >= 4 && (hs[0] != 0x01 || len(hs) >= 4+(int(hs[1])<<16|int(hs[2])<<8|int(hs[3]))) {
		delete(q.conns, k)
	}
	return ""
}

func (c *quicConn) has(f cryptoFrag) bool {
	for _, g := range c.frags {
		if g.off == f.off && len(g.data) == len(f.data) {
			return true
		}
	}
	return false
}

// contiguous returns the handshake stream from offset 0 up to the first gap.
func (c *quicConn) contiguous() []byte {
	sort.Slice(c.frags, func(i, j int) bool { return c.frags[i].off < c.frags[j].off })
	var out []byte
	for _, f := range c.frags {
		have := uint64(len(out))
		if f.off > have {
			break
		}
		if end := f.off + uint64(len(f.data)); end > have {
			out = append(out, f.data[have-f.off:]...)
		}
	}
	return out
}

// Expire drops handshakes older than quicMaxAge. Feed calls it; call it on a
// timer too, so nothing outlives the limit by much when the capture goes quiet.
func (q *QUICSNI) Expire() {
	now := q.now()
	for k, c := range q.conns {
		if now.Sub(c.added) > quicMaxAge {
			delete(q.conns, k)
		}
	}
}

func (q *QUICSNI) evictOldest() {
	var oldest string
	var min uint64
	for k, c := range q.conns {
		if oldest == "" || c.seq < min {
			oldest, min = k, c.seq
		}
	}
	delete(q.conns, oldest)
}
