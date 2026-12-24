package aggregator

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"

	"wtfi3/internal/netinfo"
)

var (
	phoneMAC = net.HardwareAddr{0x3c, 0x22, 0xfb, 0xaa, 0xbb, 0xcc}
	bcastMAC = net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}
	mdnsMAC  = net.HardwareAddr{0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb}
	phoneIP4 = net.IPv4(192, 168, 0, 20).To4()
)

func udpPkt(t *testing.T, srcMAC, dstMAC net.HardwareAddr, srcIP, dstIP net.IP, sport, dport layers.UDPPort, payload gopacket.SerializableLayer) gopacket.Packet {
	t.Helper()
	eth := &layers.Ethernet{SrcMAC: srcMAC, DstMAC: dstMAC, EthernetType: layers.EthernetTypeIPv4}
	ip := &layers.IPv4{Version: 4, IHL: 5, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: srcIP, DstIP: dstIP}
	udp := &layers.UDP{SrcPort: sport, DstPort: dport}
	_ = udp.SetNetworkLayerForChecksum(ip)
	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}
	if err := gopacket.SerializeLayers(buf, opts, eth, ip, udp, payload); err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return gopacket.NewPacket(buf.Bytes(), layers.LayerTypeEthernet, gopacket.Default)
}

func dhcpRequest(t *testing.T, srcMAC, client net.HardwareAddr, name string) gopacket.Packet {
	t.Helper()
	d := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6, ClientHWAddr: client,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeRequest)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte(name)),
			layers.NewDHCPOption(layers.DHCPOptEnd, nil),
		},
	}
	return udpPkt(t, srcMAC, bcastMAC, net.IPv4zero.To4(), net.IPv4bcast.To4(), 68, 67, d)
}

func mdnsResponse(t *testing.T, name string, addr net.IP, ttl uint32) gopacket.Packet {
	t.Helper()
	d := &layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{
		{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN | 0x8000, TTL: ttl, IP: addr},
	}}
	return udpPkt(t, phoneMAC, mdnsMAC, phoneIP4, net.IPv4(224, 0, 0, 251).To4(), mdnsPort, mdnsPort, d)
}

// nameAfter feeds pkts and then ordinary traffic from the phone, and returns
// the name the phone ends up with.
func nameAfter(t *testing.T, spoof bool, pkts ...gopacket.Packet) string {
	t.Helper()
	self := testSelf()
	st := New(self, spoof, "test")
	for _, p := range pkts {
		st.Consume(p)
	}
	st.Consume(synthPkt(t, phoneMAC, self.MAC, phoneIP4, net.IPv4(93, 184, 216, 34).To4(), 443, []byte("x")))
	for _, d := range st.Snapshot().Devices {
		if d.IP == phoneIP4.String() {
			return d.Name
		}
	}
	t.Fatal("phone not in the snapshot")
	return ""
}

func TestDeviceNames(t *testing.T) {
	other := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x09}
	otherIP := net.IPv4(192, 168, 0, 99).To4()
	dhcp := func(name string) gopacket.Packet { return dhcpRequest(t, phoneMAC, phoneMAC, name) }
	mdns := func(name string) gopacket.Packet { return mdnsResponse(t, name, phoneIP4, 120) }

	tests := []struct {
		label string
		pkts  []gopacket.Packet
		want  string
	}{
		{"no name", nil, ""},
		{"dhcp", []gopacket.Packet{dhcp("iPhone")}, "iPhone"},
		{"dhcp with a trailing NUL", []gopacket.Packet{dhcp("printer\x00")}, "printer"},
		{"dhcp relayed for another client", []gopacket.Packet{dhcpRequest(t, phoneMAC, other, "tv")}, ""},
		{"mdns", []gopacket.Packet{mdns("Alices-iPhone.local")}, "Alices-iPhone"},
		{"mdns in any case", []gopacket.Packet{mdns("nas.LOCAL")}, "nas"},
		{"mdns for another address", []gopacket.Packet{mdnsResponse(t, "tv.local", otherIP, 120)}, ""},
		{"mdns goodbye", []gopacket.Packet{mdnsResponse(t, "tv.local", phoneIP4, 0)}, ""},
		{"mdns outside .local", []gopacket.Packet{mdns("example.com")}, ""},
		{"mdns WebRTC candidate", []gopacket.Packet{mdns("0b6f3c1e-8d2a-4c57-9f10-2f4b7c9d1e35.local")}, ""},
		{"mdns beats an earlier dhcp name", []gopacket.Packet{dhcp("iPhone"), mdns("Alices-iPhone.local")}, "Alices-iPhone"},
		{"mdns beats a later dhcp name", []gopacket.Packet{mdns("Alices-iPhone.local"), dhcp("iPhone")}, "Alices-iPhone"},
		{"a rename is picked up", []gopacket.Packet{mdns("old.local"), mdns("new.local")}, "new"},
		{"terminal escape", []gopacket.Packet{dhcp("a\x1b[31mb")}, ""},
		{"not UTF-8", []gopacket.Packet{dhcp("a\xff")}, ""},
		{"too long", []gopacket.Packet{dhcp(strings.Repeat("a", 64))}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			// Names come in broadcast and multicast frames, so -spoof, which
			// drops every frame not addressed to us, must not lose them.
			for _, spoof := range []bool{false, true} {
				if got := nameAfter(t, spoof, tt.pkts...); got != tt.want {
					t.Errorf("spoof=%v: name = %q, want %q", spoof, got, tt.want)
				}
			}
		})
	}
}

func TestNameTableIsBounded(t *testing.T) {
	st := New(&netinfo.Self{Name: "en0"}, false, "test")
	for i := range maxNames + 10 {
		mac := net.HardwareAddr{0x02, 0, 0, 0, byte(i >> 8), byte(i)}
		st.setName(mac, fmt.Sprintf("host-%d", i), false)
	}
	if len(st.names) != maxNames {
		t.Fatalf("names = %d, want %d", len(st.names), maxNames)
	}
	// A known device can still be renamed when the table is full.
	st.setName(net.HardwareAddr{0x02, 0, 0, 0, 0, 1}, "renamed", true)
	if got := st.names["02:00:00:00:00:01"].name; got != "renamed" {
		t.Fatalf("name = %q, want renamed", got)
	}
}
