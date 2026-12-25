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
	return mdnsFrom(t, phoneIP4, name, addr, ttl)
}

func mdnsFrom(t *testing.T, src net.IP, name string, addr net.IP, ttl uint32) gopacket.Packet {
	t.Helper()
	d := &layers.DNS{QR: true, AA: true, Answers: []layers.DNSResourceRecord{
		{Name: []byte(name), Type: layers.DNSTypeA, Class: layers.DNSClassIN | 0x8000, TTL: ttl, IP: addr},
	}}
	return udpPkt(t, phoneMAC, mdnsMAC, src, net.IPv4(224, 0, 0, 251).To4(), mdnsPort, mdnsPort, d)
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
		{"mdns random Android name", []gopacket.Packet{dhcp("Pixel-9"), mdns("Android_3f2a9c0e7b1d4e6f8a5b2c1d0e9f8a7b.local")}, "Pixel-9"},
		{"mdns bare Android name", []gopacket.Packet{mdns("Android.local")}, ""},
		{"mdns Android name with a counter", []gopacket.Packet{mdns("Android-2.local")}, ""},
		{"mdns name that only starts with Android", []gopacket.Packet{mdns("android-tv-box.local")}, "android-tv-box"},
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
		st.setName(fmt.Sprintf("mac-%d", i), "", fmt.Sprintf("host-%d", i), false)
	}
	if len(st.names) != maxNames {
		t.Fatalf("names = %d, want %d", len(st.names), maxNames)
	}
	// A known device can still be renamed when the table is full.
	st.setName("mac-1", "", "renamed", true)
	if got := st.names["mac-1"].name; got != "renamed" {
		t.Fatalf("name = %q, want renamed", got)
	}
}

// Devices behind a Wi-Fi repeater, or a bridged VM, share one MAC.
func TestNamesOfDevicesSharingAMAC(t *testing.T) {
	st := New(testSelf(), false, "test")
	vm := net.IPv4(192, 168, 0, 50).To4()
	st.Consume(mdnsFrom(t, phoneIP4, "laptop.local", phoneIP4, 120))
	st.Consume(mdnsFrom(t, vm, "ubuntu-vm.local", vm, 120))
	got := map[string]string{}
	for _, d := range st.Snapshot().Devices {
		got[d.IP] = d.Name
	}
	if got["192.168.0.20"] != "laptop" || got["192.168.0.50"] != "ubuntu-vm" {
		t.Fatalf("names = %v", got)
	}
}

// DHCP can hand an address to another device, which must not inherit the name.
func TestNameDoesNotOutliveTheLease(t *testing.T) {
	next := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x09}
	for _, name := range []string{"pixel-9", ""} {
		for _, spoof := range []bool{false, true} {
			self := testSelf()
			st := New(self, spoof, "test")
			out := net.IPv4(93, 184, 216, 34).To4()
			st.Consume(dhcpRequest(t, phoneMAC, phoneMAC, "iPhone"))
			st.Consume(mdnsResponse(t, "laptop.local", phoneIP4, 120))
			st.Consume(synthPkt(t, phoneMAC, self.MAC, phoneIP4, out, 443, []byte("x")))
			if got := st.Snapshot().Devices[0].Name; got != "laptop" {
				t.Fatalf("spoof=%v: name = %q, want laptop", spoof, got)
			}
			st.Consume(dhcpRequest(t, next, next, name))
			st.Consume(synthPkt(t, next, self.MAC, phoneIP4, out, 443, []byte("x")))
			if d := st.Snapshot().Devices[0]; d.Name != name || d.MAC != next.String() {
				t.Errorf("spoof=%v: got %q at %s, want %q at %s", spoof, d.Name, d.MAC, name, next)
			}
		}
	}
}

// The gateway can send a LAN host's packets on to another one. Those frames
// carry its MAC, which must not take over the host's row.
func TestForwardedFrameKeepsTheRow(t *testing.T) {
	self := testSelf()
	self.Gateway = net.IPv4(192, 168, 0, 1).To4()
	gwMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 0x01}
	st := New(self, false, "test")
	st.SetARP(self.Gateway, gwMAC)
	st.Consume(mdnsResponse(t, "laptop.local", phoneIP4, 120))
	for _, from := range []net.HardwareAddr{gwMAC, self.MAC} {
		st.Consume(synthPkt(t, from, self.MAC, phoneIP4, self.IP, 443, []byte("x")))
		if d := deviceAt(st, phoneIP4); d == nil || d.Name != "laptop" || d.MAC != phoneMAC.String() {
			t.Errorf("after a frame from %s: %+v", from, d)
		}
	}
}

func deviceAt(st *State, ip net.IP) *Device {
	for _, d := range st.Snapshot().Devices {
		if d.IP == ip.String() {
			return d
		}
	}
	return nil
}

// The HTTP handlers encode a snapshot after the lock is gone, so it must not
// change under them. Run with -race to see more than the values.
func TestSnapshotDoesNotShareState(t *testing.T) {
	st := New(testSelf(), false, "test")
	st.Consume(mdnsResponse(t, "old.local", phoneIP4, 120))
	snap := st.Snapshot()
	packets := snap.Flows[0].Packets
	st.Consume(mdnsResponse(t, "new.local", phoneIP4, 120))
	st.Snapshot()
	if snap.Devices[0].Name != "old" || snap.Devices[0].Packets != 1 || snap.Flows[0].Packets != packets {
		t.Fatalf("snapshot changed: %+v %+v", snap.Devices[0], snap.Flows[0])
	}
}
