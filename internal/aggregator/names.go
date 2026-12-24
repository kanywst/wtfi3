package aggregator

import (
	"bytes"
	"net"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	mdnsPort = 5353
	// maxNames bounds the name table: the MAC addresses in it come off the
	// wire, so anyone on the LAN could otherwise grow it without end.
	maxNames = 1024
	// maxNameLen is the longest DNS label, and so the longest host name.
	maxNameLen = 63
)

// hostName is what a device calls itself, where it said so, and the MAC address
// that said it.
type hostName struct {
	name string
	mac  string
	mdns bool
}

// throwawayName matches names that are announced like a real host name but say
// nothing about the device: the <uuid>.local a browser makes up to hide a
// page's local IP from WebRTC, and Android's "Android" or "Android_<uuid>",
// which is new every time the interface comes up.
var throwawayName = regexp.MustCompile(`(?i)^([0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|android(_[0-9a-f]{32}|-\d+)?)$`)

// learnName records the name a device gives itself in a DHCP request or an
// mDNS announcement. Announcements are multicast, and a client joining the
// network broadcasts its request, so this works without -spoof. Caller holds
// s.mu.
//
// A DHCP client has no IP address yet, so its name is keyed by MAC. An mDNS
// name is keyed by the IP it was checked against, because devices behind a
// Wi-Fi repeater share a MAC. A link-local source is not a device row of its
// own, so that one falls back to the MAC.
func (s *State) learnName(p gopacket.Packet, eth *layers.Ethernet) {
	if eth == nil {
		return
	}
	udp, ok := p.Layer(layers.LayerTypeUDP).(*layers.UDP)
	if !ok {
		return
	}
	switch {
	case udp.DstPort == 67:
		if dhcp, ok := p.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4); ok {
			mac := eth.SrcMAC.String()
			s.setName(mac, mac, dhcpName(dhcp, eth.SrcMAC), false)
		}
	case udp.SrcPort == mdnsPort:
		// gopacket decodes port 53 as DNS, but not 5353.
		var dns layers.DNS
		if dns.DecodeFromBytes(udp.Payload, gopacket.NilDecodeFeedback) == nil && dns.QR {
			src := srcIPOf(p)
			mac := eth.SrcMAC.String()
			key := mac
			if s.isLANHost(src) {
				key = src.String()
			}
			s.setName(key, mac, mdnsName(&dns, src), true)
		}
	}
}

// dhcpName is the host name option of a DHCP request sent by mac itself. A
// request forwarded by a relay carries another device's name and is ignored.
func dhcpName(d *layers.DHCPv4, mac net.HardwareAddr) string {
	if d.Operation != layers.DHCPOpRequest || !bytes.Equal(d.ClientHWAddr, mac) {
		return ""
	}
	for _, o := range d.Options {
		if o.Type == layers.DHCPOptHostname {
			return cleanName(string(o.Data))
		}
	}
	return ""
}

// mdnsName is the .local name that an mDNS response gives to the address it
// was sent from. Records for any other address are skipped: sleep proxies and
// reflectors announce names on behalf of other devices.
func mdnsName(dns *layers.DNS, src net.IP) string {
	for _, rrs := range [][]layers.DNSResourceRecord{dns.Answers, dns.Additionals} {
		for _, rr := range rrs {
			if rr.Type != layers.DNSTypeA && rr.Type != layers.DNSTypeAAAA {
				continue
			}
			if rr.TTL == 0 || !rr.IP.Equal(src) { // TTL 0 withdraws the name
				continue
			}
			full := strings.TrimSuffix(string(rr.Name), ".")
			i := len(full) - len(".local")
			if i <= 0 || !strings.EqualFold(full[i:], ".local") {
				continue
			}
			if name := cleanName(full[:i]); name != "" && !throwawayName.MatchString(name) {
				return name
			}
		}
	}
	return ""
}

func srcIPOf(p gopacket.Packet) net.IP {
	if ip4, ok := p.Layer(layers.LayerTypeIPv4).(*layers.IPv4); ok {
		return ip4.SrcIP
	}
	if ip6, ok := p.Layer(layers.LayerTypeIPv6).(*layers.IPv6); ok {
		return ip6.SrcIP
	}
	return nil
}

// cleanName rejects a name that is not printable text of a sane length. The
// device chose it, so it is untrusted input to the terminal and the dashboard.
func cleanName(name string) string {
	name = strings.TrimSpace(strings.TrimRight(name, "\x00")) // some clients send a trailing NUL
	if name == "" || len(name) > maxNameLen || !utf8.ValidString(name) {
		return ""
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return name
}

// setName stores a name that mac announced under a MAC or an IP address. An mDNS name is usually
// more specific than a DHCP one (often just "iPhone"), which never replaces it.
func (s *State) setName(key, mac, name string, mdns bool) {
	if name == "" {
		return
	}
	old, known := s.names[key]
	if (known && old.mdns && !mdns) || (!known && len(s.names) >= maxNames) {
		return
	}
	s.names[key] = hostName{name: name, mac: mac, mdns: mdns}
}

// nameOf is the name to show for a device. A name kept under its IP address
// counts only while the MAC that announced it still holds the address: DHCP can
// hand the address to another device. Caller holds s.mu.
func (s *State) nameOf(d *Device) string {
	if n, ok := s.names[d.IP]; ok && n.mac == d.MAC {
		return n.name
	}
	return s.names[d.MAC].name
}
