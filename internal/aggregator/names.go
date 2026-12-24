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

// hostName is what a device calls itself, and where it said so.
type hostName struct {
	name string
	mdns bool
}

// Browsers hide a page's local IP behind a throwaway <uuid>.local name for
// WebRTC. It is announced like a real host name but says nothing about the
// device.
var uuidName = regexp.MustCompile(`(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// learnName records the name a device gives itself in a DHCP request or an
// mDNS announcement. Both are broadcast or multicast, so this works without
// -spoof. Names are keyed by MAC because a DHCP client has no IP address yet.
// Caller holds s.mu.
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
			s.setName(eth.SrcMAC, dhcpName(dhcp, eth.SrcMAC), false)
		}
	case udp.SrcPort == mdnsPort:
		// gopacket decodes port 53 as DNS, but not 5353.
		var dns layers.DNS
		if dns.DecodeFromBytes(udp.Payload, gopacket.NilDecodeFeedback) == nil && dns.QR {
			s.setName(eth.SrcMAC, mdnsName(&dns, srcIPOf(p)), true)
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
			if name := cleanName(full[:i]); name != "" && !uuidName.MatchString(name) {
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

// setName stores a name. An mDNS name is the one the owner set on the device,
// so a DHCP name (often just "iPhone") never replaces it.
func (s *State) setName(mac net.HardwareAddr, name string, mdns bool) {
	if name == "" || len(mac) != 6 {
		return
	}
	key := mac.String()
	old, known := s.names[key]
	if (known && old.mdns && !mdns) || (!known && len(s.names) >= maxNames) {
		return
	}
	s.names[key] = hostName{name: name, mdns: mdns}
}
