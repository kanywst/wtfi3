# wtfi3

> [!NOTE]
> wtfi3 is archived and no longer maintained (2026-12-27). It sat too close to [wtfi2](https://github.com/kanywst/wtfi2), which finds where your Wi-Fi connection dies, and I am keeping that one. v0.11.0 is the last release. The Homebrew formula is deprecated but still installs. For traffic on your own machine, [sniffnet](https://github.com/GyulyVGC/sniffnet) is actively developed.

[![CI](https://github.com/kanywst/wtfi3/actions/workflows/ci.yml/badge.svg)](https://github.com/kanywst/wtfi3/actions/workflows/ci.yml) [![Release](https://img.shields.io/github/v/release/kanywst/wtfi3?sort=semver)](https://github.com/kanywst/wtfi3/releases/latest) [![Go version](https://img.shields.io/github/go-mod/go-version/kanywst/wtfi3)](go.mod) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**wtfi3** shows you who is talking to whom on a WiFi network you administer. Connect to your own network, run one binary, open a browser, and watch every device's flows, DNS lookups, destination hostnames, and bandwidth in real time.

It is a passive/metadata visualizer, not a wiretap: TLS payloads are never decrypted. The only thing it opens is a QUIC Initial packet, whose keys anyone can derive from the packet header, to read the HTTP/3 hostname. What you get is the shape of the traffic: endpoints, volume, protocols, DNS names, and TLS SNI hostnames.

[日本語版 README](README.ja.md) · [TCP/IP primer](docs/tcp-ip-primer.md) · [How it works (network internals)](docs/how-it-works.md)

## Screenshots

Simple view opens with a one-sentence summary of what the network is doing, a live map of which device is talking to which service or tracker (lines animate while bytes flow), an activity feed, and a card per device (screenshot from `make demo` with synthetic traffic):

<img src="docs/assets/wtfi3-simple.png" alt="wtfi3 Simple view" width="900">

Detailed view keeps the raw devices, top flows, and DNS lookups:

<img src="docs/assets/wtfi3-detailed.png" alt="wtfi3 Detailed view" width="900">

## What you can see

- **Devices**: every host on the LAN with IP, MAC, the name it gives itself (`Living-Room-TV`, from mDNS or its DHCP request), vendor (from the embedded IEEE OUI database), and up/down byte counts. Names show up without `-spoof`, once the device announces itself or joins the network.
- **Top flows**: source to destination, protocol, port, destination hostname (SNI, including HTTP/3 over QUIC), bytes, and packet counts.
- **DNS lookups**: which client resolved which name, and the answer.
- **Throughput**: a live bandwidth graph of the last two minutes.
- **New-device alerts**: a device that joins after wtfi3 has settled is flagged `NEW` on its card and counted in the header, so you notice an unfamiliar host appearing. The hosts already present at startup form the baseline and are not flagged.
- **The Wi-Fi you are on**: SSID and BSSID shown in the header when the capture interface is wireless, plus an open-network warning when the network is unencrypted. On Linux the security comes from the associated access point's entry in `iw dev <if> scan dump`; if that entry is not in the scan cache, the security is left unknown and no warning is shown. On macOS 14+ the SSID and BSSID are gated behind Location Services, so an unauthorized process sees `hidden (needs Location access)` instead of the name; the link state is still reported correctly.
- **Trackers a device phones home to**: the simple view names the operator behind common analytics, ad, attribution, crash-reporting, and IoT-telemetry endpoints (so `app-measurement.com` reads as `Google Analytics`, `tuyaus.com` as `Tuya cloud`), and shows how many distinct trackers each device contacted. The labels come from DNS/SNI only; TLS content is never decrypted.

## What you cannot see

- **Encrypted payloads.** HTTPS/TLS content stays encrypted. You can tell that a device is watching YouTube (from SNI/DNS), not which video.
- **Other devices' traffic without MITM.** On a switched network you only receive your own unicast plus broadcast/multicast. Seeing other devices requires the `-spoof` mode described below.

New to networking? Start with the [TCP/IP primer](docs/tcp-ip-primer.md), then read [how wtfi3 works](docs/how-it-works.md) for the full explanation with diagrams.

## Requirements

- macOS or Linux with `libpcap` available.
- Go 1.25+ to build.
- Root privileges for live capture (raw packet access). Offline replay needs no root.

## Install

### Homebrew

```bash
brew install kanywst/tap/wtfi3
```

### From source

```bash
git clone https://github.com/kanywst/wtfi3.git
cd wtfi3
make build
```

Or with the Go toolchain directly:

```bash
go build -o wtfi3 ./cmd/wtfi3
```

## Usage

```bash
# Passive: your own Mac's traffic plus broadcast/multicast only.
sudo ./wtfi3 -i en0

# ARP-spoof MITM: relay the LAN through this host to capture every device's flows.
# The -i-own-this-network acknowledgement is required; -spoof alone refuses to run.
sudo ./wtfi3 -i en0 -spoof -i-own-this-network

# Also dump raw packets for later analysis in Wireshark.
sudo ./wtfi3 -i en0 -spoof -i-own-this-network -w capture.pcap

# Offline replay of a saved capture (no root required).
./wtfi3 -r capture.pcap

# Headless: print the aggregated metadata as JSON and exit, no dashboard.
./wtfi3 -r capture.pcap -json | jq '.flows[] | {src, sni, bytes}'
```

Then open <http://localhost:8080>. The header has two toggles: a view toggle and a language toggle (English default, Japanese available).

- **Simple view** (default) groups each device's traffic into plain-language services and activity categories (video, shopping, email, social, AI, search, news, maps, finance, food, and so on). It has four parts:
  - A summary sentence and headline numbers: devices, current throughput, tracker companies, new devices.
  - A **live map** from devices to services and trackers. Line width is bytes so far, and a line animates while bytes are flowing. Hover a node to isolate its connections; click a device to jump to its card.
  - A **"what just happened" feed**: new devices, a device starting an activity, the first data sent to a tracker, throughput spikes. These events are also pinned on the throughput graph.
  - A **card per device** with a device-type icon (guessed from the name, vendor and traffic; click it to correct), live up/down rate, a tracker badge (green 0, amber 1 to 4, red 5 or more), a one-minute activity timeline, and service chips. Give a device a nickname with ✎.
- **Detailed view** shows the raw devices, top flows, and DNS tables.

The dashboard listens on `127.0.0.1` only, because it shows every device's DNS names and destinations without a password. While it is bound to loopback, requests whose `Host` header is not `localhost`, `127.0.0.1`, or `::1` are refused, so a web page cannot read it through DNS rebinding. To open it from another machine, prefer an SSH tunnel (`ssh -L 8080:127.0.0.1:8080 <host>`). `-listen 0.0.0.0:8080` exposes it to everyone who can reach the host, and wtfi3 logs a warning when you do.

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-i` | `en0` | Capture interface. |
| `-spoof` | `false` | ARP-spoof the LAN to capture other devices. Requires `-i-own-this-network`. |
| `-i-own-this-network` | `false` | Acknowledge you own or are authorized to test this network. Required for `-spoof`. |
| `-w` | (off) | Also write captured packets to this `.pcap` file. |
| `-r` | (off) | Read packets from a `.pcap` file instead of a live interface (no root). |
| `-json` | `false` | Print the aggregated state as JSON instead of serving the dashboard. One-shot with `-r`; on Ctrl-C with a live capture. |
| `-listen` | `127.0.0.1:8080` | Dashboard listen address. Loopback only by default; see below. |
| `-scan` | (auto) | Override the LAN CIDR scanned when spoofing. |
| `-snaplen` | `262144` | Capture snap length. |
| `-version` | | Print version and exit. |

## Legal and ethical use

ARP spoofing is an active man-in-the-middle attack. wtfi3 is passive by default; the `-spoof` mode stays off unless you pass both `-spoof` and the explicit `-i-own-this-network` acknowledgement, so it can never be armed by a stray flag. Run it only on networks you own or have explicit written authorization to test. Intercepting traffic on networks you do not control is illegal in most jurisdictions. The authors accept no liability for misuse.

## Development

```bash
make test         # run unit tests
make lint         # run golangci-lint
make build        # build with version stamp

# Run the dashboard on synthetic, ever-changing household traffic
# (no root, no network; reloads internal/web/index.html on every request):
make demo         # http://localhost:8099

# Regenerate a synthetic capture for offline testing:
go run hack/gensample.go /tmp/sample.pcap
./wtfi3 -r /tmp/sample.pcap

# Refresh the embedded MAC-vendor database (web/oui.tsv):
hack/update-oui.sh
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the commit convention and release process.

## License

[MIT](LICENSE)
