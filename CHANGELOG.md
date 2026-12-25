# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.11.0] - 2026-12-26

### Added

- Device names. A device's card, the detailed table and `-json` (`name`) show what it calls itself, taken from its mDNS announcement or the host name in its DHCP request. Names appear without `-spoof`, once the device announces itself or joins the network. A nickname you set still wins.

### Fixed

- A device row keeps up when DHCP gives its IP address to another device: the MAC address and vendor used to stay those of the first one seen.
- Data race between two dashboard connections: a snapshot shared its devices and flows with the live state while it was being encoded.

## [0.10.0] - 2026-12-09

### Added

- SNI hostnames for HTTP/3. wtfi3 decrypts QUIC v1 and v2 client Initial packets on UDP 443 (their keys come from the connection ID in the header, RFC 9001 section 5.2), reassembles a ClientHello split across several packets, and reads its server name. Only the CRYPTO frames are kept, in memory and for at most about 25 seconds; no application data is decrypted. Before this, UDP 443 flows had no hostname, so HTTP/3 traffic (YouTube, Google, Cloudflare, and others) showed up as bare IPs unless a DNS answer happened to match.

### Changed

- Release binaries are built with Go 1.26.12, the latest patch release. govulncheck reports nothing reachable on 1.26.11 either. The minimum Go version for building from source is unchanged.

## [0.9.0] - 2026-11-25

### Added

- `-json` prints the aggregated metadata (devices, flows, DNS, SNI, Wi-Fi) as JSON instead of serving the dashboard, so a capture can be piped into `jq` or another tool. One-shot with `-r`; on Ctrl-C with a live capture. No dashboard is opened in this mode, so nothing is exposed over a socket.
- `-spoof` works on Linux. The default gateway comes from `/proc/net/route` (falling back to `ip route show default`), and IP forwarding is turned on through `/proc/sys/net/ipv4/ip_forward` (falling back to `sysctl`) and restored on exit. Not yet tested on a live Linux network.

### Fixed

- `-spoof` targets the default gateway of the capture interface instead of the first default route on the machine. On Linux it picks the lowest-metric default on `-i`; on macOS it asks `route -n get -ifscope <iface> default`. With two uplinks (say `eth0` and `wlan0`), `-i wlan0 -spoof` could previously poison toward `eth0`'s gateway.
- The Linux `ip route` fallback no longer gives up on an IPv6 `via` line before reaching the IPv4 default.
- Offline replay omits `self_ip` instead of reporting `"<nil>"`.

### Security

- Release binaries are built with Go 1.26.11, which fixes a Go standard library vulnerability reachable from wtfi3 on 1.26.10 (net/http: GO-2026-6859). The minimum Go version for building from source is unchanged.

## [0.8.0] - 2026-10-25

### Changed

- The dashboard listens on `127.0.0.1:8080` by default instead of `:8080`. It shows every device's DNS names and SNI without authentication, so it is no longer reachable from the network unless you pass `-listen` with a non-loopback address. wtfi3 logs a warning when the dashboard is exposed.

### Security

- While bound to loopback, the dashboard refuses requests whose `Host` header is not `localhost`, `127.0.0.1`, or `::1`. This stops a web page from reading `/api/state` through DNS rebinding.

## [0.7.1] - 2026-10-25

### Security

- Release binaries are built with Go 1.26.10, which fixes a Go standard library vulnerability reachable from wtfi3 on 1.26.9 (crypto/x509: GO-2026-6809, distrust of compromised intermediate certificates). The minimum Go version for building from source is unchanged.

## [0.7.0] - 2026-10-10

### Added

- `make demo` serves the dashboard on synthetic, ever-changing household traffic, without root or a network.

### Changed

- Redesigned the dashboard, using the way Little Snitch, Sniffnet, ntopng, Fing, Pi-hole, GlassWire, and Apple's App Privacy Report present network activity as reference. The simple view now has:
  - a one-sentence summary and four headline numbers;
  - a live device-to-service/tracker map whose lines animate while bytes flow;
  - a "what just happened" feed (new devices, activity changes, first data sent to a tracker, spikes), with the same events marked on the throughput graph;
  - device cards with a device-type icon you can correct, live up/down rates, a green/amber/red tracker badge, and service chips.
- Dark theme by default, with a light theme that follows the OS setting. Animations are disabled when the OS asks for reduced motion.
- Alexa, Amazon Music, and Amazon device telemetry are no longer classified as Amazon shopping.

### Fixed

- The periodic WiFi lookup runs on its own goroutine. A hung `iw` (up to about 12s on Linux) no longer delays flow eviction or shutdown.
- An access point offering only FT/PSK and FT/SAE is labelled mixed WPA2/WPA3 instead of WPA3-only.

## [0.6.0] - 2026-10-10

### Security

- Release binaries are built with Go 1.26.9, which fixes 7 Go standard library vulnerabilities reachable from wtfi3 on 1.26.8 (crypto/tls, net/http, net/textproto: GO-2026-6603, GO-2026-6607, GO-2026-6608, GO-2026-6611, GO-2026-6612, GO-2026-6613, GO-2026-6617). The minimum Go version for building from source is unchanged.

### Added

- The open-network warning now works on Linux. The security of the associated access point is read from `iw dev <if> scan dump` (open, WEP, WPA/WPA2/WPA3, OWE); when the access point is not in the scan cache the security stays unknown and no warning is shown.

## [0.5.1] - 2026-10-07

### Security

- Release binaries are built with Go 1.26.8. v0.5.0 and earlier were built with Go 1.25.0 and carried 22 reachable Go standard library vulnerabilities (crypto/tls, crypto/x509, encoding/asn1, net/http, net/url, and others). `go.mod` now pins `toolchain go1.26.8`; the minimum Go version for building from source is unchanged.
- Bumped `golang.org/x/net` to v0.56.0 (GO-2026-5942; not reachable from wtfi3).

### Added

- The dashboard header and startup log show the WiFi network the capture interface is on (SSID, BSSID), with a warning when the network is unencrypted (#9).
- New devices joining the LAN after startup are flagged with a `NEW` badge and a header alert (#11).
- The simple view names the trackers each device phones home to (Google Analytics, Firebase / Crashlytics, Meta Pixel, Sentry, Tuya cloud, and others) and counts them per device (#12).

### Changed

- **Breaking:** `-spoof` no longer runs on its own. ARP-spoof MITM now also requires `-i-own-this-network`, and `-spoof` alone exits with an error explaining why (#10). Add the flag to any script that uses `-spoof`.
- CI runs `govulncheck` on every push and pull request.

These features were merged after 0.5.0 and first shipped in this release. Given the `-spoof` change it should have been 0.6.0; it was tagged as a patch because it went out as a security rebuild.

## [0.5.0] - 2026-09-15

### Added

- IPv6 device attribution: hosts on any on-link IPv4 or IPv6 prefix are tracked, not just the primary IPv4 subnet. Link-local addresses are excluded so a device is not fragmented into multiple rows.
- README screenshots of the Simple and Detailed views.

### Changed

- The dashboard receives live updates over a Server-Sent Events stream (`/api/stream`) instead of polling, and falls back to polling `/api/state` if the stream is unavailable.
- ARP-spoof mode now fails with a clear error when the interface has no IPv4 address (ARP is IPv4-only).

## [0.4.0] - 2026-09-15

### Added

- Simple view: manual device nicknames (click "rename" on a card; stored per device in the browser).
- Simple view: a per-device recent-activity timeline showing what each device was doing over the last minute, colored by category.
- Expanded the service dictionary with new categories (AI assistants, search, news, maps, finance, food delivery) and many more services (ChatGPT, Claude, Gemini, ABEMA, Disney+, LINE, Zoom, PayPay, Uber Eats, and others).

### Changed

- The rename button uses event delegation instead of an inline `onclick`, so dashboard safety no longer depends on a device key's character set.

## [0.3.0] - 2026-09-14

### Added

- Simple view: a plain-language dashboard mode that groups each device's traffic into human-readable services and activity categories (video, shopping, email, social, and so on) by classifying DNS names and TLS SNI hostnames. Toggle between Simple and Detailed in the header.
- Claude review workflow that comments on pull requests.
- Homebrew install via `brew install kanywst/tap/wtfi3`.
- Status badges (CI, release, Go version, license) in the README.

### Fixed

- Simple view no longer claims an activity (for example "watching video") from a bare DNS lookup: the activity summary is drawn only from categories with transferred bytes, and DNS-only services are tagged as looked-up rather than used.

## [0.2.0] - 2026-09-14

### Added

- `hack/update-oui.sh` to regenerate the embedded MAC-vendor database reproducibly.
- Per-package unit tests (`tlsmeta`, `oui`, `aggregator`, `spoof`).

### Changed

- Restructured into layered `internal/` packages (`config`, `netinfo`, `capture`, `aggregator`, `spoof`, `oui`, `tlsmeta`, `web`) with `cmd/wtfi3` as a thin entry point. No behavior change.
- Lifecycle is now driven by `context.Context` cancelled on SIGINT/SIGTERM instead of ad-hoc channels.
- Configuration is passed as a struct instead of package-level flag globals.
- HTTP dashboard uses `*http.Server` with graceful `Shutdown`.
- Logging uses the structured `log/slog` package.

## [0.1.1] - 2026-09-14

### Added

- TCP/IP primer documentation (English and Japanese) for readers new to networking.

### Changed

- Removed hard-wrapping and em dashes from all Markdown docs.
- Bumped CI actions: `checkout`, `setup-go`, `upload-artifact`, `download-artifact`, and `golangci-lint-action` to their latest major versions.

## [0.1.0] - 2026-09-13

### Added

- Passive capture mode: your own traffic plus broadcast/multicast.
- ARP-spoof MITM mode (`-spoof`) to capture every LAN device's flows, with automatic IP-forwarding toggle and ARP-cache restoration on exit.
- Real-time dashboard with devices, top flows, DNS lookups, and a live throughput graph.
- Device attribution by LAN IP (correct under MITM MAC rewriting).
- Vendor identification from the embedded IEEE OUI database (~52k prefixes).
- Destination hostname resolution from DNS responses and TLS SNI.
- Offline replay of `.pcap` files (`-r`) with no root required.
- Optional packet dump to `.pcap` (`-w`) for analysis in Wireshark.
- Dashboard internationalization: English default with a Japanese toggle.

[Unreleased]: https://github.com/kanywst/wtfi3/compare/v0.11.0...HEAD
[0.11.0]: https://github.com/kanywst/wtfi3/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/kanywst/wtfi3/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/kanywst/wtfi3/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/kanywst/wtfi3/compare/v0.7.1...v0.8.0
[0.7.1]: https://github.com/kanywst/wtfi3/compare/v0.7.0...v0.7.1
[0.7.0]: https://github.com/kanywst/wtfi3/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/kanywst/wtfi3/compare/v0.5.1...v0.6.0
[0.5.1]: https://github.com/kanywst/wtfi3/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/kanywst/wtfi3/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/kanywst/wtfi3/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/kanywst/wtfi3/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/kanywst/wtfi3/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/kanywst/wtfi3/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/kanywst/wtfi3/releases/tag/v0.1.0
