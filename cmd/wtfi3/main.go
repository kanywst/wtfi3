// Command wtfi3 visualizes the traffic on a WiFi network you administer.
//
// Usage:
//
//	sudo wtfi3 -i en0                      # passive
//	sudo wtfi3 -i en0 -spoof               # ARP-spoof MITM (own network only)
//	sudo wtfi3 -i en0 -spoof -w cap.pcap   # also dump packets for Wireshark
//	wtfi3 -r cap.pcap                       # offline replay (no root)
//	wtfi3 -r cap.pcap -json                  # headless: print metadata as JSON
//
// TLS payloads are never decrypted (QUIC Initial packets, whose keys are public,
// are opened only to read the SNI); only metadata (endpoints, volume, DNS, SNI)
// is shown at http://localhost:8080 (loopback only unless -listen says otherwise).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"wtfi3/internal/aggregator"
	"wtfi3/internal/capture"
	"wtfi3/internal/config"
	"wtfi3/internal/netinfo"
	"wtfi3/internal/spoof"
	"wtfi3/internal/web"
)

// version is injected at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := run(); err != nil {
		slog.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Parse(os.Args[1:])
	if err != nil {
		return err
	}
	if cfg.ShowVersion {
		fmt.Printf("wtfi3 %s\n", version)
		return nil
	}
	if !cfg.Offline() && os.Geteuid() != 0 {
		return fmt.Errorf("live capture requires root: sudo wtfi3 ...  (or use -r file.pcap)")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	self, err := netinfo.Lookup(cfg.Iface)
	if err != nil {
		if !cfg.Offline() {
			return fmt.Errorf("interface %s: %w", cfg.Iface, err)
		}
		self = &netinfo.Self{Name: cfg.Iface}
		slog.Warn("offline mode: interface unavailable, LAN attribution limited", "iface", cfg.Iface)
	}
	slog.Info("starting", "version", version, "iface", self.Name, "ip", ipStr(self.IP), "gateway", ipStr(self.Gateway))
	if w := self.WiFi; w != nil {
		switch {
		case !w.Connected:
			slog.Info("wifi", "associated", false)
		case w.Redacted:
			slog.Info("wifi", "associated", true, "ssid", "withheld by OS (grant Location access to see it)", "security", w.Security)
		default:
			slog.Info("wifi", "associated", true, "ssid", w.SSID, "bssid", w.BSSID, "security", w.Security)
		}
	}

	state := aggregator.New(self, cfg.Spoof, version)
	go state.EvictLoop(ctx)
	go state.SampleLoop(ctx)

	if cfg.Spoof && !cfg.Offline() {
		slog.Warn("ARP-spoof MITM armed: this actively rewrites ARP caches on " + self.Name +
			"; use only on a network you own or are authorized to test")
		sp, err := spoof.Start(ctx, self, cfg.ScanCIDR, state)
		if err != nil {
			return fmt.Errorf("spoof: %w", err)
		}
		defer sp.Stop()
	}

	// JSON mode is a one-shot, headless exporter: no dashboard, no DNS-name or
	// SNI leak over a socket. It replays or captures, then writes the aggregated
	// snapshot to stdout as JSON. With -r it stops when the file is drained; on a
	// live capture it runs until Ctrl-C and emits what it has.
	if cfg.JSONOut {
		capErr := make(chan error, 1)
		go func() {
			capErr <- capture.Run(ctx, capture.Options{
				Iface: cfg.Iface, Snaplen: cfg.Snaplen, ReadFile: cfg.ReadFile, PcapOut: cfg.PcapOut,
			}, state)
		}()
		var capResult error
		select {
		case capResult = <-capErr:
		case <-ctx.Done():
		}
		if capResult != nil {
			return capResult
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(state.Snapshot()); err != nil {
			return fmt.Errorf("encode snapshot: %w", err)
		}
		return nil
	}

	srv := web.New(cfg.Listen, state)
	srvErr := srv.Start()
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	slog.Info("dashboard serving", "addr", cfg.Listen, "spoof", cfg.Spoof)
	if !web.IsLoopback(cfg.Listen) {
		slog.Warn("dashboard is reachable from the network; anyone who can connect sees every captured device, DNS name, and SNI", "addr", cfg.Listen)
	}

	capErr := make(chan error, 1)
	go func() {
		capErr <- capture.Run(ctx, capture.Options{
			Iface: cfg.Iface, Snaplen: cfg.Snaplen, ReadFile: cfg.ReadFile, PcapOut: cfg.PcapOut,
		}, state)
	}()

	select {
	case err := <-srvErr:
		return fmt.Errorf("dashboard: %w", err)
	case err := <-capErr:
		if err != nil {
			return err
		}
		if cfg.Offline() && ctx.Err() == nil {
			slog.Info("finished replay; dashboard still serving (Ctrl-C to quit)", "addr", cfg.Listen)
			<-ctx.Done()
		}
		return nil
	case <-ctx.Done():
		return nil
	}
}

func ipStr(ip net.IP) string {
	if ip == nil {
		return ""
	}
	return ip.String()
}
