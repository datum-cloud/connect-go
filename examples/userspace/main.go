// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Userspace is an example of a client that reaches a Datum gVPC without a
// TUN interface, root or administrator rights. It runs a connect.Client on
// a netstack.Device, the SDK's userspace network stack, applies the
// network of each Up and Fallback event to the device, and then reaches
// workloads in the VPC through it: it pings an address, opens a TCP
// connection, and fetches a URL. Only this program's own connections use
// the tunnel; the host's network is unchanged.
//
// It shows the pieces an application that embeds the client wires
// together: connect.New with a grant or a Connector key, netstack.New for
// the device, the Events loop that calls Device.Apply, and
// Device.DialContext as an http.Transport's dialer.
//
//	go run ./examples/userspace -authority gateway.example.com -vpc tenant/vpc \
//	    -connector-key-file connector.key -to 2001:db8:1::10 \
//	    -dns 2001:db8:1::53 -url http://app.example.com/
//
// It exits 0 when every check it ran succeeded.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/examples/internal/cli"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netstack"
)

// Exit codes, as the tunnel example uses them.
const (
	exitFailed       = 1 // the network setup or a check failed
	exitConfig       = 2 // bad flags or configuration
	exitRevoked      = 3 // the credential stays refused
	exitReplaced     = 4 // another session took over the connector
	exitIncompatible = 5 // the provider does not support the contract version
)

// checks are what the example does through the tunnel once it is up.
type checks struct {
	to      netip.Addr // ping it, when valid
	count   int        // echo requests to send
	dial    string     // open a TCP connection to this host:port, when set
	url     string     // GET it, when set
	timeout time.Duration
}

func (c checks) any() bool { return c.to.IsValid() || c.dial != "" || c.url != "" }

func main() {
	os.Exit(run())
}

func run() int {
	var f cli.Flags
	fs := flag.NewFlagSet("userspace", flag.ExitOnError)
	f.Register(fs)
	to := fs.String("to", os.Getenv("MASQUE_PROBE_TO"), "gVPC IPv6 address to ping ($MASQUE_PROBE_TO)")
	count := fs.Int("count", 3, "echo requests to send to -to")
	dial := fs.String("dial", os.Getenv("MASQUE_DIAL"), "host:port in the VPC to open a TCP connection to ($MASQUE_DIAL)")
	url := fs.String("url", os.Getenv("MASQUE_URL"), "http:// or https:// URL in the VPC to GET ($MASQUE_URL)")
	dns := fs.String("dns", os.Getenv("MASQUE_DNS_SERVERS"), "comma-separated IPv6 addresses of DNS servers in the VPC, for names in -dial and -url ($MASQUE_DNS_SERVERS)")
	allowedRoutes := fs.String("allow-route", os.Getenv("MASQUE_ALLOWED_ROUTES"), "comma-separated IPv6 prefixes the provider may route; optional ($MASQUE_ALLOWED_ROUTES)")
	allowedAddresses := fs.String("allow-address", os.Getenv("MASQUE_ALLOWED_ADDRESSES"), "comma-separated IPv6 prefixes the provider may assign an address from; optional ($MASQUE_ALLOWED_ADDRESSES)")
	timeout := fs.Duration("timeout", 30*time.Second, "how long to wait for the tunnel to come up, and how long each check may take")
	_ = fs.Parse(os.Args[1:])

	c := checks{count: *count, dial: *dial, url: *url, timeout: *timeout}
	if *to != "" {
		a, err := netip.ParseAddr(*to)
		if err != nil || !a.Is6() || a.Is4In6() {
			return configError("-to must be an IPv6 address")
		}
		c.to = a
	}
	if !c.any() {
		return configError("nothing to do: set -to, -dial or -url")
	}
	if c.count < 1 || c.timeout <= 0 {
		return configError("-count and -timeout must be positive")
	}
	opts := netstack.Options{}
	for _, v := range strings.Split(*dns, ",") {
		if v = strings.TrimSpace(v); v == "" {
			continue
		}
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is6() || a.Is4In6() {
			return configError(fmt.Sprintf("-dns: %q is not an IPv6 address", v))
		}
		opts.DNSServers = append(opts.DNSServers, a)
	}

	s, err := f.Settings()
	if err != nil {
		return configError(err.Error())
	}
	// Without a policy the device accepts any assignment and routes: they
	// steer only this program's connections. With one, it and the
	// client check them as the tunnel example does.
	if *allowedRoutes != "" || *allowedAddresses != "" {
		policy, err := cli.RoutePolicy(*allowedRoutes, *allowedAddresses)
		if err != nil {
			return configError(err.Error())
		}
		opts.Policy = &policy
		s.Masque.AssignmentPolicy = &masque.AssignmentPolicy{AllowedPrefixes: policy.AllowedAddressPrefixes}
	}

	client, err := connect.New(connect.Config{MASQUE: s.Masque, Credential: cli.Tag(s.Credential), Logger: s.Logger})
	if err != nil {
		return configError(err.Error())
	}
	dev, err := netstack.New(opts)
	if err != nil {
		return configError(err.Error())
	}
	defer dev.Close() // the device is the application's; the client never closes it

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return session(ctx, client, dev, c, s.Logger, os.Stdout)
}

func configError(msg string) int {
	fmt.Fprintln(os.Stderr, "userspace:", msg)
	return exitConfig
}

// session runs client on dev, applies each network it reports, runs the
// checks once the tunnel is first up, and returns the exit code: 0 when
// the checks pass or ctx ends first. It gives up with exitFailed when the
// tunnel isn't up within c.timeout.
func session(ctx context.Context, client *connect.Client, dev *netstack.Device, c checks, log *slog.Logger, out io.Writer) int {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- client.Run(ctx, dev) }()

	started := false
	checksDone := make(chan bool, 1)
	// The client retries most failures for as long as Run lasts, so bound
	// the wait for the first network.
	firstUp := time.NewTimer(c.timeout)
	defer firstUp.Stop()
	stopRun := func() {
		cancel()
		<-runErr
		if started {
			<-checksDone
		}
	}
	for {
		select {
		case err := <-runErr:
			cancel()
			if started {
				<-checksDone
			}
			switch {
			case err == nil:
				return 0 // stopped by a signal
			case errors.Is(err, connect.ErrRevoked):
				log.Error("stopped: the provider refused the credential", "err", cli.DownText(err))
				return exitRevoked
			case errors.Is(err, connect.ErrReplaced):
				log.Error("stopped: another session took over the connector", "err", err)
				return exitReplaced
			case errors.Is(err, connect.ErrIncompatibleContract):
				log.Error("stopped: the provider does not support this SDK's contract version", "version", connect.ContractVersion, "err", err)
				return exitIncompatible
			}
			log.Error("stopped", "err", cli.DownText(err))
			return exitFailed
		case <-firstUp.C:
			log.Error("the tunnel did not come up in time", "timeout", c.timeout)
			stopRun()
			return exitFailed
		case ok := <-checksDone:
			cancel()
			<-runErr
			if !ok {
				return exitFailed
			}
			return 0
		case ev := <-client.Events():
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				if err := dev.Apply(ev.Network); err != nil {
					log.Error("apply network", "err", err)
					stopRun()
					return exitFailed
				}
				log.Info("network applied", "state", ev.State, "transport", ev.Path.Transport,
					"address", ev.Network.Address, "routes", ev.Network.Routes)
				if !started {
					started = true
					firstUp.Stop()
					go func() { checksDone <- runChecks(ctx, dev, c, out) }()
				}
			case connect.StateDown:
				// The device keeps its address while the client
				// reconnects, so open connections carry on afterwards.
				log.Warn("tunnel down, reconnecting", "err", cli.DownText(ev.Err))
			}
		}
	}
}

// runChecks runs every check that c sets, writes each result to out, and
// reports whether all of them passed.
func runChecks(ctx context.Context, dev *netstack.Device, c checks, out io.Writer) bool {
	ok := true
	if c.to.IsValid() {
		ok = ping(ctx, dev, c, out) && ok
	}
	if c.dial != "" {
		ok = dialTCP(ctx, dev, c, out) && ok
	}
	if c.url != "" {
		ok = get(ctx, dev, c, out) && ok
	}
	return ok
}

// ping sends c.count echo requests to c.to and passes when any is answered.
func ping(ctx context.Context, dev *netstack.Device, c checks, out io.Writer) bool {
	replies := 0
	for seq := 1; seq <= c.count; seq++ {
		pctx, cancel := context.WithTimeout(ctx, c.timeout)
		rtt, err := dev.Ping(pctx, c.to)
		cancel()
		if err != nil {
			fmt.Fprintf(out, "ping %s: seq=%d: %v\n", c.to, seq, err)
		} else {
			replies++
			fmt.Fprintf(out, "ping %s: seq=%d time=%v\n", c.to, seq, rtt.Round(time.Microsecond))
		}
		if ctx.Err() != nil {
			break
		}
	}
	fmt.Fprintf(out, "ping %s: %d of %d replies\n", c.to, replies, c.count)
	return replies > 0
}

// dialTCP opens a TCP connection to c.dial through the tunnel and closes
// it.
func dialTCP(ctx context.Context, dev *netstack.Device, c checks, out io.Writer) bool {
	dctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	conn, err := dev.DialContext(dctx, "tcp", c.dial)
	if err != nil {
		fmt.Fprintf(out, "dial %s: %v\n", c.dial, err)
		return false
	}
	fmt.Fprintf(out, "dial %s: connected to %s from %s\n", c.dial, conn.RemoteAddr(), conn.LocalAddr())
	_ = conn.Close()
	return true
}

// get fetches c.url through the tunnel and passes on a status below 400.
// Its connections, and its name lookups, go through the device.
func get(ctx context.Context, dev *netstack.Device, c checks, out io.Writer) bool {
	transport := &http.Transport{DialContext: dev.DialContext}
	defer transport.CloseIdleConnections()
	web := &http.Client{Transport: transport, Timeout: c.timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url, nil)
	if err != nil {
		fmt.Fprintf(out, "GET %s: %v\n", c.url, err)
		return false
	}
	resp, err := web.Do(req)
	if err != nil {
		fmt.Fprintf(out, "GET %s: %v\n", c.url, err)
		return false
	}
	defer resp.Body.Close()
	n, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		fmt.Fprintf(out, "GET %s: %s, reading the body: %v\n", c.url, resp.Status, err)
		return false
	}
	fmt.Fprintf(out, "GET %s: %s, %d bytes\n", c.url, resp.Status, n)
	return resp.StatusCode < http.StatusBadRequest
}
