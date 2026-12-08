// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Tunnel is an example of a VPN-style client built on the SDK, the shape
// datum-connect takes. It joins a Datum gVPC through the MASQUE provider:
// it creates a TUN interface, keeps a tunnel up with a connect.Client, and
// applies the assigned address and the VPC's routes
// to the interface with netconfig, so any process on the host reaches gVPC
// workloads directly.
//
// It shows the pieces an application wires together: connect.New for the
// client, built from a masque.Config, tun.Create for the device, the
// Events loop that applies each network, and the errors that end Run.
//
// It needs Linux, root (or CAP_NET_ADMIN) and /dev/net/tun. With a command
// after the flags, it waits for the tunnel, runs the command, and exits
// with the command's status:
//
//	go run -exec 'sudo -E' ./examples/tunnel -authority 192.0.2.10 -vpc ns/net -allow-address 2001:db8:2::/48 -allow-route 2001:db8:1::/48 -- curl -sS http://[2001:db8:1::1]/
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/examples/internal/cli"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

// Exit codes besides 0 and the command's own status.
const (
	exitSetup        = 1 // the TUN or network setup failed
	exitConfig       = 2 // bad flags or configuration
	exitRevoked      = 3 // the credential stays refused
	exitReplaced     = 4 // another session took over the connector
	exitIncompatible = 5 // the provider does not support the contract version
)

func main() {
	os.Exit(run())
}

func run() (exitCode int) {
	var f cli.Flags
	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	f.Register(fs)
	ifname := fs.String("tun", envOr("MASQUE_TUN", "masque0"), "TUN interface name ($MASQUE_TUN)")
	allowedRoutes := fs.String("allow-route", envOr("MASQUE_ALLOWED_ROUTES", ""), "comma-separated IPv6 prefixes the provider may route ($MASQUE_ALLOWED_ROUTES)")
	allowedAddresses := fs.String("allow-address", envOr("MASQUE_ALLOWED_ADDRESSES", ""), "comma-separated IPv6 prefixes the provider may assign an address from ($MASQUE_ALLOWED_ADDRESSES)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: go run ./examples/tunnel [flags] [-- command [args...]]\n\n")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	command := fs.Args()

	policy, err := routePolicy(*allowedRoutes, *allowedAddresses)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		return exitConfig
	}
	s, err := f.Settings()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		return exitConfig
	}
	log := s.Logger
	s.Masque.AssignmentPolicy = &masque.AssignmentPolicy{AllowedPrefixes: policy.AllowedAddressPrefixes}
	client, err := connect.New(connect.Config{MASQUE: s.Masque, Credential: taggedSource{s.Credential}, Logger: log})
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		return exitConfig
	}

	dev, err := tun.Create(*ifname, masque.InnerMTU)
	if err != nil {
		log.Error("create TUN; the container needs --cap-add NET_ADMIN and --device /dev/net/tun", "err", err)
		return exitSetup
	}
	defer dev.Close()
	name, err := dev.Name()
	if err != nil {
		log.Error("TUN name", "err", err)
		return exitSetup
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	runErr := make(chan error, 1)
	go func() { runErr <- client.Run(ctx, dev) }()

	commandStarted := false
	commandDone := make(chan int, 1)
	// configuredNetwork is the last network handed to netconfig, including
	// one whose apply failed part way. The deferred Clear below removes it on
	// every way out of run. It runs after the tunnel has stopped and before
	// the device closes.
	var configuredNetwork connect.Network
	defer func() {
		if !configuredNetwork.Address.IsValid() {
			return
		}
		if err := netconfig.Clear(name, configuredNetwork); err != nil {
			log.Error("clear network", "err", err)
			if exitCode == 0 {
				exitCode = exitSetup
			}
		}
	}()
	stopTunnel := func() {
		cancel()
		if commandStarted {
			<-commandDone
		}
		<-runErr
	}
	for {
		select {
		case err := <-runErr:
			cancel()
			code := 0
			if commandStarted {
				code = <-commandDone
			}
			switch {
			case errors.Is(err, connect.ErrRevoked):
				log.Error("stopped: the provider refused the credential", "err", err)
				return exitRevoked
			case errors.Is(err, connect.ErrReplaced):
				log.Error("stopped: another session took over the connector", "err", err)
				return exitReplaced
			case errors.Is(err, connect.ErrIncompatibleContract):
				log.Error("stopped: the provider does not support this SDK's contract version", "version", connect.ContractVersion, "err", err)
				return exitIncompatible
			}
			return code
		case code := <-commandDone:
			cancel()
			<-runErr
			return code
		case ev := <-client.Events():
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				// Record the network first, so the deferred Clear also removes
				// what a failed apply left behind.
				configuredNetwork = ev.Network
				if err := netconfig.ApplyWithPolicy(name, ev.Network, policy); err != nil {
					log.Error("apply network", "err", err)
					stopTunnel()
					return exitSetup
				}
				log.Info("network applied", "interface", name, "state", ev.State,
					"transport", ev.Path.Transport, "address", ev.Network.Address, "routes", ev.Network.Routes)
				if len(command) > 0 && !commandStarted {
					commandStarted = true
					go func() { commandDone <- runCommand(ctx, command) }()
				}
			case connect.StateDown:
				if commandStarted {
					log.Warn("tunnel down, stopping command", "err", downText(ev.Err))
					stopTunnel()
					return exitSetup
				}
				if configuredNetwork.Address.IsValid() {
					if err := netconfig.Clear(name, configuredNetwork); err != nil {
						log.Error("clear network", "err", err)
						configuredNetwork = connect.Network{} // already tried; don't clear again on exit
						stopTunnel()
						return exitSetup
					}
					configuredNetwork = connect.Network{}
				}
				log.Warn("tunnel down, reconnecting", "err", downText(ev.Err))
			}
		}
	}
}

// sourceFailure marks an error from the credential source, so downText can
// tell it apart from other reasons the tunnel went down.
type sourceFailure struct{ err error }

func (e *sourceFailure) Error() string { return e.err.Error() }
func (e *sourceFailure) Unwrap() error { return e.err }

// taggedSource wraps the configured credential source's errors in
// sourceFailure.
type taggedSource struct{ src connect.CredentialSource }

func (t taggedSource) Credential(ctx context.Context) (connect.Credential, error) {
	cred, err := t.src.Credential(ctx)
	if err != nil {
		return nil, &sourceFailure{err: err}
	}
	return cred, nil
}

// downText is a Down event's error as this example logs it. A Down error
// can carry the credential source's error, whose text may hold credential
// material, so a source failure is logged without that text.
func downText(err error) string {
	if err == nil {
		return ""
	}
	if _, ok := errors.AsType[*sourceFailure](err); ok {
		return "the credential source failed (error withheld from the log)"
	}
	return err.Error()
}

func runCommand(ctx context.Context, argv []string) int {
	err := runChild(ctx, argv)
	var exit *exec.ExitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &exit):
		return exit.ExitCode()
	default:
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		return 127
	}
}

func routePolicy(routes, addresses string) (netconfig.RoutePolicy, error) {
	allowedAddresses, err := parsePrefixes("-allow-address", addresses)
	if err != nil {
		return netconfig.RoutePolicy{}, err
	}
	if len(allowedAddresses) == 0 {
		return netconfig.RoutePolicy{}, errors.New("-allow-address or MASQUE_ALLOWED_ADDRESSES is required")
	}
	allowedRoutes, err := parsePrefixes("-allow-route", routes)
	if err != nil {
		return netconfig.RoutePolicy{}, err
	}
	policy := netconfig.RoutePolicy{AllowedAddressPrefixes: allowedAddresses}
	for _, prefix := range allowedRoutes {
		if prefix.Bits() == 0 {
			policy.AllowDefaultRoute = true
			continue
		}
		policy.AllowedPrefixes = append(policy.AllowedPrefixes, prefix)
	}
	return policy, nil
}

func parsePrefixes(flagName, list string) ([]netip.Prefix, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for _, value := range strings.Split(list, ",") {
		prefix, err := netip.ParsePrefix(strings.TrimSpace(value))
		if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || prefix != prefix.Masked() {
			return nil, fmt.Errorf("%s: %q must be a canonical IPv6 prefix", flagName, value)
		}
		prefixes = append(prefixes, prefix)
	}
	return prefixes, nil
}

func envOr(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}
