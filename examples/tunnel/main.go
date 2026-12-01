// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

// Tunnel is an example of a VPN-style client built on the SDK, the shape
// datum-connect takes. It joins a Datum gVPC through the MASQUE provider:
// it creates a TUN interface, keeps a tunnel up with a connect.Client and
// the MASQUE driver, and applies the assigned address and the VPC's routes
// to the interface with netconfig, so any process on the host reaches gVPC
// workloads directly.
//
// It shows the pieces an application wires together: masque.New for the
// driver, connect.New for the client, tun.Create for the device, the
// Events loop that applies each network, and the errors that end Run.
//
// It needs Linux, root (or CAP_NET_ADMIN) and /dev/net/tun. With a command
// after the flags, it waits for the tunnel, runs the command, and exits
// with the command's status:
//
//	sudo -E go run ./examples/tunnel -authority 192.0.2.10 -vpc ns/net -- curl -sS http://[fd20::1]/
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/examples/internal/cli"
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)

// Exit codes besides 0 and the command's own status.
const (
	exitSetup    = 1 // the TUN or network setup failed
	exitConfig   = 2 // bad flags or configuration
	exitRevoked  = 3 // the credential stays refused
	exitReplaced = 4 // another session took over the connector
)

func main() {
	os.Exit(run())
}

func run() int {
	var f cli.Flags
	fs := flag.NewFlagSet("tunnel", flag.ExitOnError)
	f.Register(fs)
	ifname := fs.String("tun", envOr("MASQUE_TUN", "masque0"), "TUN interface name ($MASQUE_TUN)")
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "Usage: go run ./examples/tunnel [flags] [-- command [args...]]\n\n")
		fs.PrintDefaults()
	}
	_ = fs.Parse(os.Args[1:])
	command := fs.Args()

	s, err := f.Settings()
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		return exitConfig
	}
	log := s.Logger
	driver, err := masque.New(s.Masque)
	if err != nil {
		fmt.Fprintln(os.Stderr, "tunnel:", err)
		return exitConfig
	}
	// Close stops the driver's device reader. The deferred calls run after
	// client.Run has returned, as Close requires.
	defer driver.Close()
	client, err := connect.New(connect.Config{Driver: driver, Credential: s.Credential, Logger: log})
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

	exitCode := 0
	commandStarted := false
	commandDone := make(chan int, 1)
	for {
		select {
		case err := <-runErr:
			switch {
			case errors.Is(err, connect.ErrRevoked):
				log.Error("stopped: the provider refused the credential", "err", err)
				return exitRevoked
			case errors.Is(err, connect.ErrReplaced):
				log.Error("stopped: another session took over the connector", "err", err)
				return exitReplaced
			}
			if commandStarted {
				return <-commandDone
			}
			return exitCode
		case code := <-commandDone:
			cancel()
			<-runErr
			return code
		case ev := <-client.Events():
			switch ev.State {
			case connect.StateUp, connect.StateFallback:
				if err := netconfig.Apply(name, ev.Network); err != nil {
					log.Error("apply network", "err", err)
					cancel()
					exitCode = exitSetup
					continue
				}
				log.Info("network applied", "interface", name, "state", ev.State,
					"transport", ev.Path.Transport, "address", ev.Network.Address, "routes", ev.Network.Routes)
				if len(command) > 0 && !commandStarted {
					commandStarted = true
					go func() { commandDone <- runCommand(ctx, command) }()
				}
			case connect.StateDown:
				log.Warn("tunnel down, reconnecting", "err", ev.Err)
			}
		}
	}
}

func runCommand(ctx context.Context, argv []string) int {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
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

func envOr(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}
