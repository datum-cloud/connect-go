# connect-go

[![CI](https://github.com/datum-cloud/connect-go/actions/workflows/ci.yaml/badge.svg)](https://github.com/datum-cloud/connect-go/actions/workflows/ci.yaml)
[![Conformance](https://github.com/datum-cloud/connect-go/actions/workflows/conformance.yaml/badge.svg)](CONFORMANCE.md)
[![Go](https://img.shields.io/badge/go-1.27.5%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Status](https://img.shields.io/badge/status-pre--release-orange)](#known-limits)

`go.datum.net/connect-go` is a Go library for connecting an application or a device to a Datum Galactic VPC (gVPC) from outside Datum's platform. A program that uses it can reach the gVPC's workloads, such as a compute instance's IPv6 address, as if it ran inside the VPC.

The library keeps a MASQUE CONNECT-IP ([RFC 9484](https://datatracker.ietf.org/doc/rfc9484/)) tunnel up, authenticated with a bearer token, and reports the network the provider assigns. It changes nothing on the host unless you ask it to.

This repository contains only the library. It builds no binaries; applications such as datum-connect build on it in their own repositories, and [examples/](examples) shows how.

> [!WARNING]
> **Pre-release.** The API can change in any v0 release. Nobody has run this version against a production provider. See [Known limits](#known-limits).

## Install

The module is published at `go.datum.net/connect-go` and resolves through the public Go module proxy, so no `replace` directive or local copy is needed. Install the latest release:

```sh
go get go.datum.net/connect-go@latest
```

`@latest`, like a plain `go get go.datum.net/connect-go`, resolves to the newest tagged release, or to the newest prerelease if only prereleases are tagged. If the module has no tagged version, it resolves to a pseudo-version of the latest commit on `main` instead, such as `v0.0.0-20261208142858-81321a3e1efb`.

To use changes that aren't in a release yet, install the latest commit on `main`:

```sh
go get go.datum.net/connect-go@main
```

Go records it as a pseudo-version that pins that commit.

The SDK's release version and the SDK contract version it speaks are separate numbers. The release version is the module's Git tag, or a pseudo-version for an untagged commit, and tracks the Go API. The contract version is the wire behavior the client agrees on with a provider, sent as `Galactic-Contract-Version` and reported by `connect.ContractVersion`. This version of the SDK speaks contract 0.3.

The module needs Go 1.27.5 or later. Its root package is named `connect`, so the import path ends in `connect-go` but code refers to `connect`:

```go
import (
	"context"
	"net/netip"

	"go.datum.net/connect-go" // package connect
	"go.datum.net/connect-go/masque"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"
)
```

## Use it

Create a client from its MASQUE configuration and a credential source, and a device for the packets. Then run the client, and apply the network it reports each time the tunnel comes up.

```go
client, err := connect.New(connect.Config{
	MASQUE: masque.Config{
		Authority: "masque.example.net", // the provider's :authority, exactly as it expects it
		VPC:       "example-namespace/example-vpc",
		// Accept only an assignment inside the VPC's own prefix.
		AssignmentPolicy: &masque.AssignmentPolicy{
			AllowedPrefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:2::/48")},
		},
	},
	Credential: masque.GrantFile("grant.json"), // reread on every attempt, so rotation works
})
if err != nil {
	return err // wraps connect.ErrInvalidConfig: fix the configuration, don't retry
}

dev, err := tun.Create("masque0", masque.InnerMTU) // Linux needs CAP_NET_ADMIN
if err != nil {
	return err
}
defer dev.Close() // Run leaves the device open; close it after Run returns
name, _ := dev.Name()
policy := netconfig.RoutePolicy{
	AllowedAddressPrefixes: allowedAssignments,
	AllowedPrefixes:        []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/48")},
}

ctx, cancel := context.WithCancel(ctx)
defer cancel()
runDone := make(chan struct{})
readerDone := make(chan struct{})
go func() {
	defer close(readerDone)
	var configured connect.Network
	// Run sends no event when ctx ends, and a terminal event is not Down,
	// so clear what is still configured once Run has returned.
	defer func() {
		if configured.Address.IsValid() {
			if err := netconfig.Clear(name, configured); err != nil {
				log.Print(err)
			}
		}
	}()
	// handle applies or clears the network for one event. It returns false
	// when that fails, after cancelling ctx to stop Run.
	handle := func(ev connect.Event) bool {
		switch ev.State {
		case connect.StateUp, connect.StateFallback:
			if err := netconfig.ApplyWithPolicy(name, ev.Network, policy); err != nil {
				cancel()
				return false
			}
			configured = ev.Network
		case connect.StateDown:
			if configured.Address.IsValid() {
				nw := configured
				configured = connect.Network{}
				if err := netconfig.Clear(name, nw); err != nil {
					cancel()
					return false
				}
			}
		}
		return true
	}
	for {
		select {
		case ev := <-client.Events():
			if !handle(ev) {
				return
			}
		case <-runDone:
			// Run has returned and sends nothing more. Take the events it
			// sent before it returned, such as a terminal Replaced.
			for {
				select {
				case ev := <-client.Events():
					if !handle(ev) {
						return
					}
				default:
					return
				}
			}
		}
	}
}()

// Run returns nil when ctx ends, or an error wrapping connect.ErrRevoked,
// connect.ErrReplaced or connect.ErrIncompatibleContract when the tunnel
// can't continue.
err = client.Run(ctx, dev)
// Events is never closed, so tell the reader that Run has returned and
// wait for it, whether ctx ended or Run stopped on a terminal error.
close(runDone)
<-readerDone
```

Set the allowed assignment and route prefixes from trusted local configuration to match your VPC. Configure the MASQUE driver to check the provider's assigned prefix before it forwards packets. Use `netconfig.ApplyWithPolicy` to apply the network and `netconfig.Clear` to remove it when the tunnel goes down. Clear it again after `Run` returns: `Run` sends no event when the caller cancels `ctx`, and a terminal error ends with a `revoked`, `replaced` or `incompatible` event rather than `down`. `netconfig.Apply` configures a locally trusted address with an empty route list.

When upgrading a persistent TUN interface, recreate it or remove routes installed by the previous SDK before applying the policy. The SDK preserves unmarked routes.

The example reads a grant, a short-lived bearer token an operator issues. A long-running client can use a Connector key instead: an Ed25519 key the platform authorizes for one VPC, from which the client signs a new token for every attempt. Pass `credential.NewConnectorKey` with the key's seed, ID and VPC as the `Credential`; [examples/README.md](examples/README.md#a-connector-key) shows how to generate and store the key.

[`ExampleClient`](example_test.go) is the compiled, complete version of this code. [examples/tunnel](examples/tunnel/main.go) is a runnable program built the same way, and [examples/userspace](examples/userspace/main.go) is one that needs no TUN interface or root.

What the client gives you:

- **Events and snapshots.** `Events()` reports each state change: `connecting`, `up` (on the preferred path), `fallback` (on a fallback path, such as MASQUE over HTTP/2), `down` (reconnecting), and the terminal `revoked`, `replaced` (another client took over the connector) and `incompatible` (the provider doesn't support this SDK's contract version, which the error carries). When the provider changes the network during a session, such as new routes, the client sends another `up` or `fallback` event with the new network, without a reconnect. When a reader falls behind, the oldest buffered event is dropped, so the newest always arrives. `State()` and `Network()` return the current state and network at any time.
- **Reconnects.** The client reconnects with exponential backoff and gets the same address back. When the provider refuses the credential, the client asks the credential source once more, which covers expiry and rotation, and stops if the fresh credential is refused too. A Connector key instead retries a 401 with a new token for up to 30 seconds, while the provider learns of a newly authorized key, and stops at a 403.
- **Network changes.** Call `NetworkChanged()` when the host's network changes, such as Wi-Fi to cellular, and the client reconnects at once instead of waiting for the old path to time out.
- **Counters.** `Stats()` returns packets and bytes each way, reconnects, dropped packets and the current path.

## TUN or userspace

The client moves packets through a `Device`. Pick one of two kinds:

- **A TUN interface** (`tun.Create`, with `netconfig.ApplyWithPolicy`). The tunnel is a network interface on the host, so every program on the host, and the OS's own name resolution, reaches the VPC through the routes. Creating and configuring it needs root or `CAP_NET_ADMIN` on Linux and administrator rights on macOS. Use it for a VPN-style client that routes the whole host.
- **A userspace network stack** (`netstack.New`). The device runs gVisor's TCP/IP stack inside your program, so it needs no TUN interface, no root and no changes to the host. Only the connections your program opens through the device use the tunnel: `DialContext` (TCP or UDP, by address or by name), `ListenTCP`, `ListenUDP`, `Ping` and `Resolver`. Other programs, and your program's ordinary sockets, are unaffected. Use it to embed the client in an application, a test or a container without privileges.

A userspace device gets the network the same way a TUN interface does: apply the network of each `up` or `fallback` event to it. [`examples/userspace`](examples/userspace/main.go) is a complete program that does this and then pings, dials and fetches a URL through the device.

```go
dev, err := netstack.New(netstack.Options{
	DNSServers: []netip.Addr{netip.MustParseAddr("2001:db8:1::53")}, // a resolver in the VPC; optional
	Policy:     &policy,                                              // the same netconfig.RoutePolicy; optional
})
if err != nil {
	return err
}
defer dev.Close()

// In the event reader, for connect.StateUp and connect.StateFallback:
err = dev.Apply(ev.Network)

// Anywhere, once Run has started; the dial waits for the first network:
web := &http.Client{Transport: &http.Transport{DialContext: dev.DialContext}}
```

A `down` event needs nothing: the device keeps its address while the client reconnects and gets the same address back, so open connections carry on. Without a `Policy`, `Apply` accepts any IPv6 assignment and routes, because they steer only the program's own connections. The provider assigns no DNS servers, so name lookups need `Options.DNSServers`. [`netstack.Example`](netstack/example_test.go) is a compiled, complete version.

## Packages

| Package | What it does |
|---------|--------------|
| [`connect-go`](doc.go) (package `connect`) | The client: `Client`, created by `New` from a `Config`, `Device`, the `BearerToken` credential, `Network`, states, events and errors. Makes no OS calls |
| [`connect-go/masque`](masque/doc.go) | The MASQUE CONNECT-IP tunnel's `Config`: HTTP/3, falling back to HTTP/2 and moving back to HTTP/3 without a reconnect. `Dial` opens one session without a client; `GrantFile` and `GrantEnv` read the grant authority's credential JSON |
| [`connect-go/credential`](credential/credential.go) | Bearer token sources: `Static`, `File` (reread on every attempt), `Env` and `Func`, and `ConnectorKey`, which signs a new token with an Ed25519 key for every attempt |
| [`connect-go/tun`](tun/tun.go) | Opens a `Device` on a TUN interface (`Create`), or on a descriptor that an OS VPN framework hands over (`FromFD`) |
| [`connect-go/netstack`](netstack/netstack.go) | A `Device` with a userspace TCP/IP stack (gVisor) inside the program: no TUN interface and no root. `Apply` gives it the reported network; `DialContext`, `ListenTCP`, `ListenUDP`, `Ping` and `Resolver` reach the VPC through the tunnel |
| [`connect-go/packetio`](packetio/packetio.go) | A `Device` without an interface: the application hands packets in with `SendPacket` and takes them out with `ReceivePacket`, as a mobile VPN extension with a packet flow needs |
| [`connect-go/netconfig`](netconfig/doc.go) | Applies a `Network` to a Linux TUN or macOS utun interface: MTU, address and routes, removing what an earlier network left behind. `RoutePolicy.Check` tests a network against a policy on any platform. The only package that changes the OS, and optional |
| [`connect-go/masque/masquetest`](masque/masquetest/provider.go) | An in-process MASQUE provider for your tests. It speaks real CONNECT-IP over HTTP/3 and HTTP/2 on localhost, and can refuse HTTP/3, rotate its token, end sessions with a `SESSION_END` reason, change the network mid-session, support other contract versions, send packets from a peer of the test's own with `SendPacket`, and record the requests it gets |

## How a MASQUE connection works

1. The client dials the provider over HTTP/3 (QUIC on UDP port 443). If that fails, or the provider refuses HTTP/3 with a 503, it uses HTTP/2 over TLS on TCP port 443. Both versions dial the same address of the provider's name, the first the resolver returns unless another answered last time, so the provider sees one client address whichever version a session uses. The client remembers that address across its sessions; `masque.Dial` used on its own looks the name up on every call. When an address doesn't answer within a second, or fails, the client tries the next, alternating IPv6 and IPv4. At most three attempts run at once; while three hang and addresses remain, the oldest is given up after five seconds so the next can start. With the default 15-second dial timeout, the client tries up to nine addresses when every earlier one is unreachable, and the last ones it starts run until the dial timeout.
2. It sends an Extended CONNECT for `https://<authority>/.well-known/masque/ip/*/*/` with `Authorization: Bearer <credential>`, `Galactic-VPC: <namespace>/<name>`, the contract version in `Galactic-Contract-Version`, and a random per-client `Galactic-Client-Id`, the same on every session of one client. A provider that doesn't support the version answers 400 with `Galactic-Contract-Versions`, and the client stops as `incompatible`.
3. The provider checks the grant, assigns the connector a /96 prefix, and lists the destinations the connector may reach.
4. The client reports these as a `connect.Network`: the first address of the /96, the routes, and an inner MTU of 1280 bytes. It then moves packets both ways between the tunnel and the device, and sends only IPv6 packets from the prefix to a destination in the routes. If the provider later changes the assignment or the routes, the client reports the new network and applies it to the packet rules at once.
5. On HTTP/2, the client tries HTTP/3 again after `masque.Config.H3Retry` (30 seconds by default, doubling after each failure, up to 15 minutes or `H3Retry` if that is longer; `masque.H3RetryOff` turns it off). Once the provider admits HTTP/3, the client moves the tunnel onto it without a reconnect.
6. When the provider ends a session on purpose, it first sends a `SESSION_END` capsule with a reason. Another client taking over the connector stops the client as `replaced`; a retired credential makes it fetch the credential again; any other reason reconnects with backoff.

The client always uses TLS 1.3 or later and verifies the provider's certificate, against the system roots or `masque.Config.RootCAs`. Tests against a provider with a throwaway certificate can call `masque.Config.InsecureSkipVerifyForTesting`, which nothing else should use.

## Known limits

- **Platforms.** Every package builds on Linux, macOS and Windows. Linux and macOS are supported: `netconfig` configures a Linux TUN interface or a macOS utun interface, and returns `errors.ErrUnsupported` on other platforms, as `tun.FromFD` does on Windows. An app inside a macOS NetworkExtension applies the network through the extension instead. `netstack` needs no OS support or privileges; its tests run on Linux and macOS.
- **Configured by hand.** There is no connection profile from Datum's API yet. You set the endpoint, VPC and credential in `masque.Config` and the credential source.
- **IPv6 only, one VPC, no DNS from the provider.** The provider carries IPv6 only, so IPv4-only workloads are unreachable. A client joins one VPC. The provider assigns no DNS servers: dial workloads by address, or give a `netstack` device a DNS server in the VPC.
- **Moving back to HTTP/3 opens a new session.** The provider ends the HTTP/2 session as it admits the HTTP/3 one, so packets in flight during the swap can be lost. If the provider admits HTTP/3 and then refuses it with a 503 because its MTU probe failed, the tunnel reconnects.
- **Contract 0.3 needs a provider that speaks it.** The client sends `Galactic-Contract-Version: 0.3`, and contract versions below 1 are incompatible with each other. Against a provider that supports only 0.1 or 0.2 the client stops as `incompatible`. No provider release has been tested against this version; the tests use an in-process fixture.
- **Two clients on one connector stop each other.** The provider keeps one session per connector. The client that took over keeps it, and the other stops as `replaced` instead of fighting for it.

[CONFORMANCE.md](CONFORMANCE.md) maps each of the SDK contract's conformance scenarios to the tests that prove it. All of them are covered.

## Develop

Run `task ci` before sending a change. `task conformance` reports each SDK contract scenario with its tests' results. `task conformance:release` fails unless every scenario is covered and passing, for a release that claims full conformance. It checks formatting, vets and cross-builds for Linux, macOS and Windows, runs the tests with the race detector and coverage, and runs `govulncheck`. `task test:privileged` runs the tests that need root to create TUN devices. `task --list` shows the rest, including the `example:probe` and `example:tunnel` runs against a provider configured in `.env` (see [.env.example](.env.example)).

[RELEASING.md](RELEASING.md) describes how a maintainer checks a commit and tags a release.

## License

Apache-2.0. See [LICENSE](LICENSE).
