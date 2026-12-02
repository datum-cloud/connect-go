# Examples

Two complete programs that show how to build a client with the `go.datum.net/connect-go` library. They are examples, not supported tools: read them for the wiring, copy what you need, and build your application in its own repository. The library itself ships no binaries.

| Example | What it shows | Needs |
|---------|---------------|-------|
| [tunnel](tunnel/main.go) | A VPN-style client that creates a TUN device and applies each network with `netconfig.ApplyWithPolicy`. It can run one command once the tunnel is up. | Linux, root (or `CAP_NET_ADMIN`), `/dev/net/tun` |
| [probe](probe/main.go) | One MASQUE session without a client or TUN: `masque.Dial` on each transport, then ICMPv6 echo requests through `Session.WritePacket` and replies from `Session.ReadPacket`. The quickest check of a provider and a credential | No root and no TUN interface |

[internal/cli](internal/cli/cli.go) holds the flags both share. It is example code, not part of the SDK's API.

## Run

Copy `.env.example` in the repository root to `.env` and fill it in. The `example:*` tasks read it, and the examples read every `MASQUE_*` variable directly. `.gitignore` keeps `.env`, grant files and certificates out of version control.

```sh
task example:probe                                    # ping MASQUE_PROBE_TO through one session
task example:tunnel                                   # join the VPC; Ctrl-C to leave
task example:tunnel -- curl -sS "http://[2001:db8:1::1]/" # exit with the command's status
```

`example:tunnel` compiles as you and starts the tunnel with `sudo -E`. The command after `--` runs as the invoking user and receives only a standard `PATH`. If the tunnel goes down, the example stops the direct child before removing routes. Commands that start background processes manage those processes themselves.

```sh
go run ./examples/probe -to <workload IPv6 address>
go run -exec 'sudo -E' ./examples/tunnel -- ping -c 3 <workload IPv6 address>
```

Set `MASQUE_ALLOWED_ADDRESSES` to the prefixes that may contain the provider's full client assignment, and `MASQUE_ALLOWED_ROUTES` to the VPC prefixes you intend to route. The example creates `masque0` and applies the network only when local policy permits it. Any process in the same network namespace can then reach the routed workloads.

## Configure

Every flag also reads an environment variable.

| Flag               | Variable                 | Meaning                                                                                                                                                   |
|--------------------|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------|
| `-authority`       | `MASQUE_AUTHORITY`       | The `:authority` the provider expects, exactly as configured there. The provider compares it byte for byte, so don't add `:443` unless it does            |
| `-endpoint`        | `MASQUE_ENDPOINT`        | `host:port` to dial. Default: the authority on port 443                                                                                                   |
| `-server-name`     | `MASQUE_SERVER_NAME`     | TLS name to verify. Default: the authority's host                                                                                                         |
| `-ca`              | `MASQUE_CA_FILE`         | PEM of the CA that signs the provider's certificate. Default: system roots                                                                                |
| `-insecure`        | `MASQUE_INSECURE=true`   | Skip certificate verification. Testing only                                                                                                               |
| `-vpc`             | `MASQUE_VPC`             | `Galactic-VPC` selector, `namespace/name`. Default: the `vpc` field of the grant JSON, so it's needed only for a bare credential or to override the grant |
| `-credential-file` | `MASQUE_CREDENTIAL_FILE` | File with the credential, or the JSON `grant create` prints                                                                                               |
|                    | `MASQUE_CREDENTIAL`      | The credential or grant JSON, when there's no file                                                                                                        |
| `-transport`       | `MASQUE_TRANSPORT`       | `auto` (default), `h3` or `h2`                                                                                                                            |
| `-h3-retry`        | `MASQUE_H3_RETRY`        | After falling back to HTTP/2, how long to wait before moving back to HTTP/3 without a reconnect. Default `30s`; a negative value turns it off (tunnel only) |
| `-log-level`       | `MASQUE_LOG_LEVEL`       | `debug`, `info` (default), `warn` or `error`                                                                                                              |
| `-tun`             | `MASQUE_TUN`             | TUN interface name, default `masque0` (tunnel only)                                                                                                       |
| `-allow-address`   | `MASQUE_ALLOWED_ADDRESSES` | Comma-separated IPv6 prefixes that can contain the full client assignment (tunnel only). |
| `-allow-route`     | `MASQUE_ALLOWED_ROUTES`  | Comma-separated IPv6 prefixes the provider may route. The entry `::/0` opts into the default route only (tunnel only). |
| `-to`              | `MASQUE_PROBE_TO`        | IPv6 address to ping (probe only)                                                                                                                         |

The `example:*` tasks also accept the older `.env` names `GRANT_FILE` and `CA_FILE` for `MASQUE_CREDENTIAL_FILE` and `MASQUE_CA_FILE`.

### Get a credential

Today an operator issues credentials with the grant authority, inside its pod. The VPC needs a ledger first (once per VPC and cell); see galactic's `docs/edge/masque-authority.md`.

```sh
kubectl -n masque-system exec deploy/masque-authority -c masque-authority -- \
  /masque-authority grant create --namespace masque-system \
    --vpc <tenant-namespace>/<vpc> --cell <cell> --lifetime 2h \
    --route <vpc-prefix> --ingress-policy <policy> --egress-policy <policy> > grant.json
chmod 600 grant.json
```

`grant.json` holds the credential: keep it out of logs and version control. The examples read it as is, through `masque.GrantFile`, and take the VPC to join from its `vpc` field, so `MASQUE_VPC` can stay unset. Retire the connector when you're done: `masque-authority grant retire <connector>`.

### Get the provider's CA

The provider's certificate comes from a private CA in the cell, so the client needs that CA to verify it. Export it from the certificate's Secret:

```sh
kubectl --context <cell context> -n masque-system get secret masque-provider-tls \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > masque-ca.crt
```

Pass it as `-ca` / `MASQUE_CA_FILE`. It isn't secret: it only lets the client verify the server, and the client presents no certificate of its own. The certificate is issued for `masque-provider.masque-system.svc`, not the listener's address, so also set `MASQUE_SERVER_NAME` to that name. Once the provider has a certificate for a public hostname from a public CA, neither is needed.

## Exit codes (tunnel)

| Code  | Meaning                                                      |
|-------|--------------------------------------------------------------|
| 0     | Stopped by a signal, or the command after `--` succeeded     |
| 1     | The TUN or network setup failed, or the tunnel dropped during a command |
| 2     | Bad flags or configuration                                   |
| 3     | The provider refused the credential, even after rereading it |
| 4     | Another session took over the connector                      |
| other | The exit status of the command after `--`                    |
