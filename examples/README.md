# Examples

Three complete programs that show how to build a client with the `go.datum.net/connect-go` library. They are examples, not supported tools: read them for the wiring, copy what you need, and build your application in its own repository. The library itself ships no binaries.

| Example | What it shows | Needs |
|---------|---------------|-------|
| [tunnel](tunnel/main.go) | A VPN-style client, the shape datum-connect takes: `connect.New` for the client, built from a `masque.Config`, `tun.Create` for the device, an `Events` loop that applies each network with `netconfig.ApplyWithPolicy`, and the errors that end `Run`. It can run one command once the tunnel is up | Linux, root (or `CAP_NET_ADMIN`), `/dev/net/tun` |
| [userspace](userspace/main.go) | A client embedded in a program, with no TUN interface: `connect.New` with a grant or a Connector key, `netstack.New` for a userspace network stack as the device, an `Events` loop that calls `Device.Apply` on each `up` and `fallback`, and then `Device.Ping`, `Device.DialContext` and an `http.Client` whose dials go through the device. Only this program's connections use the tunnel | No root and no TUN interface |
| [probe](probe/main.go) | One MASQUE session without a client or TUN: `masque.Dial` on each transport, then ICMPv6 echo requests through `Session.WritePacket` and replies from `Session.ReadPacket`. The quickest check of a provider and a credential | No root and no TUN interface |

[internal/cli](internal/cli/cli.go) holds the flags all three share. It is example code, not part of the SDK's API.

## Run

Copy `.env.example` in the repository root to `.env` and fill it in. The `example:*` tasks read it, and the examples read every `MASQUE_*` variable directly. `.gitignore` keeps `.env`, grant files and certificates out of version control.

```sh
task example:probe                                    # ping MASQUE_PROBE_TO through one session
task example:userspace -- -url http://[2001:db8:1::1]/ # ping MASQUE_PROBE_TO and GET the URL, no root
task example:tunnel                                   # join the VPC; Ctrl-C to leave
task example:tunnel -- curl -sS "http://[2001:db8:1::1]/" # exit with the command's status
```

`example:tunnel` compiles as you and starts the tunnel with `sudo -E`. The command after `--` runs as the invoking user and receives only a standard `PATH`. If the tunnel goes down, the example stops the direct child before removing routes. Commands that start background processes manage those processes themselves.

```sh
go run ./examples/probe -to <workload IPv6 address>
go run ./examples/userspace -to <workload IPv6 address> -dial <workload IPv6 address>:22
go run ./examples/userspace -dns <VPC DNS server> -url http://app.example.com/
go run -exec 'sudo -E' ./examples/tunnel -- ping -c 3 <workload IPv6 address>
```

`example:userspace` runs as you and changes nothing on the host. It waits for the tunnel, runs each check it was given (`-to`, `-dial`, `-url`), prints one line per result, and exits. `-dial` and `-url` take an IPv6 address or, with `-dns`, a name that a DNS server in the VPC resolves; the provider assigns no DNS servers.

Set `MASQUE_ALLOWED_ADDRESSES` to the prefixes that may contain the provider's full client assignment, and `MASQUE_ALLOWED_ROUTES` to the VPC prefixes you intend to route. The tunnel example requires both; the userspace example checks them only when you set them. The tunnel example creates `masque0` and applies the network only when local policy permits it. Any process in the same network namespace can then reach the routed workloads.

## Configure

Every flag also reads an environment variable.

| Flag               | Variable                 | Meaning                                                                                                                                                   |
|--------------------|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------------------------------|
| `-authority`       | `MASQUE_AUTHORITY`       | The `:authority` the provider expects, exactly as configured there. The provider compares it byte for byte, so don't add `:443` unless it does            |
| `-endpoint`        | `MASQUE_ENDPOINT`        | `host:port` to dial. Default: the authority on port 443                                                                                                   |
| `-server-name`     | `MASQUE_SERVER_NAME`     | TLS name to verify. Default: the authority's host                                                                                                         |
| `-ca`              | `MASQUE_CA_FILE`         | PEM of the CA that signs the provider's certificate. Default: system roots                                                                                |
| `-vpc`             | `MASQUE_VPC`             | `Galactic-VPC` selector, `namespace/name`. Default: the `vpc` field of the grant JSON, so it's needed only for a bare credential, to override the grant, or with a Connector key |
| `-credential-file` | `MASQUE_CREDENTIAL_FILE` | File with the credential, or the JSON `grant create` prints                                                                                               |
|                    | `MASQUE_CREDENTIAL`      | The credential or grant JSON, when there's no file                                                                                                        |
| `-connector-key-file` | `MASQUE_CONNECTOR_KEY_FILE` | File with a Connector key's Ed25519 seed, used in place of a grant. Set this or a grant, not both. Needs `-vpc` |
| `-connector-key-id` | `MASQUE_CONNECTOR_KEY_ID` | The Connector key's ID, the lowercase hex of its public key. Optional: the example derives it from the seed, and when it's set, fails if it doesn't match |
| `-http`            | `MASQUE_HTTP`            | `auto` (default), `h3` or `h2`                                                                                                                            |
| `-h3-retry`        | `MASQUE_H3_RETRY`        | After falling back to HTTP/2, how long to wait before moving back to HTTP/3 without a reconnect. Default `30s`; `0` turns it off (tunnel only) |
| `-log-level`       | `MASQUE_LOG_LEVEL`       | `debug`, `info` (default), `warn` or `error`                                                                                                              |
| `-tun`             | `MASQUE_TUN`             | TUN interface name, default `masque0` (tunnel only)                                                                                                       |
| `-allow-address`   | `MASQUE_ALLOWED_ADDRESSES` | Comma-separated IPv6 prefixes that can contain the full client assignment. Required by tunnel, optional for userspace |
| `-allow-route`     | `MASQUE_ALLOWED_ROUTES`  | Comma-separated IPv6 prefixes the provider may route. The entry `::/0` opts into the default route only. Required by tunnel, optional for userspace |
| `-to`              | `MASQUE_PROBE_TO`        | IPv6 address to ping (probe and userspace)                                                                                                                |
| `-dial`            | `MASQUE_DIAL`            | `host:port` to open a TCP connection to (userspace only)                                                                                                  |
| `-url`             | `MASQUE_URL`             | `http://` or `https://` URL to GET; a status below 400 passes (userspace only)                                                                           |
| `-dns`             | `MASQUE_DNS_SERVERS`     | Comma-separated IPv6 addresses of DNS servers in the VPC, for names in `-dial` and `-url` (userspace only)                                               |
| `-timeout`        |                          | How long to wait for the tunnel to come up, and how long each check may take. Default `30s` (userspace only) |

The `example:*` tasks also accept the older `.env` names `GRANT_FILE` and `CA_FILE` for `MASQUE_CREDENTIAL_FILE` and `MASQUE_CA_FILE`.

### Get a credential

The examples take one of two credentials:

- **A grant**, which an operator issues for a test connector. It holds a bearer token that expires, and names its VPC. Use it to try a provider quickly.
- **A Connector key**, an Ed25519 key you generate and the platform authorizes for one VPC. The client signs a new five-minute token with it for every attempt, so nothing expires while the key stays authorized. Use it for a long-running client.

Set one: `-credential-file` (or `MASQUE_CREDENTIAL`) for a grant, or `-connector-key-file` for a key. With both or neither set, the examples exit with code 2.

#### A grant

Today an operator issues grants with the grant authority, inside its pod. The VPC needs a ledger first (once per VPC and cell); see galactic's `docs/edge/masque-authority.md`.

```sh
kubectl -n masque-system exec deploy/masque-authority -c masque-authority -- \
  /masque-authority grant create --namespace masque-system \
    --vpc <tenant-namespace>/<vpc> --cell <cell> --lifetime 2h \
    --route <vpc-prefix> --ingress-policy <policy> --egress-policy <policy> > grant.json
chmod 600 grant.json
```

`grant.json` holds the credential: keep it out of logs and version control. The examples read it as is, through `masque.GrantFile`, and take the VPC to join from its `vpc` field, so `MASQUE_VPC` can stay unset. Retire the connector when you're done: `masque-authority grant retire <connector>`.

#### A Connector key

Generate the key and keep the private part to yourself. An operator then authorizes its key ID for the VPC with a `MASQUEAuthorizedKey` resource; see galactic's `docs/edge/masque-authority.md`. The key ID is the lowercase hex of the 32-byte public key:

```sh
openssl genpkey -algorithm ed25519 -out connector.key
chmod 600 connector.key
openssl pkey -in connector.key -pubout -outform DER | tail -c 32 | xxd -p -c 32   # the key ID
```

The key file holds either a PEM `PRIVATE KEY` block (PKCS #8), as `openssl genpkey` writes, or the 32-byte seed as 64 hex digits. The examples never log the seed. They log the key ID, which is public, at startup, and warn when the file is readable by other users.

```sh
go run ./examples/userspace -authority gateway.example.com -vpc tenant/vpc \
  -connector-key-file connector.key -to 2001:db8:1::10
```

A token names the gateway host it is for, so `-authority` must be a host name, not an IP address. After the key is authorized, the provider can take a few seconds to learn of it: the client retries a 401 with new tokens for up to 30 seconds. A 403 means the key is authorized for another VPC, and the example exits with code 3.

### Get the provider's CA

The provider's certificate comes from a private CA in the cell, so the client needs that CA to verify it. Export it from the certificate's Secret:

```sh
kubectl --context <cell context> -n masque-system get secret masque-provider-tls \
  -o jsonpath='{.data.ca\.crt}' | base64 -d > masque-ca.crt
```

Pass it as `-ca` / `MASQUE_CA_FILE`. It isn't secret: it only lets the client verify the server, and the client presents no certificate of its own. The certificate is issued for `masque-provider.masque-system.svc`, not the listener's address, so also set `MASQUE_SERVER_NAME` to that name. Once the provider has a certificate for a public hostname from a public CA, neither is needed.

## Exit codes (tunnel and userspace)

| Code  | Meaning                                                      |
|-------|--------------------------------------------------------------|
| 0     | Stopped by a signal, the command after `--` succeeded (tunnel), or every check passed (userspace) |
| 1     | The TUN or network setup failed, the tunnel dropped during a command (tunnel), or the tunnel did not come up within `-timeout` or a check failed (userspace) |
| 2     | Bad flags or configuration, including both credentials or neither |
| 3     | The provider refused the credential, even after rereading it, or refused a Connector key with 403 or past its 30-second retry |
| 4     | Another session took over the connector                      |
| 5     | The provider doesn't support this SDK's contract version     |
| other | The exit status of the command after `--` (tunnel)           |
