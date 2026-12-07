# sshpiper 🖇

[![E2E](https://github.com/tg123/sshpiper/actions/workflows/e2e.yml/badge.svg)](https://github.com/tg123/sshpiper/actions/workflows/e2e.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/tg123/sshpiper)](https://goreportcard.com/report/github.com/tg123/sshpiper)
[![Docker Image](https://img.shields.io/docker/pulls/farmer1992/sshpiperd.svg)](https://hub.docker.com/r/farmer1992/sshpiperd)

`sshpiper` is the reverse proxy for sshd. all protocols, including ssh, scp, port forwarding, running on top of ssh are supported. 

*Note:* this is `v1` version, checkout legacy `v0` [here](https://github.com/tg123/sshpiper/tree/v0)

### Overview and Terminology

 * `downstream`: the client side, typically an ssh client.
 * `upstream`: the server side, typically an ssh server.
 * `plugin`: handles the routing from `downstream` to `upstream`. The `plugin` is also responsible for mapping authentication methods to the upstream server. For example, the downstream may use password authentication, but the upstream server may receive public key authentication mapped by `sshpiper`.
 * `additional challenge`: some `plugins` will not only perform routing but also add additional challenges to SSH authentication for the `upstream` server. For example, the `downstream` may be asked for two-factor authentication provided by the `plugin`.


```
+---------+                      +------------------+          +-----------------+
|         |                      |                  |          |                 |
|   Bob   +----ssh -l bob----+   |   sshpiper    +------------->   Bob' machine  |
|         |                  |   |               |  |          |                 |
+---------+                  |   |               |  |          +-----------------+
                             +---> pipe-by-name--+  |                             
+---------+                  |   |               |  |          +-----------------+
|         |                  |   |               |  |          |                 |
|  Alice  +----ssh -l alice--+   |               +------------->  Alice' machine |
|         |                      |                  |          |                 |
+---------+                      +------------------+          +-----------------+


 downstream                         sshpiper                        upstream                     

```

## Quick start

### Build

```
git clone https://github.com/tg123/sshpiper
cd sshpiper

mkdir out
go build -tags full -o out ./...
(cd cmd/sshpiperd && go build -o ../../out/ .)
```

### Native Windows and macOS E2E tests

On Windows, run from the repository root in PowerShell with Windows Go and Docker Compose
installed in the default WSL2 distribution (with its Docker daemon running):

```powershell
.\e2e\windows\run.ps1
```

On macOS, use native Go and a running Docker daemon with Compose (for example,
Docker Desktop or Colima), then run from the repository root:

```bash
bash e2e/macos/run.sh
```

Both runners use the shared `e2e/native` suite. It reads `.goreleaser.yaml` to
build every plugin shipped for the current OS and fails if any release plugin
lacks a native E2E scenario. The daemon and plugins run from paths containing
spaces. Windows and macOS currently ship the same eight plugins:

| Plugin | Native E2E behavior |
| --- | --- |
| `fixed` | Password rejection, binary stdin/stdout, stderr, exit status, reconnects |
| `workingdir` | Directory-based username remapping and rejection of missing users |
| `yaml` | Regex username remapping and rejection of unmatched users |
| `username-router` | Target/port and upstream user parsed from the downstream username; malformed username rejection |
| `lua` | Script-based routing, username remapping, and rejection |
| `failtoban` | Chaining with `fixed`, banning after failed authentication, and loopback allowlisting |
| `metrics` | Chaining with `fixed`, HTTP connection gauge lifecycle, authentication and pipe-creation error counters |
| `revtunnel` | Public-key registration, password-authenticated reverse forwarding, native file session store, and revocation |

On Windows, the suite also checks plugin termination when the daemon is forcibly
killed, using a helper that deliberately survives stdio closure. File-based
routing tests use `--no-check-perm` only on Windows, whose mode bits cannot express
Unix owner-only permissions; macOS keeps permission checks enabled. Docker and
Kubernetes plugins are Linux-only in the release config; `simplemath` is not shipped.
On macOS, a pipe-watching supervisor terminates each daemon's process group,
including its plugins, even if the parent test process times out or is interrupted.

The upstream is the real OpenSSH `host-password`
service from `e2e/docker-compose.yml`, with `e2e/docker-compose.native.yml`
publishing an ephemeral loopback port. Each runner starts an isolated Compose
project (through WSL2 on Windows), runs native `go test`, and collects logs and
removes the containers and volumes even on failure. Only the upstream SSH server
runs in Docker; the Go runner, daemon, and plugins stay native to the host OS.

The E2E workflow provisions WSL2 and Docker on `windows-latest` and Colima on
`macos-15-intel`, alongside the existing Linux Docker Compose suite. The macOS
job uses Intel because hosted Apple Silicon runners do not support the nested
virtualization Colima needs; native macOS arm64 is not exercised in CI.
To run Go tests directly against an already-started Compose `host-password` service, set
`SSHPIPERD_E2E_UPSTREAM` to its published `host:port`, then run
`go test -v -count=1 -tags e2e -timeout 10m ./e2e/native`.

## Default server host keys

On first start, `sshpiperd` generates an ECDSA P-384 host key
(`ssh_host_ecdsa_p384_key`) and a hybrid host key (`ssh_host_mldsa44_ed25519_key`)
in `/etc/ssh` (override with `--server-key-dir`). The curve-specific filename
avoids overwriting OpenSSH's `ssh_host_ecdsa_key`, which may use a different curve.
Persist the directory across container replacements. For a read-only directory,
use `--server-key-generate-mode disable`.

On upgrade, an existing `ssh_host_ed25519_key` is left untouched but is not
offered by default. If clients have pinned that key, set
`--default-host-key-algos=ssh-mldsa44-ed25519,ecdsa-sha2-nistp384,ssh-ed25519`
to keep offering it alongside the defaults, or use `--server-key` with its path
to offer only that identity.

Both default keys are offered on the same port. Older clients such as OpenSSH 8.0
can use P-384; OpenSSH 10.6 can prefer the hybrid signature with
`HostKeyAlgorithms ^ssh-mldsa44-ed25519` in its client configuration. Client
preference determines the host signature, independently of the key exchange:
stock OpenSSH 10.6 already prefers hybrid `mlkem768x25519-sha256` key exchange.

Use `--server-key-generate-type` or `SSHPIPERD_SERVER_KEY_GENERATE_TYPE` to select
which keys to generate: `ecdsa` (P-384) and `ssh-mldsa44-ed25519` are supported.
If an older generation setting includes plain `ed25519`, unset it to use the
default pair and opt in as shown above to keep serving the existing key.
A single explicit `--server-key` file takes one type; if generation is enabled
and no type is specified, it defaults to ECDSA P-384.

Use `--default-host-key-algos` or `SSHPIPERD_DEFAULT_HOST_KEY_ALGOS` to limit
which managed keys are offered. For example, `ecdsa-sha2-nistp384` offers only
P-384, and `ssh-mldsa44-ed25519` requires the hybrid signature. Allowing
`ssh-ed25519` only loads an existing key; it never creates or rotates one.
This policy does not affect explicit key files, inline keys, certificates, or
user authentication.

## Run simple demo

### start dummy sshd server

```
docker run -d -e USER_NAME=user -e USER_PASSWORD=pass -e PASSWORD_ACCESS=true -p 127.0.0.1:5522:2222 lscr.io/linuxserver/openssh-server
```

### start `sshpiperd` with `fixed` plugin targeting the dummy sshd server

```
./out/sshpiperd -i /tmp/sshpiperkey --server-key-generate-mode notexist --log-level=trace ./out/fixed --target 127.0.0.1:5522
```

### test ssh connection (password: `pass`)

```
ssh 127.0.0.1 -l user -p 2222
```

### ➕ math before login? 

Here illustrates the example of `additional challenge` before the `fixed` plugin.

```
./out/sshpiperd -i /tmp/sshpiperkey --server-key-generate-mode notexist --log-level=trace ./out/simplemath -- ./out/fixed --target 127.0.0.1:5522
```

## More examples

For Docker Compose demos (including username routing and Lua publickey git routing), see [examples/](examples/).

## Admin UI (`sshpiperd-webadmin`)

`sshpiperd` can optionally expose a small **admin gRPC API** that lets external
tools list live SSH sessions, view their terminal output in real time, and
kill them. This API is **off by default** and is enabled by passing a non-zero
`--admin-grpc-port`. By default the API requires TLS, so a server cert/key
must be supplied:

```
./out/sshpiperd --admin-grpc-port 8222 \
  --admin-grpc-tls-cert server.crt \
  --admin-grpc-tls-key server.key \
  ... <plugin> ...
```

For mutual TLS (recommended for production), also pass
`--admin-grpc-tls-cacert ca.crt` so clients must present a certificate
signed by `ca.crt`. To opt out of TLS entirely on a trusted network, pass
`--admin-grpc-insecure`.

A separate binary, `sshpiperd-webadmin`, aggregates one or more sshpiperd admin
endpoints and serves a browser dashboard plus a JSON HTTP API:

```
./out/sshpiperd-webadmin \
  --sshpiperd 127.0.0.1:8222 \
  --sshpiperd piper-2.internal:8222 \
  --tls-cacert ca.crt --tls-cert client.crt --tls-key client.key \
  -l 127.0.0.1 -p 8080
```

Then open <http://127.0.0.1:8080>. Endpoints can also be supplied via the
`SSHPIPERD_WEBADMIN_ENDPOINTS` env var (comma-separated). Pass
`--insecure` on the webadmin side when sshpiperd is started with
`--admin-grpc-insecure`. The same client library (`libadmin/`) is structured
so a future CLI tool (`sshpiperd-admin`) can reuse the discovery +
aggregator code.

## Plugins

### icons

 * 🔀: routing plugin
 * 🔒: additional challenge plugin
 * 📈: metrics plugin

Plugin list

 * [workingdir](plugin/workingdir/) 🔀: `/home`-like directory to managed upstreams routing by sshpiperd.
 * [yaml](plugin/yaml/) 🔀: config routing with a single yaml file.
 * [lua](plugin/lua/) 🔀🔒: scriptable plugin for custom routing and auth challenges.
 * [docker](plugin/docker/) 🔀: pipe into docker containers.
 * [kubernetes](plugin/kubernetes/) 🔀: manage pipes via Kubernetes CRD.
 * [azdevicecode](https://github.com/tg123/sshpiper-plugins/tree/main/azdevicecode) 🔒: ask user to enter [azure device code](https://docs.microsoft.com/en-us/azure/active-directory/develop/v2-oauth2-device-code) before login
 * [fixed](plugin/fixed/) 🔀: fixed targeting the dummy sshd server
 * [username-router](plugin/username-router/) 🔀: route based on username, the username format is `target+username`, where `target` is the target host and `username` is the username to use for that target.
 * [simplemath](plugin/simplemath/) 🔒: ask for very simple math question before login, demo purpose
 * [githubapp](https://github.com/tg123/sshpiper-gh) 🔀: login ssh with your github account
 * [restful](https://github.com/11notes/docker-sshpiper) by [@11notes](https://github.com/11notes) 🔀🔒: The rest plugin for sshpiperd is a simple plugin that allows you to use a restful backend for authentication and challenge.
 * [failtoban](plugin/failtoban/) 🔒: ban ip after failed login attempts
 * [openpubkey](https://github.com/tg123/sshpiper-openpubkey)🔀🔒: integrate with [openpubkey](https://github.com/openpubkey/openpubkey)
 * [metrics](plugin/metrics/) 📈: serve prometheus metrics on open connections and auth errors

## Screen recording

### asciicast

recording the screen in `asciicast` format <https://docs.asciinema.org/manual/asciicast/v2/>

To use it, start sshpiperd with `--screen-recording-format asciicast` and `--screen-recording-dir /path/to/recordingdir`

    Example:

    ```
    ssh user_name@
    ... do some commands
    exit

    asciinema play /path/to/recordingdir/<conn_guid>/shell-channel-0.cast

    ```

### typescript

recording the screen in `typescript` format (not the lang). The format is compatible with [scriptreplay(1)](https://linux.die.net/man/1/scriptreplay)


To use it, start sshpiperd with `--screen-recording-format typescript` and `--screen-recording-dir /path/to/recordingdir`

    Example:

    ```
    ssh user_name@127.0.0.1 -p 2222
    ... do some commands
    exit


    $ cd /path/to/recordingdir/<conn_guid>
    $ ls *.timing *.typescript
    1472847798.timing 1472847798.typescript

    $ scriptreplay -t 1472847798.timing 1472847798.typescript # will replay the ssh session
    ```


## Public key authentication when using sshpiper (Private key remapping)

During SSH publickey auth, [RFC 4252 Section 7](http://tools.ietf.org/html/rfc4252#section-7),
ssh client sign `session_id` and some other data using private key into a signature `sig`.
This is for server to verify that the connection is from the client not `the man in the middle`.

However, sshpiper actually holds two ssh connection, and it is doing what `the man in the middle` does.
the two ssh connections' `session_id` will never be the same, because they are hash of the shared secret. [RFC 4253 Section 7.2](http://tools.ietf.org/html/rfc4253#section-7).


To support publickey auth, `sshpiper` routing plugin must provide a new private key for the `upstream` to sign the `session_id`. This new private key is called `mapping key`.

How this work

```
+------------+        +------------------------+                       
|            |        |                        |                       
|   client   |        |   sshpiper             |                       
|   PK_X     +-------->      |                 |                       
|            |        |      v                 |                       
|            |        |   Check Permission     |                       
+------------+        |      |                 |                       
                      |      |                 |                       
                      |      |                 |     +----------------+
                      |      v                 |     |                |
                      |   sign again           |     |   server       |
                      |   using PK_Y  +-------------->   check PK_Y   |
                      |                        |     |                |
                      |                        |     |                |
                      +------------------------+     +----------------+
```

## Ports to other platforms

 * [sshpiper on OpenWrt](https://github.com/ihidchaos/sshpiper-openwrt) by [@ihidchaos](https://github.com/ihidchaos)

## Migrating from `v0`

### What's the major change in `v1`
 
 * low level sshpiper api is fully redesigned to support more routing protocols.
 * plugins system totally redesigned to be more flexible and extensible.
   * plugins are now separated from main process and no longer a single big binary, this allow user to write their own plugins without touching `sshpiperd` code.
 * `grpc` is first class now, the plugins are built on top of it

For plugins already in `v1`, you need change params to new params. However, not all plugins are migrated to `v1` yet, they are being migrated gradually. you can still use the old plugins in [`v0` branch](https://github.com/tg123/sshpiper/tree/v0)


## Contributing

see [CONTRIBUTING.md](CONTRIBUTING.md)

## License
MIT
