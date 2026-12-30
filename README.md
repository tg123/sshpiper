# sshpiper
![logo](cmd/sshpiperd-webadmin/internal/httpapi/web/assets/logo.png)

[![E2E](https://github.com/tg123/sshpiper/actions/workflows/e2e.yml/badge.svg)](https://github.com/tg123/sshpiper/actions/workflows/e2e.yml)
[![Docker Image](https://img.shields.io/docker/pulls/farmer1992/sshpiperd.svg)](https://hub.docker.com/r/farmer1992/sshpiperd)

`sshpiper` is a reverse proxy for SSH. Clients connect to one SSH endpoint;
plugins choose the destination server and how to authenticate to it. SSH shells,
SCP, and port forwarding work with an ordinary SSH client.

## Overview and Terminology

For example, a plugin can route Bob and Alice to different servers based on
the username each sends to the same proxy:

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

- **Downstream:** The client that connects to `sshpiperd`.
- **Upstream:** The SSH server that `sshpiperd` connects to on the client's behalf.
- **Plugin:** A program that can select the upstream and decide how to authenticate to it. For example, a client can log in with a password while the proxy uses a key for the upstream connection.
- **Additional challenge:** An extra authentication step a plugin requires before allowing the connection to proceed, such as prompting for a second factor.

## Quick start

This local demo uses Docker Compose and an SSH client. It runs `sshpiperd` and
an OpenSSH server in separate containers. Only the proxy is published to your
machine, on `127.0.0.1:2222`.

```sh
git clone https://github.com/tg123/sshpiper
cd sshpiper/examples/username-routing
docker compose run --build --rm -p 127.0.0.1:2222:2222 sshpiper
```

In another terminal, connect through the proxy and enter the demo password `pass`:

```sh
ssh -p 2222 -l 'sshd:2222+demo' 127.0.0.1 whoami
```

The expected output is `demo`. The [`username-router`](plugin/username-router/)
plugin splits `sshd:2222+demo` into the upstream address (`sshd:2222`) and the
login name (`demo`). The upstream checks the password and runs `whoami`.

To stop the demo, press Ctrl+C in the Compose terminal, then run `docker compose down`
there. For more runnable setups, see [examples/](examples/), including
[Git over SSH with Lua](examples/lua-publickey-git-routing/) and
[reverse tunnels](examples/revtunnel/).

## Session administration and recording

> [!WARNING]
> The web dashboard and its HTTP API have no built-in authentication. Anyone
> who can reach them can watch terminal output and terminate sessions. Before
> using the dashboard, put it behind a reverse proxy that authenticates
> operators, and block direct access to the dashboard port.

**Live sessions.** The optional admin gRPC API lets operators list sessions,
watch terminal output, and terminate connections. It is off by default. To
enable it, set `--admin-grpc-port` and supply `--admin-grpc-tls-cert` and
`--admin-grpc-tls-key`. Add `--admin-grpc-tls-cacert` to require client
certificates (recommended for production). These settings protect the gRPC
connection, not the dashboard's HTTP endpoint. See the [admin console example](examples/webadmin/)
for the `sshpiperd-webadmin` browser dashboard and the `sshpiperd-admin` CLI.

**Recordings.** To enable disk recording, set `--screen-recording-dir` to a
directory writable by the daemon. If the recorder cannot decode a malformed
SSH message, the daemon closes only that connection. Select the format with
`--screen-recording-format`:

| Format | Replay a session |
| --- | --- |
| [`asciicast`](https://docs.asciinema.org/manual/asciicast/v2/) | Run `asciinema play` on the session's `.cast` file. |
| [`typescript`](https://linux.die.net/man/1/scriptreplay) | Run `scriptreplay -t <session>.timing <session>.typescript` with the matching timing and transcript files. |

## Plugins

| In-tree plugin | What it does |
| --- | --- |
| [`fixed`](plugin/fixed/) | Forward password logins to one SSH server. |
| [`username-router`](plugin/username-router/) | Let the client select a destination with `target+username`. |
| [`workingdir`](plugin/workingdir/) | Configure a route per user with files in a directory tree. |
| [`yaml`](plugin/yaml/) | Define routes and authentication rules in YAML. |
| [`lua`](plugin/lua/) | Script routing decisions and authentication challenges in Lua. |
| [`docker`](plugin/docker/) | Route to Docker containers. |
| [`kubernetes`](plugin/kubernetes/) | Manage routes with Kubernetes custom resources. |
| [`revtunnel`](plugin/revtunnel/) | Register a reverse SSH tunnel and connect through it by ID. |
| [`failtoban`](plugin/failtoban/) | Ban IP addresses after failed login attempts. |
| [`metrics`](plugin/metrics/) | Export Prometheus metrics for connections and authentication errors. |
| [`simplemath`](plugin/simplemath/) | Try a keyboard-interactive challenge before routing (demo only). |

**External plugins:** [Azure device code](https://github.com/tg123/sshpiper-plugins/tree/main/azdevicecode),
[GitHub account login](https://github.com/tg123/sshpiper-gh),
[REST authentication](https://github.com/11notes/docker-sshpiper) by [@11notes](https://github.com/11notes),
and [OpenPubkey](https://github.com/tg123/sshpiper-openpubkey) are maintained outside this repository.

## Write your own plugin

A plugin is a separate executable. `sshpiperd` starts it and calls it over gRPC
on stdin/stdout, so you can change routing without rebuilding the daemon.
The [Go SDK](libplugin/) handles the transport; the
[protocol definition](libplugin/plugin.proto) lists the available callbacks.

1. **Copy a working plugin.** From the repository root, run
   `cp -R plugin/fixed plugin/myplugin`. In the copied `main.go`, change the
   template's `Name` to `myplugin`. The [original `fixed` plugin](plugin/fixed/main.go)
   shows how `CreateAndRunPluginTemplate` reads a `--target` flag and registers
   a `PasswordCallback` in `CreateConfig`.
2. **Choose the upstream.** In the callback, use `conn.User()` to select a
   route. Return a `libplugin.Upstream` with its `Uri` (for example,
   `tcp://build.internal:22`) and `Auth`, or return an error to reject the
   login. `fixed` uses `libplugin.CreatePasswordAuth(password)` to forward the
   password. It does **not** verify the upstream host key; for a real deployment,
   supply trusted OpenSSH `known_hosts` contents in `Upstream.KnownHostsData`.
3. **Build and run it.** With Go installed, run the commands below from the
   repository root. Replace `build.internal:22` with your SSH server:

   ```sh
   mkdir -p out/hostkeys
   go build -tags full -o ./out/myplugin ./plugin/myplugin
   (cd cmd/sshpiperd && go build -o ../../out/sshpiperd .)
   ./out/sshpiperd --address 127.0.0.1 --server-key-dir ./out/hostkeys \
     ./out/myplugin --target build.internal:22
   ```

Connect with `ssh -p 2222 your-user@127.0.0.1`. Daemon flags go **before** the
plugin path; plugin flags go **after** it. To chain plugins, separate their
commands with `--`. For example, [`simplemath`](plugin/simplemath/main.go) asks
a question, then returns `CreateNextPluginAuth` to pass control to a routing
plugin.

### Build from source

The plugins and admin tools live in the root Go module; the daemon has its own
module. If you want the browser dashboard, [build its frontend](cmd/sshpiperd-webadmin/internal/httpapi/web/#building)
first so the assets are embedded in the binary. Then build both Go modules
from the repository root:

```sh
mkdir -p out
go build -tags full -o ./out/ ./...
(cd cmd/sshpiperd && go build -o ../../out/ .)
```

## Public key authentication (private key remapping)

An SSH client [signs its session ID](https://www.rfc-editor.org/rfc/rfc4252#section-7)
to prove it holds its private key. The proxy opens a [separate SSH session](https://www.rfc-editor.org/rfc/rfc4253#section-7.2)
to the upstream, so it cannot reuse the client's signature. Instead, the routing
plugin verifies the downstream public key and supplies a **mapping key** to
authenticate to the upstream. Authorize the mapping key's public key on the
upstream server; the client's private key stays on the client.

`PublicKeyCallback` (`PublicKeyAuth` over gRPC) can run for an **unsigned**
offer. Return an error to reject the key. By default, the Go daemon saves the
returned route for that user, key and plugin stage. It waits for a valid
signature before dialing, calling `CreateConnCallback`, authenticating upstream
or applying a chain or retry decision. It does not call the plugin again for
the matching signature.

To defer plugin side effects such as starting a server, register **both**
`PublicKeyCallback` and `VerifiedPublicKeyCallback` (`PublicKeyAuthVerified`).
Check policy in the first callback and return `(nil, nil)` to accept. Only the
second callback supplies the route; an error or missing route fails the attempt.
Both checks also run when a client signs without first querying. Upgrade the
Go daemon before enabling this option: older versions reject the unknown
callback. Existing plugins need no changes, but any work they do inside
`PublicKeyCallback` still runs before proof of possession.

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

## Project links

- [Contributing and development setup](CONTRIBUTING.md)
- [OpenWrt port](https://github.com/ihidchaos/sshpiper-openwrt) by [@ihidchaos](https://github.com/ihidchaos)
- [Legacy v0 branch](https://github.com/tg123/sshpiper/tree/v0): v1 uses separate gRPC plugin executables. Check each plugin's options when migrating.
- [MIT license](LICENSE)
