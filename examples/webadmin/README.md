# Web admin console demo

Spins up an upstream sshd, `sshpiperd` with its admin gRPC API enabled,
`sshpiperd-webadmin` aggregating it into a browser dashboard, and
`sshpiperd-admin serve` exposing the same admin API over SSH for shell/CLI
use.

Start the demo:

```bash
docker compose up
```

Open the admin console at <http://127.0.0.1:8080>. This local demo explicitly
sets `SSHPIPERD_WEBADMIN_DISABLE_JWT_CHECK=true` and publishes the dashboard
on loopback. Anyone who can reach it can watch and terminate sessions.

In another terminal, connect a session through `sshpiper`:

```bash
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p 2222 demo@127.0.0.1
```

Password is `pass`. The session will appear in the admin console's
**Live sessions** table; click **view** to watch its terminal output live, or
**kill** to terminate it.

## OAuth2 Proxy: viewers and admins

The optional Compose overlay uses [OAuth2 Proxy](https://oauth2-proxy.github.io/oauth2-proxy/)
to terminate HTTPS and handle browser login. It forwards requests to web admin
over HTTP on the shared container loopback interface. Both `sshpiper-viewers` and `sshpiper-admins`
can list and watch sessions; only `sshpiper-admins` can terminate them.

1. Register a **dedicated OIDC client** with callback
   `https://localhost:8443/oauth2/callback`. Configure the provider to include
   `groups` as an array of group names in the **signed ID token**, not just in
   UserInfo or the access token. Adjust the example's group names and requested
   scopes to match your provider. This example does not refresh ID tokens, so
   use an ID token lifetime of at least five minutes or shorten
   `--cookie-expire=4m` in `docker-compose.oauth2.yml` to leave a margin
   before the token expires. After cookie expiry, the proxy returns `401`
   for `/api/` requests instead of sending the sign-in page to the dashboard's
   background requests. Reload the dashboard to sign in again.
2. Set `OIDC_ISSUER_URL` (HTTPS), `OIDC_CLIENT_ID`, and `OIDC_CLIENT_SECRET`
   in your shell. Set `OAUTH2_PROXY_COOKIE_SECRET` to a random secret, e.g.
   `export OAUTH2_PROXY_COOKIE_SECRET="$(openssl rand -base64 32 | tr -- '+/' '-_')"`.
   Set `OIDC_CA_BUNDLE` to a PEM CA bundle trusted for your issuer if the host
   does not provide `/etc/ssl/certs/ca-certificates.crt`.
3. Set `PROXY_TLS_CERT` and `PROXY_TLS_KEY` to the paths of a browser-trusted
   PEM certificate chain for `localhost` and its matching private key. Keep
   the key outside the repository. Compose mounts these files only into
   OAuth2 Proxy; the container user (UID `65532`) must be able to read them.
   `OIDC_CA_BUNDLE` is for verifying the issuer, not for serving HTTPS.
4. If the plain demo is running, stop it with `docker compose down` first.
   Run `docker compose -f docker-compose.yml -f docker-compose.oauth2.yml up --build`
   (Docker Compose 2.24.4+), then open <https://localhost:8443>.

OAuth2 Proxy handles browser login and forwards the ID token as a bearer token
in the `Authorization` header. Web admin verifies the signature against the issuer's published
keys, plus issuer, client ID (audience), and expiry on every HTTP request.
It ignores identity/group headers. Without a valid token the dashboard and API
return `401`. A viewer sees no kill button and receives `403` on a session
`DELETE`. `--kill-group` matches an exact, case-sensitive group in the verified
token; omitting it in OIDC mode makes everyone read-only. `--allow-kill=false`
disables termination even for admins.

By default `sshpiperd-webadmin` refuses to start without `--oidc-issuer-url`
and `--oidc-client-id`. To serve without authentication, explicitly set
`--disable-jwt-check` (or `SSHPIPERD_WEBADMIN_DISABLE_JWT_CHECK=true`) and
omit both OIDC settings and `--kill-group`. In that mode only `--allow-kill`
controls termination; no JWT claims or group headers are used.

Only the proxy publishes a browser entry point; web admin and admin gRPC use
loopback inside the shared container network namespace. The unauthenticated SSH
admin CLI demo is not started. For a different hostname, update the certificate,
published address, proxy `--redirect-url`, and registered callback together.

## CLI access (`sshpiperd-admin`)

The `admin` service runs `sshpiperd-admin serve` on port `2223`. SSH into it
to run admin subcommands (`list`, `kill`, `stream`) against the same
`sshpiper:8222` admin gRPC endpoint.

For the demo it's started with `--no-auth` so any ssh client is accepted; in
production pass `--authorized-keys` instead.

```bash
# list active sessions
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p 2223 admin@127.0.0.1 list

# stream a live session (raw bytes, Ctrl-C to stop)
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p 2223 admin@127.0.0.1 stream <session-id>

# kill a session
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p 2223 admin@127.0.0.1 kill <session-id>

# or open an interactive shell with the same commands available
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
    -p 2223 admin@127.0.0.1
```

## How it works

- `sshpiper` runs the [`fixed`](../../plugin/fixed) plugin to route every
  connection to the demo `sshd`. It exposes the admin gRPC API on port `8222`
  inside the compose network via `--admin-grpc-port=8222`. For this local
  demo the admin API uses plaintext gRPC (`--admin-grpc-insecure`); production
  deployments should provide `--admin-grpc-tls-cert`/`--admin-grpc-tls-key`
  (and ideally `--admin-grpc-tls-cacert` for mTLS).
- `webadmin` runs `sshpiperd-webadmin` (built into the same image) and connects
  to `sshpiper:8222` over plaintext gRPC (`SSHPIPERD_WEBADMIN_INSECURE=true`).
  It serves an HTML/JS dashboard on port `8080`.
- `admin` runs `sshpiperd-admin serve` (built into the same image) and
  exposes the admin API over SSH on port `2223`. Each session's exec or
  shell request is dispatched to the same `list` / `kill` / `stream`
  subcommands, talking to `sshpiper:8222` (`SSHPIPERD_ADMIN_ENDPOINTS`).

For multi-instance deployments, set
`SSHPIPERD_WEBADMIN_ENDPOINTS=host1:8222,host2:8222,...` (or
`SSHPIPERD_ADMIN_ENDPOINTS=...` for the CLI).
