#!/bin/sh
# Put sshpiperd in front of an existing (possibly old) local sshd so that
# clients only see an ssh-mldsa44-ed25519 post-quantum hybrid host key and a
# post-quantum key exchange, without upgrading or reconfiguring sshd itself.
#
# Clients need OpenSSH 10.6 or newer. Logins are passed through to sshd, whose
# own host key is pinned from its public key files.
#
# Every setting can be overridden through the environment, see README.md.
set -eu

SSHPIPERD=${SSHPIPERD:-/usr/local/bin/sshpiperd}
PLUGIN_DIR=${PLUGIN_DIR:-$(dirname "$SSHPIPERD")/plugins}
LISTEN_ADDRESS=${LISTEN_ADDRESS:-0.0.0.0}
LISTEN_PORT=${LISTEN_PORT:-2222}
SSHD_HOST=${SSHD_HOST:-127.0.0.1}
SSHD_PORT=${SSHD_PORT:-22}
SSHD_HOSTKEYS=${SSHD_HOSTKEYS:-/etc/ssh/ssh_host_*_key.pub}
STATE_DIR=${STATE_DIR:-/etc/sshpiperd/mldsa-wrapper}

umask 077
mkdir -p "$STATE_DIR"

# Pin the local sshd host keys so the inner hop is verified as well.
known_hosts="$STATE_DIR/sshd_known_hosts"
: >"$known_hosts"
for pub in $SSHD_HOSTKEYS; do
	[ -f "$pub" ] || continue
	printf '[%s]:%s %s\n' "$SSHD_HOST" "$SSHD_PORT" "$(cut -d ' ' -f 1,2 "$pub")" >>"$known_hosts"
done
if [ ! -s "$known_hosts" ]; then
	echo "no sshd host public keys found at $SSHD_HOSTKEYS" >&2
	exit 1
fi

config="$STATE_DIR/sshpiperd.yaml"
cat >"$config" <<EOF
version: "1.0"
pipes:
- from:
    - username: ".*"
      username_regex_match: true
  to:
    host: "$SSHD_HOST:$SSHD_PORT"
    known_hosts: "$known_hosts"
EOF

# The host key is generated on first start and reused afterwards.
exec "$SSHPIPERD" \
	--address "$LISTEN_ADDRESS" \
	--port "$LISTEN_PORT" \
	--server-key "$STATE_DIR/ssh_host_mldsa44_ed25519_key" \
	--server-key-generate-mode notexist \
	--server-key-generate-type ssh-mldsa44-ed25519 \
	--allowed-downstream-keyexchange-algos mlkem768x25519-sha256 \
	--allowed-downstream-pubkey-algos ssh-mldsa44-ed25519 \
	"$PLUGIN_DIR/yaml" --config "$config"
