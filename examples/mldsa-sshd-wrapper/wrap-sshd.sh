#!/bin/sh
# Put sshpiperd in front of an existing (possibly old) local sshd so that
# clients authenticate with post-quantum hybrid ssh-mldsa44-ed25519 keys and
# only see an ssh-mldsa44-ed25519 host key and a post-quantum key exchange,
# without upgrading or reconfiguring sshd itself.
#
#   wrap-sshd.sh enroll <user> [ssh-mldsa44-ed25519 AAAA... [comment]]
#       Add the sshpiper mapping key to ~user/.ssh/authorized_keys so sshd
#       accepts logins forwarded by sshpiperd, and optionally the user's
#       ssh-mldsa44-ed25519 client key, pasted as one line (a .pub file path
#       or - for stdin also work). Restart the wrapper after enrolling a new user.
#   wrap-sshd.sh [run]
#       Serve enrolled users. Clients log in with an ssh-mldsa44-ed25519 key
#       listed in their ~/.ssh/authorized_keys (sshd itself ignores it).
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
AUTHORIZED_KEYS=${AUTHORIZED_KEYS:-.ssh/authorized_keys}
MAPPING_KEY_FROM=${MAPPING_KEY_FROM-127.0.0.1,::1}
STATE_DIR=${STATE_DIR:-/etc/sshpiperd/mldsa-wrapper}

umask 077
mkdir -p "$STATE_DIR"

# The key sshpiperd uses to log in to sshd for clients it has verified.
mapping_key="$STATE_DIR/id_ed25519"

# "name:home" for every user; USERS overrides the passwd database.
list_users() {
	if [ -n "${USERS:-}" ]; then
		printf '%s\n' "$USERS"
	else
		getent passwd | cut -d : -f 1,6
	fi
}

user_home() {
	list_users | while IFS=: read -r name home; do
		if [ "$name" = "$1" ]; then
			echo "$home"
			break
		fi
	done
}

# append_line FILE LINE keeps LINE on its own line.
append_line() {
	if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then
		echo >>"$1"
	fi
	printf '%s\n' "$2" >>"$1"
}

enroll() {
	name=$1
	home=$(user_home "$name")
	if [ -z "$home" ]; then
		echo "unknown user $name" >&2
		exit 1
	fi

	if [ ! -f "$mapping_key" ]; then
		ssh-keygen -q -t ed25519 -N '' -C sshpiper-mldsa-wrapper -f "$mapping_key"
	fi
	mapping_pub=$(cut -d ' ' -f 1,2 "$mapping_key.pub")

	keys="$home/$AUTHORIZED_KEYS"
	if [ ! -f "$keys" ]; then
		mkdir -p "$(dirname "$keys")"
		: >"$keys"
		chown "$name" "$(dirname "$keys")" "$keys"
	fi

	restart=
	if ! grep -qF "$mapping_pub" "$keys"; then
		restart=", restart the wrapper to apply"
		options=
		if [ -n "$MAPPING_KEY_FROM" ]; then
			options="from=\"$MAPPING_KEY_FROM\" "
		fi
		append_line "$keys" "${options}${mapping_pub} sshpiper-mldsa-wrapper"
	fi

	if [ $# -gt 1 ]; then
		shift
		case "$1" in
		ssh-*)
			# The key line pasted as arguments, e.g. the output of
			# `cat ~/.ssh/id_mldsa44_ed25519.pub`.
			client_pub="$*"
			;;
		-)
			client_pub=$(head -n 1)
			;;
		*)
			client_pub=$(head -n 1 "$1")
			;;
		esac
		# Drop CRs a terminal or editor may have pasted.
		client_pub=$(printf '%s' "$client_pub" | tr -d '\r')
		# Split into fields without expanding globs in the comment.
		set -f
		# shellcheck disable=SC2086
		set -- $client_pub
		set +f
		if [ $# -lt 2 ] || [ "$1" != ssh-mldsa44-ed25519 ] ||
			! printf '%s' "$2" | grep -Eq '^[A-Za-z0-9+/]+={0,2}$'; then
			echo "not an ssh-mldsa44-ed25519 public key: $client_pub" >&2
			exit 1
		fi
		if ! grep -qF "$1 $2" "$keys"; then
			append_line "$keys" "$client_pub"
		fi
	fi

	echo "enrolled $name in $keys$restart" >&2
}

run() {
	if [ ! -f "$mapping_key" ]; then
		echo "no user enrolled, run: $0 enroll <user>" >&2
		exit 1
	fi
	mapping_pub=$(cut -d ' ' -f 1,2 "$mapping_key.pub")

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

	case "$SSHD_HOST" in
	*:*) sshd_addr="[$SSHD_HOST]:$SSHD_PORT" ;;
	*) sshd_addr="$SSHD_HOST:$SSHD_PORT" ;;
	esac

	config="$STATE_DIR/sshpiperd.yaml"
	printf 'version: "1.0"\npipes:\n' >"$config"
	list_users | while IFS=: read -r name home; do
		keys="$home/$AUTHORIZED_KEYS"
		[ -n "$name" ] && [ -f "$keys" ] || continue
		grep -qF "$mapping_pub" "$keys" || continue

		# authorized_keys is read on every login, so client key changes
		# apply at once.
		cat >>"$config" <<EOF
- from:
    - username: "$name"
      authorized_keys: "$keys"
  to:
    host: "$sshd_addr"
    username: "$name"
    private_key: "$mapping_key"
    known_hosts: "$known_hosts"
EOF
		echo "wrapping user $name" >&2
	done
	if ! grep -q '^- from:' "$config"; then
		echo "no user enrolled, run: $0 enroll <user>" >&2
		exit 1
	fi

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
}

case "${1:-run}" in
enroll)
	if [ $# -lt 2 ]; then
		echo "usage: $0 enroll <user> [ssh-mldsa44-ed25519 AAAA... | key.pub | -]" >&2
		exit 2
	fi
	shift
	enroll "$@"
	;;
run)
	run
	;;
*)
	echo "usage: $0 [run] | enroll <user> [ssh-mldsa44-ed25519 AAAA... | key.pub | -]" >&2
	exit 2
	;;
esac