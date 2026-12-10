#!/bin/sh
# Put sshpiperd in front of an existing (possibly old) local sshd so that
# clients authenticate with post-quantum hybrid ssh-mldsa44-ed25519 keys and
# only see an ssh-mldsa44-ed25519 host key and a post-quantum key exchange,
# without upgrading or reconfiguring sshd itself.
#
#   wrap-sshd.sh enroll <user> [ssh-mldsa44-ed25519 AAAA... [comment]]
#       Add the sshpiper mapping key to ~user/.ssh/authorized_keys so sshd
#       accepts logins forwarded by sshpiperd. An optional client key goes in
#       authorized_keys.sshpiper (paste a line, give a .pub path or use - for
#       stdin). Restart the wrapper after enrolling a new user.
#   wrap-sshd.sh [run]
#       Serve enrolled users. Clients log in with an ssh-mldsa44-ed25519 key
#       listed in their ~/.ssh/authorized_keys.sshpiper.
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

# Updates authorized_keys as its owner, never as root: the user controls the
# path, which may be a symlink to a file the user must not be able to write.
# Reads the file path, the mapping key "type blob" and line, and the client
# key "type blob" and line (empty for none) from stdin, and prints "mapping"
# if it added the mapping key. Nothing user supplied is part of the script.
# shellcheck disable=SC2016
update_keys='set -eu
umask 077
IFS= read -r keys
IFS= read -r mapping_id
IFS= read -r mapping_line
IFS= read -r client_id
IFS= read -r client_line

# append_line FILE LINE keeps LINE on its own line.
append_line() {
	if [ -s "$1" ] && [ -n "$(tail -c 1 "$1")" ]; then
		echo >>"$1"
	fi
	printf "%s\n" "$2" >>"$1"
}

mkdir -p "$(dirname "$keys")"
if [ ! -f "$keys" ]; then
	: >>"$keys"
fi
if ! grep -qF "$mapping_id" "$keys"; then
	append_line "$keys" "$mapping_line"
	echo mapping
fi
: >>"$keys.sshpiper"
if [ -n "$client_line" ] && ! grep -qF "$client_id" "$keys.sshpiper"; then
	append_line "$keys.sshpiper" "$client_line"
fi'

# as_user USER SCRIPT runs SCRIPT with sh as USER.
as_user() {
	if [ "$(id -un)" = "$1" ]; then
		sh -c "$2"
	else
		su -s /bin/sh -c "$2" "$1"
	fi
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
	options=
	if [ -n "$MAPPING_KEY_FROM" ]; then
		options="from=\"$MAPPING_KEY_FROM\" "
	fi
	mapping_line="${options}${mapping_pub} sshpiper-mldsa-wrapper"

	client_id=
	client_pub=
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
		client_id="$1 $2"
	fi

	keys="$home/$AUTHORIZED_KEYS"
	if ! added=$(printf '%s\n' "$keys" "$mapping_pub" "$mapping_line" "$client_id" "$client_pub" |
		as_user "$name" "$update_keys"); then
		echo "failed to update $keys as $name" >&2
		exit 1
	fi

	restart=
	if [ "$added" = mapping ]; then
		restart=", restart the wrapper to apply"
	fi
	echo "enrolled $name (client key list: $keys.sshpiper)$restart" >&2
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

		# Skel matches keys, not sshd restrictions. Read only the
		# wrapper's own client key list, never sshd's authorized_keys.
		cat >>"$config" <<EOF
- from:
    - username: "$name"
      authorized_keys: "$keys.sshpiper"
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