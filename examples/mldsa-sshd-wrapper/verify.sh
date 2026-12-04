#!/bin/sh
# Runs the Docker demo end to end: an OpenSSH 10.6 client enrolls an
# ssh-mldsa44-ed25519 key and logs in through wrap-sshd.sh to OpenSSH 9.2,
# and an OpenSSH 9.8 client is refused.
set -eu

cd "$(dirname "$0")"
compose="docker compose --project-name sshpiper-mldsa-wrapper-verify"

cleanup() {
	status=$?
	if [ "$status" -ne 0 ]; then
		$compose logs --no-color server || true
	fi
	$compose down --volumes >/dev/null 2>&1 || true
	exit "$status"
}
trap cleanup EXIT

$compose up --detach --build

i=0
until $compose logs server 2>/dev/null | grep -q "sshpiperd is listening"; do
	i=$((i + 1))
	if [ "$i" -gt 60 ]; then
		echo "FAIL: wrapper did not start" >&2
		exit 1
	fi
	sleep 1
done

echo "== client: generate an ssh-mldsa44-ed25519 key"
$compose exec -T client sh -c 'mkdir -p ~/.ssh && ssh-keygen -q -t mldsa44-ed25519 -N "" -f ~/.ssh/id_mldsa44_ed25519'
pub=$($compose exec -T client cat /root/.ssh/id_mldsa44_ed25519.pub)
echo "$pub" | cut -c 1-72

echo "== server: enroll the pasted key line"
# shellcheck disable=SC2086 # split the line as a user pasting it would
$compose exec -T server wrap-sshd.sh enroll alice $pub

echo "== client: log in with OpenSSH 10.6"
out=$($compose exec -T client ssh -v \
	-o BatchMode=yes -o StrictHostKeyChecking=accept-new \
	-p 2222 alice@server \
	'echo "logged in as $(whoami) to $(dpkg-query -W -f "\${Package} \${Version}" openssh-server)"' 2>&1)
echo "$out" | grep -E "kex: algorithm|kex: host key algorithm|Server accepts key|logged in as"
for want in \
	"kex: algorithm: mlkem768x25519-sha256" \
	"kex: host key algorithm: ssh-mldsa44-ed25519" \
	"MLDSA44-ED25519" \
	"logged in as alice to openssh-server 1:9.2"; do
	if ! echo "$out" | grep -qF "$want"; then
		echo "FAIL: missing \"$want\"" >&2
		echo "$out" >&2
		exit 1
	fi
done

echo "== old-client: OpenSSH 9.8 is refused"
if old=$($compose exec -T old-client ssh -o BatchMode=yes -o StrictHostKeyChecking=no \
	-p 2222 alice@server true 2>&1); then
	echo "FAIL: OpenSSH 9.8 logged in" >&2
	exit 1
fi
echo "$old" | grep "no matching"

echo "PASS"