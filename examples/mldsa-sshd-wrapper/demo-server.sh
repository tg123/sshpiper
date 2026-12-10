#!/bin/sh
# Starts the old sshd and wraps it, as an admin would on a real server.
set -eu

ssh-keygen -A
mkdir -p /run/sshd
# The old sshd keeps serving port 22; only the wrapper's port is published.
/usr/sbin/sshd

# Mapping key only; client keys are enrolled later with
#   docker compose exec server wrap-sshd.sh enroll alice ssh-mldsa44-ed25519 AAAA...
# and apply without a restart because authorized_keys.sshpiper is read on every login.
wrap-sshd.sh enroll alice
exec wrap-sshd.sh