#!/bin/sh
# OpenSSH >= 10.6 upstream that only accepts ssh-mldsa44-ed25519 host keys
# and user keys, used by the native macOS/Windows E2E suites.
set -e

# The static image was built with exec_prefix=/openssh and installed to /usr;
# sshd looks for sshd-session and sshd-auth under its build-time path.
[ -e /openssh ] || ln -s /usr /openssh

mkdir -p /etc/ssh /var/empty
cp /mldsa/ssh_host_mldsa44_ed25519_key /etc/ssh/
chmod 600 /etc/ssh/ssh_host_mldsa44_ed25519_key

adduser -D -s /bin/sh user
# A locked account ("!" password) would be refused by sshd.
echo 'user:unused-password' | chpasswd
mkdir -p /home/user/.ssh
cp /mldsa/id_mldsa44_ed25519.pub /home/user/.ssh/authorized_keys
chown -R user /home/user/.ssh
chmod 700 /home/user/.ssh
chmod 600 /home/user/.ssh/authorized_keys

exec /usr/sbin/sshd -D -e -f /mldsa/sshd_config
