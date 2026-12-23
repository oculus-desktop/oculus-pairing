#!/bin/bash
# Pairs two computers in folders, then uses a real sshd (as this user, on 127.0.0.1) and ssh on what the pairing wrote:
#   - the key is refused from outside the tailnet (the `from=` option), and works once that is widened to loopback
#   - the host key was pinned from the exchange: a changed host key is refused, never trusted on first use
#   - after Unpair the deck can no longer sign in, even with the old key file
# Usage: ssh-real.sh BUILD_DIR SSHD_ROOT   (SSHD_ROOT: openssh-server extracted from its RPM, if sshd isn't installed)
set -u
BUILD=$(realpath "$1")
ROOT=${2:-}
SSHD=${ROOT:+$ROOT/usr/bin/sshd}; SSHD=${SSHD:-$(command -v sshd)}
SESSION=${ROOT:+$ROOT/usr/libexec/openssh/sshd-session}; SESSION=${SESSION:-/usr/libexec/openssh/sshd-session}
AUTH=${ROOT:+$ROOT/usr/libexec/openssh/sshd-auth}; AUTH=${AUTH:-/usr/libexec/openssh/sshd-auth}
W=$(mktemp -d); U=$(id -un); PORT=${PORT:-2299}
fail=0
check() { if [ "$2" = ok ]; then echo "ok   $1"; else echo "FAIL $1"; fail=1; fi; }

ssh-keygen -q -t ed25519 -N "" -f $W/host_a
FIX=$BUILD/tests/pairing-fixture
cp $W/host_a.pub $W/shed-host.pub
$FIX pair $W $U >/dev/null || { echo "FAIL pairing"; exit 1; }
DECK=$W/deck/home/$U; SHED=$W/shed/home/$U
CFG="-F $DECK/.ssh/config -p $PORT -o HostName=127.0.0.1 -o ConnectTimeout=5 -o BatchMode=yes"

start_sshd() {
    cat > $W/sshd_config <<EOF
Port $PORT
ListenAddress 127.0.0.1
HostKey $1
AuthorizedKeysFile $SHED/.ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
UsePAM no
StrictModes no
PidFile $W/sshd.pid
SshdSessionPath $SESSION
SshdAuthPath $AUTH
EOF
    $SSHD -f $W/sshd_config -E $W/sshd.log
    sleep 0.5
}
stop_sshd() { [ -f $W/sshd.pid ] && kill $(cat $W/sshd.pid) 2>/dev/null; sleep 0.3; }
trap 'stop_sshd; rm -rf $W' EXIT

start_sshd $W/host_a
LINK=$(ls $DECK/.ssh/oculus-pair | grep -E '^[0-9a-f]{16}$' | head -1)
cp $DECK/.ssh/oculus-pair/$LINK $W/oldkey; chmod 600 $W/oldkey

out=$(ssh $CFG shed echo hello 2>&1 </dev/null | tr -d "\r"); echo "$out" | grep -qx hello && r=bad || r=ok
check "refused from outside the tailnet (from= option)" $r

sed -i 's|from="[^"]*"|from="127.0.0.1"|' $SHED/.ssh/authorized_keys
out=$(ssh $CFG shed echo hello 2>/dev/null </dev/null | tr -d "\r"); [ "$out" = hello ] && r=ok || r=bad
check "signs in with the pairing's key and the pinned host key" $r; [ $r = ok ] || echo "$out"

stop_sshd
ssh-keygen -q -t ed25519 -N "" -f $W/host_b
start_sshd $W/host_b
out=$(ssh $CFG shed echo hello 2>&1 </dev/null | tr -d "\r"); echo "$out" | grep -qi "host key verification failed\|REMOTE HOST IDENTIFICATION" && r=ok || r=bad
check "a different host key is refused" $r; [ $r = ok ] || echo "$out"

stop_sshd
start_sshd $W/host_a
$FIX unpair $W $U >/dev/null
grep -q "Host shed" $DECK/.ssh/config.d/oculus-pair 2>/dev/null && r=bad || r=ok
check "the name is gone from the deck after unpair" $r
out=$(ssh -i $W/oldkey -o IdentitiesOnly=yes -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -p $PORT $U@127.0.0.1 echo hello 2>&1 </dev/null | tr -d "\r")
echo "$out" | grep -qx hello && r=bad || r=ok
check "the old key no longer signs in to the shed after unpair" $r
exit $fail
