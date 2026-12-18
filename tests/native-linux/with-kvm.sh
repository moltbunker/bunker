#!/bin/bash
# Keep the host result independent. Run KVM only after a complete native baseline.
set -euo pipefail
umask 077
[[ $EUID -ne 0 && $(uname -sm) == 'Linux x86_64' && -f node/go.mod ]]
mkdir -p .build
host_result=0
/bin/bash tests/native-linux/build.sh | tee .build/native.log || host_result=$?
if ! grep -Fxq 'BUNKER_NATIVE_BASELINE_PASS' .build/native.log; then
    echo 'Native baseline incomplete. Guest test refused.' >&2
    exit 1
fi
if [[ $host_result -ne 0 ]]; then
    echo 'BUNKER_NATIVE_INTEGRATION_FAILED'
fi
[[ -r /dev/kvm && -w /dev/kvm ]]
export GOROOT="$HOME/tools/usr/lib/go-1.26"
export PATH="$GOROOT/bin:/usr/bin:/bin" GOCACHE="$HOME/go-cache" GOPATH="$HOME/go"
export GOWORK=off GOPROXY=off GOENV=off GOTELEMETRY=off GOTOOLCHAIN=local GOMAXPROCS=4
export TMPDIR="$HOME/tmp"
exec 9>"$HOME/build.lock"
flock -w 30 9
pin=$(awk '$2 == "target/debug/bunker-worker" && NF == 2 {print $1}' .build/native.log)
[[ $pin =~ ^[0-9a-f]{64}$ ]]
printf '%s  target/debug/bunker-worker\n' "$pin" | sha256sum --check --status
python3 -B tests/linux/kernel.py amd64
python3 -B tests/linux/paper/paper.py kvm amd64 --worker-sha256 "$pin"
echo BUNKER_KVM_INTEGRATION_PASS
exit "$host_result"
