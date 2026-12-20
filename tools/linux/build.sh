#!/bin/sh
# Build an offline per-user bundle. Supply trusted static Linux binaries
# for the worker and authority. They are read as data, never executed.
set -eu
umask 077
if [ "$#" -ne 5 ]; then
    echo "usage: tools/linux/build.sh VERSION ARCH WORKER AUTHORITY NEW_DIRECTORY" >&2
    exit 2
fi
version=$1 arch=$2 worker=$3 authority=$4 out=$5
case "$arch" in arm64|amd64) ;; *) echo "choose arm64 or amd64" >&2; exit 2 ;; esac
case "$out" in -*|"") exit 2 ;; esac
for input in "$worker" "$authority"; do
    case "$input" in -*) exit 2 ;; esac
    [ -f "$input" ] && [ ! -L "$input" ] || exit 2
done
mkdir "$out"
out=$(cd "$out" && pwd -P)
mkdir "$out/bin"
cp "$worker" "$out/bin/bunker-worker"
cp "$authority" "$out/bin/bunker-authority"
cd "$(dirname "$0")/../.."
export GOTOOLCHAIN=local GOWORK=off GOPROXY=off CGO_ENABLED=0
sha() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1"
    else
        shasum -a 256 "$1"
    fi
}
digest() {
    result=$(sha "$1")
    printf '%s\n' "${result%% *}"
}
(
    cd node
    export GOOS=linux GOARCH="$arch"
    worker_pin=$(digest "$out/bin/bunker-worker")
    authority_pin=$(digest "$out/bin/bunker-authority")
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-X main.linuxWasmWorker=$worker_pin" -o "$out/bin/bunkerd" ./cmd/bunkerd
    daemon_pin=$(digest "$out/bin/bunkerd")
    go build -mod=readonly -trimpath -buildvcs=false -ldflags="-X main.linuxDaemonPin=$daemon_pin -X main.linuxAuthorityPin=$authority_pin" -o "$out/bin/bunker" ./cmd/bunker
    go build -mod=readonly -trimpath -buildvcs=false -o "$out/bunker-install" ../tools/linux/main.go
)
chmod 0500 "$out"/bin/* "$out/bunker-install"
(cd node && go run -mod=readonly -trimpath -buildvcs=false ../tools/linux/main.go pack \
    --bin "$out/bin" --out "$out/bundle.tar" --version "$version" --arch "$arch")
(cd "$out" && { sha bunker-install && sha bundle.tar; } > checksums.sha256)
