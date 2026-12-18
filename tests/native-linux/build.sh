#!/bin/bash
# Linux amd64 only. Called in a fresh source directory with a private build HOME.
set -euo pipefail
umask 077
[[ $(uname -sm) == 'Linux x86_64' && $EUID -ne 0 && -f node/go.mod ]]
root=$PWD
cache=$HOME
tools=$cache/tools
export PATH="$tools/rust/bin:$tools/usr/lib/go-1.26/bin:$tools/usr/bin:/usr/bin:/bin"
export LD_LIBRARY_PATH="$tools/usr/lib/x86_64-linux-gnu"
export GOROOT="$tools/usr/lib/go-1.26" GOCACHE="$cache/go-cache" GOPATH="$cache/go"
export GOWORK=off GOENV=off GOTOOLCHAIN=local GOTELEMETRY=off GOMAXPROCS=4
# This is a manifest-verified archive. Never discover VCS metadata in an
# ancestor of the private build directory.
export GOFLAGS=-buildvcs=false
export GOPROXY=https://proxy.golang.org GOPRIVATE=bunker.local GOVCS='*:off'
export CARGO_HOME="$cache/cargo" CARGO_BUILD_JOBS=4 CARGO_NET_RETRY=2
export TMPDIR="$cache/tmp"
mkdir -p "$tools" "$cache/archives" "$TMPDIR"
exec 9>"$cache/build.lock"
flock -w 30 9
[[ $(df -Pk . | awk 'END{print $4}') -gt 12582912 ]] || { echo "Need 12 GiB free"; exit 1; }

# Ubuntu packages are authenticated by the existing signed APT metadata.
# Extract data files into this private directory, never run maintainer scripts.
if [[ ! -e $tools/.ubuntu-ready ]]; then
    (
      cd "$(mktemp -d "$cache/archives/ubuntu.XXXXXXXX")"
      apt-get -o Acquire::Retries=2 -o Acquire::http::Timeout=30 download \
        golang-1.26-go golang-1.26-src protobuf-compiler libprotobuf32t64 libprotoc32t64 musl musl-dev
      for archive in *.deb; do dpkg-deb --extract "$archive" "$tools"; done
      test -x "$GOROOT/bin/go"
      test -x "$tools/usr/bin/protoc"
      touch "$tools/.ubuntu-ready"
    )
fi

# SHA-256 values from the Rust 1.93.0 channel manifest. Extract only the
# compiler, Cargo and requested standard libraries. No rustup installation.
rust_component() {
    local package=$1 digest=$2 component=$3
    local name="${package%%@*}-1.93.0-${package#*@}" archive
    archive="$cache/archives/$name.tar.xz"
    if [[ ! -f $archive ]]; then
        curl -q --proto '=https' --fail --silent --show-error --retry 2 --max-time 240 \
            --max-filesize 268435456 -o "$archive.part" "https://static.rust-lang.org/dist/2026-01-22/$name.tar.xz"
        printf '%s  %s\n' "$digest" "$archive.part" | sha256sum --check --status
        mv -n "$archive.part" "$archive"
    fi
    printf '%s  %s\n' "$digest" "$archive" | sha256sum --check --status
    mkdir -p "$tools/rust"
    if [[ ! -e $tools/.$name ]]; then
        tar -xJf "$archive" --strip-components=2 --no-same-owner --no-same-permissions \
            -C "$tools/rust" "$name/$component"
        touch "$tools/.$name"
    fi
}
rust_component rustc@x86_64-unknown-linux-gnu 00c6e6740ea6a795e33568cd7514855d58408a1180cd820284a7bbf7c46af715 rustc
rust_component cargo@x86_64-unknown-linux-gnu c23de3ae709ff33eed5e4ae59d1f9bcd75fa4dbaa9fb92f7b06bfb534b8db880 cargo
rust_component rust-std@x86_64-unknown-linux-gnu a849a418d0f27e69573e41763c395e924a0b98c16fcdc55599c1c79c27c1c777 rust-std-x86_64-unknown-linux-gnu
rust_component rust-std@x86_64-unknown-linux-musl 874658d2ced1ed2b9bf66c148b78a2e10cad475d0a4db32e68a08900905b89b8 rust-std-x86_64-unknown-linux-musl
rust_component rust-std@wasm32-unknown-unknown 3100cb920ddac646943243f0eddd331128836b9161dd5f7b0a6c76375d39cc5e rust-std-wasm32-unknown-unknown

go version
rustc -Vv
cargo --version
protoc --version
test -e "$tools/usr/include/x86_64-linux-musl/setjmp.h"
export CC_x86_64_unknown_linux_musl=/usr/bin/cc
cc_include=$(cc -print-file-name=include)
test -d "$cc_include"
export CFLAGS_x86_64_unknown_linux_musl="-nostdinc -isystem $cc_include -isystem $tools/usr/include/x86_64-linux-musl"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$tools/rust/lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_RUSTFLAGS='-C target-feature=+crt-static -C relocation-model=static -C link-self-contained=yes'
export CARGO_TERM_QUIET=true
# Share a toolchain and dependency cache across snapshots. Use a fresh target
# directory for every source digest so a stale local executable cannot pass.
mkdir -p .build/bin
(cd node && go mod download && go mod verify)
cargo fetch --locked --target x86_64-unknown-linux-gnu --target x86_64-unknown-linux-musl --target wasm32-unknown-unknown
export GOPROXY=off CARGO_NET_OFFLINE=true
make go-build rust-build
make reference
cargo test --frozen --workspace
cargo build --frozen --target x86_64-unknown-linux-musl --bin bunker-worker
worker=target/x86_64-unknown-linux-musl/debug/bunker-worker
readelf -h "$worker" | grep 'Type:.*EXEC'
headers=$(readelf -l "$worker")
[[ $headers != *INTERP* && $headers != *DYNAMIC* ]]
# Use a private standalone copy, never write through Cargo's hard links.
install -m 0500 "$worker" target/debug/bunker-worker.static
mv -f target/debug/bunker-worker.static target/debug/bunker-worker
cmp "$worker" target/debug/bunker-worker
target/debug/bunker-worker --version
sha256sum target/debug/bunker-worker target/paper-index.component.wasm .build/bin/{bunker,bunkerd}
echo BUNKER_NATIVE_BUILT

# Run Go integration tests with the private static worker in place. Do not
# let a subsequent Cargo invocation replace it with a dynamic host build.
(
    cd node
    go vet -mod=readonly -tags=integration ./...
    go test -mod=readonly -count=1 -tags=integration -race -p=3 -timeout=180s ./...
)
echo BUNKER_NATIVE_BASELINE_PASS

# A delegated, transient user service contains all scope changes. Never
# relax AppArmor, namespace permissions or system-wide resource settings.
test -f node/internal/runtime/native_linux_test.go
cd node
go test -c -mod=readonly -tags=integration -o ../.build/bin/runtime.test ./internal/runtime
go test -c -mod=readonly -tags=integration -o ../.build/bin/bunkerd.test ./cmd/bunkerd
cd ..
systemd-run --user --pipe --collect --wait --quiet --working-directory="$root" \
  --property='Delegate=cpu memory pids' --property=DelegateSubgroup=control \
  --property=MemoryMax=3G --property=TasksMax=256 --property=RuntimeMaxSec=180 \
  /usr/bin/env -i HOME="$HOME" TMPDIR="$TMPDIR" PATH=/usr/bin:/bin \
  BUNKER_NATIVE_LINUX=1 /bin/bash tests/native-linux/delegated.sh
