#!/bin/bash
set -euo pipefail
umask 077
root=$PWD
[[ $EUID -ne 0 && -x "$root/.build/bin/runtime.test" && ${BUNKER_NATIVE_LINUX:-} == 1 ]]
group=$(sed -n 's/^0:://p' /proc/self/cgroup)
[[ "$group" == /user.slice/*/run-*.service/control && "$group" != *".."* ]]
parent=/sys/fs/cgroup/${group%/control}
[[ -O "$parent" && -w "$parent/cgroup.subtree_control" ]]
printf '+cpu +memory +pids\n' > "$parent/cgroup.subtree_control"
run_required() {
    local package=$1 binary=$2 name=$3 duration=$4
    local path="$root/.build/bin/$binary.test"
    cd "$root/node/$package"
    [[ $("$path" -test.list "^$name$") == "$name" ]] || {
        echo "Missing required integration test $name" >&2
        return 1
    }
    local log="$root/.build/$binary.native.log"
    "$path" -test.run "^$name$" -test.v -test.timeout="$duration" | tee "$log"
    grep -Fq -- "--- PASS: $name (" "$log"
}
run_required internal/runtime runtime TestNativeLinuxWorker 80s
run_required cmd/bunkerd bunkerd TestPaperWorkflow 90s
echo BUNKER_NATIVE_INTEGRATION_PASS
