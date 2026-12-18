# Native and UI entry points deliberately have no dependency on each other.
.PHONY: native go-build go-check rust-build rust-check ui ui-check check go-proto contract-check reference plan-check authority-check sql-gen local-check isolation-probe

native: go-build rust-build

go-build:
	mkdir -p .build/bin
	cd node && GOWORK=off go build -mod=readonly -trimpath -o ../.build/bin/ ./cmd/bunker ./cmd/bunkerd

go-check:
	cd node && GOWORK=off go build -mod=readonly ./...
	cd node && GOWORK=off go vet -mod=readonly ./...
	cd node && GOWORK=off go test -mod=readonly ./...

rust-build:
	cargo build --locked --bin bunker-worker --bin bunker-authority --bin bunker-validator

rust-check:
	cargo test --locked --workspace

.PHONY: guest-artifacts build-admission-check mac-builder-refusal mac-builder-guard mac-desktop-check mac-retention-check mac-routing-check mac-placement-check mac-launch-check
build-admission-check:
	cd node && GOWORK=off GOPROXY=off \
		BUNKER_TEST_CRATE_CACHE="$${BUNKER_TEST_CRATE_CACHE:-$${CARGO_HOME:-$$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f}" \
		go test -mod=readonly -race -count=1 -timeout=120s ./internal/build/... ./internal/buildinput ./internal/identity/workload ./internal/policy ./internal/storage

.PHONY: mac-wasm
mac-wasm:
	test "$$(uname -sm)" = "Darwin arm64"
	test "$$(go env CGO_ENABLED)" = 1
	cargo build --locked --offline --bin bunker-worker --bin bunker-validator --bin bunker-authority
	python3 -B runtime/builder/package_mac.py

.PHONY: mac-builder-cli
mac-builder-cli:
	test "$$(uname -sm)" = "Darwin arm64"
	test "$$(go env CGO_ENABLED)" = 1
	mkdir -p .build/bin
	cd node && GOWORK=off GOPROXY=off go build -mod=readonly -tags=builder_vm -trimpath -o ../.build/bin/bunkerd-builder ./cmd/bunkerd
	cd node && GOWORK=off GOPROXY=off go build -mod=readonly -tags=builder_vm -trimpath \
		-ldflags="-X main.macPaperDaemon=$$(shasum -a 256 ../.build/bin/bunkerd-builder | cut -d' ' -f1)" \
		-o ../.build/bin/bunker-builder ./cmd/bunker

.PHONY: mac-author-check
mac-author-check: mac-builder-cli
	test "$$(uname -sm)" = "Darwin arm64"
	GOPROXY=off $(MAKE) go-build
	CARGO_NET_OFFLINE=true cargo build --locked --bin bunker-authority
	cd node && GOWORK=off GOPROXY=off \
		BUNKER_TEST_CRATE_CACHE="$${BUNKER_TEST_CRATE_CACHE:-$${CARGO_HOME:-$$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f}" \
		go test -mod=readonly -race -count=1 -tags=integration -v -timeout=120s \
		-run '^(TestMacPaperBuildCLI|TestPaperReviewAndPairs|TestPaperApprovalWire|TestFreezePaper.*|TestReadBuildApproval.*|TestBuildCLI.*)$$' ./internal/build ./cmd/bunker

mac-builder-refusal:
	test "$$(uname -sm)" = "Darwin arm64"
	cd node && GOWORK=off GOPROXY=off \
		BUNKER_TEST_CRATE_CACHE="$${BUNKER_TEST_CRATE_CACHE:-$${CARGO_HOME:-$$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f}" \
		go test -mod=readonly -tags=builder_vm -race -v -count=1 -timeout=190s -run '^TestMacBuilderRefusal$$' ./internal/build

# Two real offline Rust builds. TOOLS is the folder written by
# python3 -B runtime/builder/recipes/native.py --media.
.PHONY: mac-builder-rust
mac-builder-rust: mac-builder-cli
	test -f "$(TOOLS)/tools.list"
	cd node && GOWORK=off GOPROXY=off BUNKER_TEST_BUILDER_TOOLS="$(realpath $(TOOLS))" \
		BUNKER_TEST_CRATE_CACHE="$${BUNKER_TEST_CRATE_CACHE:-$${CARGO_HOME:-$$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f}" \
		go test -mod=readonly -tags='builder_vm integration' -v -count=1 -timeout=600s -run '^TestMacBuilderRustQualification$$' ./internal/build

mac-builder-guard:
	test "$$(uname -sm)" = "Darwin arm64"
	test "$$(go env CGO_ENABLED)" = 1
	cd node && GOWORK=off GOPROXY=off \
		BUNKER_TEST_CRATE_CACHE="$${BUNKER_TEST_CRATE_CACHE:-$${CARGO_HOME:-$$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f}" \
		go test -mod=readonly -tags=builder_vm -race -v -count=1 -timeout=190s \
		-run '^(TestMacBuilder(Controller|Guardian)Loss|TestBoot(Guard|Capacity|Slot|Flight|AdmissionBeforeReadingMedia).*|TestSpawnBootGuard.*|TestRunBootAmbientDescriptor)$$' ./internal/build

# Uses only the reviewed repository fixtures and disposable profiles.
# Keep Cargo invocations sequential while the native binaries are pinned.
mac-retention-check:
	test "$$(uname -sm)" = "Darwin arm64"
	$(MAKE) native
	$(MAKE) guest-artifacts
	cd node && GOWORK=off GOPROXY=off go test -mod=readonly -race -count=1 -tags=integration -timeout=120s \
		-run '^(TestOwnerToCLI|TestSignedRetention|TestValidatorFailureReleasesHold|TestProofHandlersSeal)$$' -v ./internal/provider/leases

mac-routing-check: mac-retention-check
	cd node && GOWORK=off GOPROXY=off go test -mod=readonly -race -count=1 -tags=integration -timeout=120s \
		-run '^TestSignedApplicationRoutes$$' -v ./internal/provider/leases

.PHONY: mac-handover-check mac-availability-check
mac-availability-check:
	test "$$(uname -sm)" = "Darwin arm64"
	$(MAKE) native
	$(MAKE) guest-artifacts
	cd node && GOWORK=off GOPROXY=off go test -mod=readonly -race -count=1 -tags=integration -timeout=335s \
		-run '^(TestDaemonStandbyService|TestDaemonAvailability|TestAvailability.*|TestReaderAvailability.*|TestReaderOnlyFutureSeed|TestFixedReaderClockRollback|TestHandoverClock.*|TestReadCompletion.*|TestConcurrentReadObservations|TestReadAttemptDeadline|TestReadClockResetBeforeCompletion|TestStandbyAvailability.*|TestStandbyRetry.*|TestAuthMethodScope)$$' -v \
		./internal/provider/leases ./internal/appclient ./internal/routing ./internal/api ./internal/rpc ./cmd/bunker ./cmd/bunkerd

mac-handover-check:
	test "$$(uname -sm)" = "Darwin arm64"
	$(MAKE) native
	$(MAKE) guest-artifacts
	cd node && GOWORK=off GOPROXY=off go test -mod=readonly -race -count=1 -tags=integration -timeout=380s \
		-run '^(TestDaemonHandover|TestDaemonStandbyService|TestSignedHandover|TestDirectoryStandbyExchange|TestStandby.*|TestHandover.*|TestReaderClock.*|TestRequestLeaseAfterFailedDial|TestLeaseDialCooldown|TestEmptyOfferReset|TestLeaseOfferRequalification|TestOfferPinAndReplay|TestSubmitCheckedAfterStage|TestExpiredProposal|TestHeldLeasesObserved.*|TestReleaseLeaseObserved.*|TestOpenCommittedRequester.*|TestUsableStandby|TestRequesterStandbyOptions|TestPrepareHandoverRequiresUsableIntervals|TestPlacementCodec|TestDeploymentHandover.*)$$' -v \
		./internal/provider/leases ./internal/p2p ./internal/appclient ./internal/routing ./internal/storage ./internal/rpc ./cmd/bunkerd

mac-placement-check:
	test "$$(uname -sm)" = "Darwin arm64"
	$(MAKE) native
	$(MAKE) guest-artifacts
	cd node && GOWORK=off GOPROXY=off go test -mod=readonly -race -count=1 -tags=integration -timeout=325s \
		-run '^TestDaemon(Placement|StageCapacity|Requester|Launch|PrefetchRelease|PartialStaging|Retire)$$' -v ./internal/provider/leases

mac-launch-check:
	test "$$(uname -sm)" = "Darwin arm64"
	$(MAKE) native
	$(MAKE) guest-artifacts
	node apps/desktop/native/build.mjs
	node apps/desktop/build.mjs
	cd node && GOWORK=off GOPROXY=off BUNKER_TEST_PROVIDER_DESKTOP=1 go test -mod=readonly -race -count=1 -tags=integration -timeout=310s \
		-run '^TestDaemon(Launch|Handover)$$' -v ./internal/provider/leases

# Complete Cargo commands before pinning the worker. A concurrent Cargo test
# with different feature flags can replace target/debug/bunker-worker.
mac-desktop-check:
	test "$$(uname -sm)" = "Darwin arm64"
	$(MAKE) native reference
	python3 -B tests/desktop/build.py
	pnpm --filter @bunker/desktop run test:control
	pnpm --filter @bunker/desktop run test:electron
	pnpm --filter @bunker/desktop run test:electron-peers
	pnpm --filter @bunker/desktop run test:electron-jobs
	pnpm --filter @bunker/desktop run test:electron-paper

guest-artifacts:
	cargo build --locked --target wasm32-unknown-unknown --profile guest -p paper-index -p runtime-probe
	cargo run --locked --bin bunker-component -- target/wasm32-unknown-unknown/guest/paper_index.wasm target/paper-index.component.wasm
	cargo run --locked --bin bunker-component -- target/wasm32-unknown-unknown/guest/runtime_probe.wasm target/runtime-probe.component.wasm

reference: guest-artifacts
	cargo test --locked -p bunker-wasm --features reference-tests --lib --test reference

.PHONY: typescript-guest-check mac-typescript-guest
# Trusted SDK fixtures only. The normal runtime has no source compiler.
typescript-guest-check:
	test -s target/wasm32-unknown-unknown/guest/paper_index.wasm
	test -s target/paper-index.component.wasm
	pnpm exec tsc --noEmit -p sdk/typescript/tsconfig.json
	pnpm exec vitest run tests/sdk/guest.test.ts
	node sdk/typescript/guest/build.mjs
	cargo test --locked --offline -p bunker-wasm --features typescript-guest-tests --test typescript_link
	cargo test --locked --offline -p bunker-wasm --features typescript-guest-tests --test typescript_guest -- --nocapture

mac-typescript-guest:
	test "$$(uname -sm)" = "Darwin arm64"
	test "$$(go env CGO_ENABLED)" = 1
	test -s target/paper-typescript.component.wasm
	cd node && GOWORK=off GOPROXY=off go test -mod=readonly -tags=integration,typescript_guest \
		-run '^TestSandboxedTypeScriptGuest$$' -count=1 -timeout=40s -v ./internal/runtime

ui:
	pnpm run build

ui-check:
	pnpm run typecheck
	pnpm run lint
	pnpm run test

contract-check: rust-build
	cd node && GOWORK=off go test -count=1 -tags=integration -mod=readonly ./internal/rpc

plan-check: go-build
	node tests/plan-roundtrip.mjs

authority-check: rust-build go-build
	cd node && GOWORK=off go test -count=1 -tags=integration -mod=readonly ./internal/identity

isolation-probe:
	mkdir -p .build/bin
	rustc --edition 2024 -D warnings runtime/sandbox/probe.rs -o .build/bin/isolation-probe

local-check: native isolation-probe guest-artifacts
	cd node && GOWORK=off go test -count=1 -tags=integration -mod=readonly -timeout=120s ./cmd/bunkerd ./internal/runtime

check: go-check rust-check contract-check ui-check plan-check authority-check

SQLC ?= sqlc
sql-gen:
	cd node && $(SQLC) generate

go-proto:
	protoc -I protocol/protobuf --go_out=node --go_opt=module=bunker.local/node \
		--go-grpc_out=node --go-grpc_opt=module=bunker.local/node \
		bunker/control/v1/control.proto bunker/worker/v1/worker.proto
