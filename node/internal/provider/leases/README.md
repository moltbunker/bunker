# Public fixture leases

The [placement test](network_test.go) uses a hybrid requester A with one local
reservation and provider-only peers B and C. The remote peers communicate
over authenticated loopback QUIC and TCP. Each holds its own profile lock,
SQLite database and scheduler. The resource telemetry and the qualification
signal for isolated execution are synthetic test inputs. The [daemon placement test](#first-placement-through-the-daemon) separately exercises live remote admission.

## Trust and scope

The operator preapproves an exact [slot](../../identity/peer/lease_types.go)
on each side independently. It pins the network, requester, provider, agent,
public release digest, deployment and job IDs, lease ID, slot, generation,
serving window, mandatory limits, retained bytes, traffic budget, public
privacy class, cancellation rule and zero spending ceiling. This fixture uses
the [public corpus](../../../../tests/fixtures/papers.tsv) as its release input.
The deployment intent uses a separate normalized plan digest. Provisioning
these grants securely is a prerequisite. Invitation, offer and lease signatures
do not establish owner authority or a global nonconflicting schedule.

A requester peer signs the exact slot and the original signed offer, its SHA-256
digest and nonce. The provider signs the SHA-256 of that entire signed request,
the network, both public keys, lease ID and acceptance timestamp. The domains
are `bunker/lease-request` and `bunker/lease-acceptance`. The two messages have
respective maxima of 4,096 and 1,024 bytes. They each occupy one direction of
a single `/bunker/<network>/reserve-lease/1.0.0` stream ending with FIN.

## Reservation and recovery

1. The requester stores the exact proposal under a pending deployment before
   sending. A retry retrieves those bytes. The local hybrid path uses the same
   checks without dialing its own listener.
2. The provider validates both independent peer pins and the entire approval,
   including the original offer at acceptance. It checks local readiness and
   reserves all worker slots atomically against live telemetry. The group holds
   one retained copy and one shared traffic budget.
3. SQLite checks the retained clock, slot generation, window conflicts and
   aggregate limits in the transaction storing the signed request and receipt.
   A failed admission releases tentative scheduler holds. An uncertain commit
   drains admission pending reconciliation. The reply is sent after commit.
4. The requester verifies both signatures and persists the receipt and intent
   link together. A lost answer can be recovered after offer expiry using the
   original request while the lease remains live. A receipt proves a historical
   peer claim. It cannot certify current availability, correct execution, actual
   retention, future liveness or a provider's clock.
5. The provider rechecks every live signed record against local approvals and
   restores its scheduler holds on boot before accepting new requests. A
   provider release requires the exact receipt. The exclusive end releases
   capacity, including on restart. Retained terminal records prevent reuse.
   This fixture caps the profile at 4,096 historical provider records.

A reservation starts at acceptance and may cover a prefetch interval before
the serving window. It grants no right to execute code, advertise an endpoint,
serve requests or charge money. Local cancellation can race a successful
remote commit. The resulting remote hold lasts until provider cleanup or its
exclusive end. There is no distributed transaction across the peers. Preserve
each profile and its trusted clock against rollback. An administrator replacing
the entire profile can defeat local history checks.

## Stopped provider withdrawal

Before signing either remote claim, the [shared check](proof_seal.go) binds the current receipt to an irreversible local [proof decision](../../storage/lease_proof.go). The reservation can still be probed and restored as usual. Even a failed signer after that commit prevents voluntary early withdrawal. Existing reservations without proof history remain ineligible. A permanently unsafe worker may still be withdrawn by the local containment path.

[Staging inspection and withdrawal](../../../../docs/development.md#withdraw-a-staged-reservation) require the stopped provider's own profile lock, an unexpired lease and the original signed public chain. The [stale configuration check](../../storage/staging_fence.go) prevents a withdrawn slot from advertising a reservation it cannot honor. The [process cases](prefetch_process_darwin_test.go) cover a partial reservation, a later start, an unclaimed live interval and duplicate withdrawal. The [launch case](launch_process_darwin_test.go) also attempts withdrawal after proof issuance and before the remote activation is installed.

After either proof, [release retirement](../../../../protocol/public-release.md#release-retirement) requires the independent owner's permanent refusal of activation. A separate [process test](retire_process_darwin_test.go) exercises both decision orders and cleanup on each stopped operator profile, including a prepared hybrid reservation.

## Signed public component check

The separate [Mac integration test](transfer_darwin_test.go) uses the [signed release profile](../../../../protocol/public-release.md) instead of the earlier corpus digest. It builds a reviewed fixture, signs its plan and public release with a disposable independent Rust authority and verifies the result in Go and the CLI. The reference hash in this test does not attest to an agent build. Each profile separately records an operator-approved release. Missing, revoked or superseded decisions deny transfer even for a complete cache hit.

A hybrid sender checks the local hold, exact invited recipient and countersigned receipt in its pending intent. Each receiver rechecks its durable local reservation and scheduler capacity. Failed sends consume budget. The [store](../../artifacts/store.go) verifies a recovered partial prefix, charges staged and in-flight bytes, and uses an exclusive atomic rename after the isolated validator succeeds. Recovered files are revalidated. An interruption can leave public bytes for a retry. No cached file becomes a route.

The paper installation requires two 512 MiB scheduler holds plus headroom for two concurrent child processes, each with a separate 512 MiB and 128 MiB scratch reservation. A four-slot budget therefore needs 2 GiB and at least 256 MiB plus the 29,083-byte reference. Each actual launch must still reserve its resources and pass the pinned-file and isolation checks. [Offers](../paper_capacity.go) exclude the extra slots and scratch headroom. The scheduler checks the entire batch and margin under one lock. A lease consumes the qualification until release or expiry and a new check. This applies even to a host that could fit multiple leases.

Only host readings are controlled in the signed three-profile test. The installation check runs the real validator and worker against the built-in reference. A callback can exercise the generic offer tests but cannot provide either installed executable. Runtime evidence starts at the beginning of the check and expires within 15 seconds. The reservation guard prevents a concurrent refresh from invalidating the evidence during commit. The provider can decline a new offer during that refresh. The [requester](../../../cmd/bunkerd/requester.go) may ask again for an unanswered offer within the original exchange deadline only while the journal is empty and the same grant remains valid. It cannot replace an existing proposal. The earliest caller, lease or release deadline bounds a fetch and the validator. Manager shutdown cancels both.

A trusted operator has to enable the [fixed query](readiness.go) separately for each exact slot. One service serializes that slot's probes, consumes each challenge before launch and allows at most one start per second. The local candidate is held in memory. An invalid worker pin withdraws the hold. A stale release, lost lease, closed manager or failed validator cannot authorize a probe. The staging daemon restricts private readiness and retention probes to the preapproved requester. Different keys and directories on a single Mac give no assurance of distinct operators or failure domains.

## Owner-approved activation and routing

The [routing case](routes_darwin_test.go) separately tests the [client](../../appclient/paper.go), [schedule](../../routing/activation.go) and [provider handler](serving.go). The [launch test](launch_darwin_test.go) uses the independent Rust signer, a disposable vault, two signed [retention claims](retention.go) and fresh readiness probes. A deliberate loss of the owner response exercises restart and recovery after evidence expiry. No private guest data or credentials are used. Open-read requests still require a matching authenticated invitation in this loopback profile. A service can answer only after an operator approves the exact release, lease, schedule, current local candidate and the very same worker configuration that ran its private probe. Requests and replies are bounded. Missing documents have a separate, request-bound result.

The test closes the original provider's listener, lease manager, artifact store and database. A second client starts its transport afterward, verifies the provisioned trust records and queries the survivors. It can reach the last provider after the first remote provider is revoked and disconnected. This tests locally cached public serving. It fetches signed records and all three committed contact sets through the [invited directory](directory.go) using one seed address and independently trusted pins. Open discovery, production deployment, relay forwarding, handover clock uncertainty and physical host failure remain open.

The [CLI test](reader_cli_darwin_test.go) then starts a separate daemon with a fresh reader checkpoint, two explicit seeds and the signed release history. The daemon must enforce the same issue ordering for a direct successor and for history import. The second release is the only one activated. The first remote peer has already stopped. The CLI must reach the survivor, handle a restart and honor a local reader revocation. A separate stalled-peer test delays the first application response but keeps its directory available. Both discovery and application streams recheck local trust after the peer challenge, before writing the request.

The [provider process test](resume_cli_darwin_test.go) transfers the last profile to a separate foreground daemon. The previous host, scheduler, file handles and database must close first. The daemon rechecks the local serving checkpoint and live Mac telemetry and invokes [Resume](resume.go) on its freshly bound listener. The test stops the process abruptly between reads, restarts it without an owner and finally revokes the release locally. See the [operator instructions](../../../../docs/development.md#resume-an-activated-provider) for the exact inputs and limits.

## Three foreground daemons

The [requester process test](requester_process_darwin_test.go) starts all three nodes through the standard daemon entry point. The CLI approves the plan, records a pending deployment and locks the local and two remote listeners. Restarting with [the selected requester configuration](../../../../docs/development.md#reserve-a-locked-placement) restores existing local obligations. The distinct CLI reservation call authorizes enrollment, live local admission and remote calls. Each server uses live Mac telemetry and installed test executables. The test stops one provider before admission, kills the requester after a partial reservation and checks exact recovery. After cancellation the local slots return to zero and the two remote holds remain. This test ends at public transfer. Proof collection and schedule approval are covered separately below.

The [foreground launch test](launch_process_darwin_test.go) continues with the same three-daemon setup, fresh profiles and a separate Rust signer. It collects three readiness claims and both retention signatures using the CLI. After a crash the same owner journal authorizes the same schedule with new evidence. Old approvals cannot commit that refreshed transcript. A second crash checks exact reply recovery with both other providers stopped. The CLI reports a committed activation separately from the fresh counts, which disappear on restart.

Each slot opens only after a separate operator decision, a check of the actual bound listener and a fresh validation of its cache. [The hybrid requester in slot one](resume.go) additionally checks the full paired requester journal during startup and every directory and application operation. A fresh reader contacts the last remaining provider after the requester and another provider stop. The test restarts the last provider, returns the requester to its original address, cancels and verifies that the local reservation drains and further recovery fails.

## Scheduled replacement in slot one

The [v2 test](handover_darwin_test.go) reserves a separate remote slot for D. Its signed interval begins at the exclusive end of the hybrid lease. Only B and C may supply the public bytes through the [standby source](standby_source.go). D must have the exact local activation pin, receipt and resource reservation before [prefetch](standby.go). It cannot contribute to initial readiness or retention. The [local timer](handover.go) checks the operator's clock bound against monotonic elapsed time. It can start a retained worker through the existing startup checks after the boundary. Loss of clock confidence requires the operator to stop using the grant.

Run [the handover check](../../../../docs/development.md#scheduled-handover-on-one-mac) for both single-source cases, final expiry and loss of both sources before transfer. The [schedule contract](../../../../protocol/public-release.md#scheduled-handover-v2) describes the separate signed profile. The [requester process test](handover_process_darwin_test.go) checks the selected four-member journal, partial acceptance, exact signer retry and recovery. The [service test](standby_process_darwin_test.go) uses an independent reader daemon across a gap in availability, the timed switch and a cache-only restart. All processes still share the same machine.

The [availability check](../../../../docs/development.md#diagnose-a-public-handover) compares the actual reader and standby CLI reports. A role can retain historical facts after the signed expiry without starting another operation. The standby timer, active service and diagnostic use one clock fault flag for the lifetime of the manager. A normal handover, a capacity wait and a schedule ending are distinct from a clock fault. [CheckHeldCapacity](lifecycle.go) checks the exact in-memory reservation without sweeping the ledger or paying for another transfer. Publication and the last verification remain historical when a temporary capacity failure prevents service. A released hold cannot imply usable capacity.

## First placement through the daemon

The [placement workflow](daemon_placement_darwin_test.go) uses two real daemon processes for the remote slots. Each creates its own profile and public transport identity. The [process helpers](stage_process_darwin_test.go) install local signed test executables and pass exact, separately verified approvals. The [requester](requester_cli_darwin_test.go) uses a standalone daemon and the real CLI to create the pending intent. After closing that daemon it reopens the same profile in the test process. The CLI locks the placement through the authenticated control API. The harness coordinates local and remote reservations, probes and activation with this same principal. It also controls the timing of the second TCP chunk. It cannot change a preapproved job, obtain a second offer while the slot is held, elicit a partial retention claim or send a public query to a staging listener.

The TCP daemon restarts with a partial cache. Replaying the original lease request recovers the same receipt and only the missing chunk crosses the wire. The local owner approves the schedule after all three readiness checks and both remote acknowledgements. The owner and requester then stop. A fresh serving process on each remote profile requires the exact local activation decision. The last provider recovers again after abrupt termination. After the fresh reader finishes, a standalone requester reboot checks the same lock, stale boot rejection, no implicit reservation and drain refusal. The [operator guide](../../../../docs/development.md#stage-a-remote-provider) lists the commands and prerequisites. This is a one-Mac test with a reviewed fixed component, controlled requester telemetry and live provider readings.
