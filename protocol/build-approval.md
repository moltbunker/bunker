# Public build authorization

[Wire profiles](README.md) · [Local exercise](../docs/development.md#review-a-public-build) · [Compiler isolation](../runtime/builder/README.md)

A single review covers one public candidate and one independent rebuild of the same frozen revision. Each operation has its own author signature, controller reservation and one-use ticket. An owner can authorize review of the public paper-index recipe before any compiler is installed. No build result, artifact release, lease or deployment is implied.

## Who verifies what

1. An agent controller starts [author-build](../node/cmd/bunker/author_build.go) with the public manifest, two local implementation files, pinned template and crate directories and an explicit public-source decision. The local daemon creates the ephemeral author key and agent ID. A daemon restart requires fresh review. A caller must authenticate this local session separately. The public key in a request cannot identify the intended author on its own.
2. On trusted inputs the owner runs a separate review. The [source reader](../node/internal/build/author_source.go) takes only the two explicit byte strings and ten fixed template files. [Freezing](../node/internal/build/freeze.go) checks the public profile and 34 locked crate archives and derives the plan, revision, resource, destination, input count and budget. A change to any committed byte changes the review. Public classification needs operator consent and examination of both files. A text filter alone cannot identify secrets.
3. The owner checks the peer, builder, author identity, budget, validity window, generation, previous checkpoint and both operation IDs. The [independent Rust vault](../runtime/crypto/authority/src/build_grant.rs) accepts only a typed request matching the separately reviewed digest and its owner key. It checks encoding, role separation and time and constructs a signed head and direct grant. The vault sees digests. It cannot inspect the source, prove consent or verify the hardware behind a builder pin.
4. The author verifies both signed payloads against its own frozen inputs before signing two [intents](../node/internal/identity/workload/build.go). The [controller verifier](../node/internal/build/author.go) independently freezes inputs, reconstructs the request and verifies both owner signatures and both agent signatures. It requires the expected author, agent ID, owner, audience, builder, tool pins, generation, predecessor, review and accepted head. Offline inspection opens no profile. It cannot establish that a head remains current.
5. Live admission is a separate controller operation. It requires the already enrolled peer, the current independent policy checkpoint and a new authorization check in the [SQLite transaction](../node/internal/storage/builds.go). On Mac, `accept-build-head` installs the explicitly pinned genesis or its immediate signed successor on a stopped, enrolled profile. It opens no signing key and spends no attempt. The [qualification command](../docs/development.md#qualify-an-offline-builder) uses the already installed head. It cannot change policy. The regular CLI contains no VM launch command.

## Canonical records

Each record below is a definite-length deterministic CBOR array. All keys and hashes are 32-byte byte strings. Integers are unsigned and minimally encoded. Embedded records and COSE envelopes are byte strings, except for the nested pair of proposals. Reject trailing data, unknown versions and extra or missing elements. The transport uses lowercase hex. Limits below apply before hex encoding.

```text
request  (512 bytes maximum)
["bunker/paper-build-review", 1, "research", owner, audience, author,
 builder, plan, revision, resource, input_bytes, generation,
 previous_head, candidate_operation, not_before_s, expires_s]

approval (4096 bytes maximum)
["bunker/paper-build-approval", 1, sha256(request), signed_head, signed_grant]

packet   (8192 bytes maximum)
["bunker/paper-build-proposal", 1, request, approval,
 [signed_candidate, signed_rebuild]]
```

Derive the candidate operation by replacing only the candidate field in the request with 32 zero bytes and hashing the deterministic CBOR array `["bunker/paper-build-operation", 1, agent_id, zeroed_request]`. Here the final element is the entire nested array. The rebuild operation is the hash of `["bunker/paper-build-rebuild", 1, candidate_operation]`. Use SHA-256 throughout. The request digest uses the final candidate value. The response digest correlates the exchange. Trust rests on the reconstructed signed payloads.

The four role keys must be distinct, canonical Ed25519 public keys outside the small-order subgroup. Input bytes range from 1 to 262144. Generation 1 requires a zero predecessor. Every successor requires its predecessor digest and the next generation. The generation and timestamps must fit positive signed 64-bit integers. The start is inclusive and the end exclusive, in Unix seconds, with a maximum duration of 3600 seconds. A detected clock rollback during verification fails closed.

The [policy records](../node/internal/policy/policy_types.go) have one public binding named `build`, operation 1, class 1, phases 7, no delegation and only the input byte ceiling set. The destination is the digest of `["bunker/build-destination", 1, "research/paper-index", builder]`. The checkpoint hashes the unsigned canonical head payload. The direct grant binds the same interval and permission, its ID equals the candidate operation, the parent is zero and the subject is the author key. Both signed agent intents include the hash of the complete grant envelope. Compare the [Go vector](../node/internal/build/author_vector_test.go) and [Rust vector](../runtime/crypto/authority/src/build_grant/tests.rs).

## Retry and recovery

The candidate must occupy ordinal one. The second reservation requires the controller's original candidate ticket for the same pair, database, evaluator and frozen recipe. The ledger checks the required ordinal while holding the transaction. Two competing candidates cannot consume both slots. Identical retries return the prior receipt without a new launch. Different signatures from another author or another grant cannot be spliced into the pair.

Losing the author before it returns the signed packet requires a new review. Losing a launch ticket after reservation leaves the attempt spent, including after a crash. A lost candidate ticket can therefore prevent a successful rebuild of that revision. This conserves the quota even when completion is uncertain. A successful comparison still needs two fresh launches, matching bytes, independent validation and separate [release approval](public-release.md).

Build approvals leave the release and activation journal unchanged. A signature alone cannot establish policy succession. Keep the latest accepted build head outside the rollbackable profile, install genesis deliberately and validate each successor against the prior trusted checkpoint. No packet may create, advance or renew policy by itself. A compromised local administrator, full profile rollback including all trusted pins, or two independent controllers with separate budgets fall outside this local quota guarantee.
