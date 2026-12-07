# pricklypair | proposed universal API v0
Status: SPECIFICATION ONLY. There is no production endpoint.

Transport: HTTPS for public requests and mutually authenticated channels between independent signers. Requests are versioned canonical bytes with idempotency keys, tenant-scoped identity, signer-group epochs and strict size limits.

## GET /v1/worlds/{world_id}/public

Return a freely copyable, versioned public coordinate with world ID, policy commitment, public key-group metadata, operation hashes, audience, recipient session, expiry and nonce. It contains no usable bearer authority. Sensitive operation content may be disclosed separately.

## POST /v1/worlds/{world_id}/sessions

Issue a fresh operation-specific session, authenticated to a relying-party origin or independently checked service identity. Bind account, caller, current policy epoch, exact operation bytes, intended and independently decoded effect, a one-use nonce, receiver identity and expiry. Real transport must authenticate and bind the receiver, not trust a caller-supplied string.

## POST /v1/worlds/{world_id}/witnesses

Accept operation-bound WebAuthn assertions, device signatures and eventually verified quantum-token results. Check each source protocol's actual transcript: challenge, relying-party scope, origin, presence/verification, intended operation, fresh nonce, receiver binding and factor uniqueness. Public coordinates cannot authorize alone. A convenience mode that issues a short-lived delegated session has separate bearer-token risks; strict physical-root mode issues no standing bearer authority.

## GET /v1/worlds/{world_id}/quantum-policy-plan

Research-only access compiler output: minimal winning groups, quantum no-cloning compatibility, separately minted quantum-state sectors, and mirrored minimal device outage sets. This is a mathematical plan, not quantum hardware or a certified signer.

## POST /v1/key-groups

Input: tenant, keyspace, cryptographic suite, t-of-n threshold, participant identities with independent administration, approved policy hash, recovery and revocation contract. DKG across independent signer hosts creates shares. Output: `key_id`, `public_key`, `epoch`, `participant_commitments`, `dkg_receipt`. No signing until DKG verifies.

## GET /v1/keys

Paged tenant-scoped list of key groups and aliases. Key groups are separate cryptographic objects; there is no fixed count in the schema. Practical quotas and signer resource bounds apply.

## POST /v1/policies/evaluate

Input: canonical policy tree with `principal`, `role`, `all`, `any` and `at_least(k,of)`, and independently authenticated approval attestations. Every threshold branch must have a distinct witness where distinct approval is required. Evaluation returns a receipt and a denial reason. An advisory decision on the gateway is never a signing authorization.

## POST /v1/authorize

Universal action for agents, humans and machine clients. Input: `tenant`, `principal`, `action_type`, `resource`, `surface`, `request_id`, `expires_at`, `key_group_ids`, exact protocol operation bytes (or a source-bound content address with immutable authenticated retrieval), `intended_effect`, `policy_hashes`, signer epochs and independently produced effect attestation.

The north representation is the intended action; the south representation is independently decoded from the exact operation bytes. Both must match under a complete observation contract. **All selected key groups must pass their own signer and policy gates before any signature or replay-state commit.** The coordinator never substitutes its own acceptance.

Output: `authorization_id`, state `pending|rejected|authorized`, precise denied condition, signed per-protocol artifact when available and portable receipt for independent verification. One request may require several distinct key groups and nested person/device/agent approvals.

## POST /v1/signatures

Low-level single-key signing request for an already verified typed effect, pinned suite, source hash, policy hash, explicit audience, nonce/session and replay counter. Return job ID and state. Production signers validate the entire authorization transcript independently.

## GET /v1/signatures/{job_id}

Return state, canonical signed payload digest, signature (if signed), public key, suite, signing group and receipt. Never report completed success until the signature is independently verified.

## POST /v1/verify

Input: signed payload, public key, suite and receipt, with trusted policy and signer identity roots. Output independent signature, authorization and mirror-seam results, including the exact byte digest. Clients can verify offline against existing roots, without the pricklypair API.

## GET /v1/receipts/{receipt_id}

Immutable, versioned source-bound log entry including intent/effect digests, exact bytes digest, mirrored chart witness, epoch, policy digest, signer group and attested approvals, aggregate public key, signature and prior receipt hash. Exclude secrets and private operation contents by default.

## POST /v1/key-groups/{key_id}/rotate

Create a new epoch and optionally refresh shares with distinct recovery approval. A legacy seed import needs an audited separate process. Raw seed export is not the universal API's default.

## Adapter contract

Every adapter uses the same typed authorization request and a distinct protocol verifier. Bitcoin returns BIP-340-compatible artifacts where supported. WebAuthn follows RP origin/challenge constraints and platform user-verification requirements. TOTP derives an RFC 6238 code from a separate protected per-service secret. Password managers use approved provider integrations and scoped access. A universal identity surface must never imply that one raw private key works on every protocol or that a browser's authenticator rules can be skipped.

**No live API, production private keys, credential-manager integration or customer deployment has been accepted.**
