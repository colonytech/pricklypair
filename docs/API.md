The [self-hosted worker](self-host.md) serves the current /api routes. The /v1 specification below describes the wider protocol design.

# pricklypair | universal api v0 specification

- **transport:** https for public requests and mutually authenticated channels between independent signers using versioned canonical bytes, idempotency keys, tenant-scoped identity, signer-group epochs, and strict payload size limits.

## `GET /v1/worlds/{world_id}/public`

returns a freely copyable, versioned public coordinate binding world id, policy commitment, public key-group metadata, operation hashes, audience, recipient session, expiry, and nonce with zero bearer authority.

## `POST /v1/worlds/{world_id}/sessions`

issues a fresh operation-specific session authenticated to a relying-party origin or service identity, binding account, caller, policy epoch, raw operation bytes, intended and independently decoded effects, one-use nonce, receiver identity, and expiry.

## `POST /v1/worlds/{world_id}/witnesses`

accepts operation-bound webauthn assertions, device signatures, and quantum-token verification transcripts, checking challenge, relying-party scope, origin, presence/verification flags, intended operation, fresh nonce, receiver binding, and factor uniqueness. strict physical-root mode emits zero standing bearer tokens.

## `GET /v1/worlds/{world_id}/quantum-policy-plan`

emits the exact access-compiler decomposition: minimal winning groups, quantum no-cloning compatibility, minimal quantum-state sector count, and mirrored minimal device outage sets.

## `POST /v1/key-groups`

initializes a tenant keyspace group over a chosen ciphersuite and `t`-of-`n` threshold via dealerless dkg across independent signer hosts, returning `key_id`, `public_key`, `epoch`, `participant_commitments`, and `dkg_receipt` once dkg verification completes.

## `GET /v1/keys`

returns a paged tenant-scoped listing of isolated key groups and aliases with zero fixed schema cap.

## `POST /v1/policies/evaluate`

evaluates a canonical policy tree (`principal`, `role`, `all`, `any`, `at_least(k, of)`) against independently authenticated approvals, enforcing distinct witnesses on every threshold branch and returning a verifiable decision receipt.

## `POST /v1/authorize`

universal entry point for agents, humans, and machine clients accepting `tenant`, `principal`, `action_type`, `resource`, `surface`, `request_id`, `expires_at`, `key_group_ids`, exact protocol operation bytes, `intended_effect`, `policy_hashes`, signer epochs, and independently decoded effect attestations. every selected key group passes its own signer and policy gates over matching north and south observation vectors before any signature or replay-state commit, returning `authorization_id`, state `pending|rejected|authorized`, denial reason when rejected, standard per-protocol signature, and portable receipt.

## `POST /v1/signatures`

submits a single-key signing request for a verified typed effect bound to pinned suite, source hash, policy hash, audience, nonce, and replay counter, validated independently by every signing participant.

## `GET /v1/signatures/{job_id}`

returns job state, canonical signed payload digest, verified signature, public key, suite, signing group, and verifiable receipt.

## `POST /v1/verify`

verifies signed payload, public key, suite, receipt, policy commitment, mirror seam, and exact byte digest against trusted roots; clients execute the identical verification offline without calling the api.

## `GET /v1/receipts/{receipt_id}`

returns an immutable versioned receipt binding intent/effect digests, raw bytes digest, mirrored chart witness, epoch, policy digest, signer group approvals, aggregate public key, signature, and prior receipt hash while omitting secrets.

## `POST /v1/key-groups/{key_id}/rotate`

advances key epoch and refreshes shares under explicit recovery policy while keeping raw seed export disabled by default.

## adapter contract

every protocol adapter consumes the same typed authorization request and runs a dedicated protocol verifier: `bip 340` for bitcoin taproot, relying-party origin and user-verification checks for webauthn, `rfc 6238` derivation inside a protected vault for totp, and scoped partner connectors for password managers.
