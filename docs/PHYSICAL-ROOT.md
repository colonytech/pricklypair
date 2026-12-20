# pricklypair | physical-root mirror gate

- **updated:** `2026-11-21`
- **scope:** protocol specification and verified macos cryptokit ed25519 reference fixture (`examples/physical_root_gate.swift`).

## core separation

the authorization root resides on one or more independent physical authenticators governed by programmable access policies. zero reusable signing, recovery, or authorization secrets live on the general-purpose workstation. the workstation submits operation requests while human and device checkpoints supply the policy-bound approval witnesses.

this enforces a hard boundary between two state domains:

- **request state:** untrusted, online, repeatable, and freely copyable.
- **authorization state:** physical, nonexportable by design, action-bound, expiring, and revocable.

a single authenticator can gate every action, or multiple devices distributed across owners, sites, and roles can enforce an arbitrary finite boolean access graph supporting redundancy against both compromise and loss. a physical fido credential acts as an approval authenticator scoped to its relying-party origin, while chain-specific signers execute protocol-native signatures under that approval gate.

## mathematical pair: authorization and its mirror

let `D` be a finite set of independently identified devices. a monotone authorization rule is a boolean map `A: P(D) -> {0,1}` where `S subset T` and `A(S) = 1` implies `A(T) = 1`. the family `W` of minimal authorized device sets forms an antichain.

given a set `S` of unavailable devices, authorization is blocked when every `W` in the minimal winning family intersects `S`. its boolean dual is:

```text
B(S) = 1 - A(D \ S)
```

defining the mirror operator `M(A)(S) = 1 - A(D \ S)`, direct substitution yields `M(M(A)) = A`, an exact involution on the fixed device universe `D` and policy epoch. minimal blocking sets equal the hypergraph transversals of `W`.

both invariants derive from the same policy declaration: the minimum compromised devices required to forge an approval, and the minimum lost devices that halt availability. independent clients recompute both sides automatically to catch fragile recovery or weak security rules before deployment.

for example, with `D = {owner, a, b}` and `A = owner AND (a OR b)`, the minimal winning sets are `{owner, a}` and `{owner, b}`, while the minimal blocking sets are `{owner}` and `{a, b}`. two compromised identities are needed to approve, while losing `owner` alone blocks approval unless a dedicated guarded recovery branch is explicitly included.

binding monotone boolean hypergraph duality to action-specific physical witnesses, a north/south semantic mirror, and a stateless verifier composes them into one portable authorization protocol.

## action-bound physical proof

for exact raw operation bytes `b`, source statement `source`, intended effect `I`, independently decoded effect `E`, key group `K`, tenant `T`, relying audience `R`, policy version `v`, device roster epoch `e`, nonce `n`, and expiry `x`, define:

```text
h = H(domain || T || R || v || e || K || n || x ||
      H(b) || H(source) || O(I) || O(E))
```

requiring complete observation `O` over all policy-relevant side effects and `O(I) = O(E)`, each device `d` approves `h` only after local presence and verification checks, producing signature `sigma_d`. the remote verifier inspects only `pubkey_d`, `sigma_d`, and non-secret metadata, validating `h`, expiry, nonce, audience binding, policy satisfaction, unique authenticators, and revocation records.

under euf-cma signature security, hardware key nonextractability, and an intact local approval ceremony, a workstation lacking nonexportable device secrets has zero path to produce a fresh valid physical approval. strict hardware-only mode issues zero reusable bearer tokens, while autonomous agent mode binds short-lived audience-scoped grants to an independent policy enforcement worker.

## distinct physical tokens and nested rules

policies compose `AND`, `OR`, `k`-of-`n`, and predicates over action type, amount, origin, device integrity, time, epoch, and key group. rules bind exact credential identifiers so one device in two roles counts as a single physical factor. for multi-key operations across `K_1 ... K_m`, every selected key group and joint physical predicate must pass over the same operation digest `h` with a shared transactional nonce and independently replayable receipt.

## secure ux contract

the physical device authorizes the exact operation displayed to the human. fido touch verifies user presence, and pairing authenticators with a trusted display, transaction-confirmation interface, or high-assurance second device binds displayed transaction content directly to the signed challenge.

enrollment, revocation, and recovery run under dedicated ceremonies. a `1`-of-`1` rule has a single availability point, while a `2`-of-`3` rule tolerates one unavailable token and enforces a two-token compromise threshold.

fido integration adheres strictly to w3c webauthn and fido ctap2 rules for relying-party id, origin, challenge, `uv`/`up` flags, attestation, and transport. for bitcoin taproot, fido serves as an approval gate guarding a `bip 340` signer or a hardware device with native `bip 340` support.

- **standards references:** `https://www.w3.org/TR/webauthn-3/`, `https://fidoalliance.org/specs/fido-v2.2-ps-20250714/fido-client-to-authenticator-protocol-v2.2-ps-20250714.html`, and `https://www.rfc-editor.org/rfc/rfc9591.html`.

## quantum research track

published photonic and quantum-token experiments inform the physics-root adapter roadmap:

- `50` km fibre light-matter entanglement (`npj quantum information` 2019): `https://www.nature.com/articles/s41534-019-0186-3`
- practical quantum tokens without quantum memories (`npj quantum information` 2022): `https://www.nature.com/articles/s41534-022-00524-4`
- demonstration of quantum-digital payments (`nature communications` 2023): `https://www.nature.com/articles/s41467-023-39519-w`
- uncloneable encryption from decoupling (`nature physics` 2026): `https://www.nature.com/articles/s41567-025-03154-7`

the quantum research track targets quantum-token verification transcripts that bind directly into the same operation-bound, distinct-device policy lattice over authenticated classical channels, incorporating explicit loss, noise, and cheating bounds.

## verified reference receipt

`swift examples/physical_root_gate.swift` executes native macos cryptokit ed25519 signatures across four in-process token objects, three valid device signatures over one challenge, two successful joint policy groups, and nine negative-control rejections while keeping every token private key isolated from the verification database.

next engineering milestones cover enrolling two distinct certified webauthn authenticators with live `up`/`uv` flag inspection, cross-host bitcoin regtest psbt binding, and lean formalization of the dual policy theorem. see [`docs/PUBLIC-STATE.md`](PUBLIC-STATE.md) and [`docs/QUANTUM-AUTHORITY.md`](QUANTUM-AUTHORITY.md) for companion implementations.
