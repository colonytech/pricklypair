# pricklypair | public exact state and witness socket

- **date:** `2026-11-21`
- **scope:** public-coordinate protocol specification and two executable macos cryptokit ed25519 reference journeys (`examples/public_sync_socket.swift` and `examples/physical_root_gate.swift`).

## 1. objective

one universal coordinate can be published, copied, synchronized, and relayed across any number of online machines to index an exact shared authorization world. holding that coordinate grants zero bearer secret. authority resides strictly in the independent private witnesses required by the world policy: fido keys, device-bound passkeys, multi-key quorums, independently governed signing participants, or user-held high-entropy recovery material. any remote machine requests authority through a socket while the user keeps every authenticator in its own custody.

public coordinates carry zero authorization capability by construction, while signed live assertions, private passphrases, bearer cookies, recovery keys, and authenticated session tokens stay private to their authorized endpoints.

## 2. mathematical construction

let `U` be the set of possible operations, `D` the set of registered physical or independent witness identities, `P` an explicit finite authorization policy, and `e` a versioned authority epoch.

define the public world state:

```text
S_pub = (world_id, P_hash, public_device_roster, epoch, protocol_schema)
```

optionally distribute a content-addressed projection:

```text
coord = H(domain || S_pub || scope || audience || operation_hash || nonce || expiry || receiving_session)
```

a remote device opens a session bound to its intended service, receives a fresh nonce and the independently decoded operation effect, and each required factor `d` signs a domain-separated digest:

```text
m = H(domain || S_pub || intent || parsed_effect || raw_bytes_hash ||
      audience || recipient_session || nonce || expiry)
```

for amount- or destination-sensitive operations, trusted review surfaces bind displayed intent directly to `m`. the verifier inspects public keys, signed assertions, and authenticated metadata while holding zero private signing keys, evaluating:

```text
Allow(m, W) = [O(intent) = O(decoded_bytes)] AND
              [valid, fresh, audience-bound proofs for unique factors W] AND
              [P(W, m) = 1] AND [not previously consumed(m)]
```

when multiple key groups participate, every group clears its own authorization gate atomically. untrusted relay nodes forward coordinates, requests, and proofs with zero ability to synthesize a fresh device witness from `S_pub` under euf-cma signature unforgeability and hardware key isolation.

### mirror authorization and availability involution

for finite device set `D` and monotone authorization predicate `A(S)`, the failure mirror is:

```text
M(A)(L) = 1 - A(D \ L)
```

where `L` is the set of unavailable devices. `M(M(A)) = A` holds identically by boolean duality. minimal winning sets `W` and minimal blocking sets `L` form exact hypergraph transversals of each other, deriving both the compromise quorum and availability cutset from one policy declaration.

- **executable mathematics:** `python3 research/dual_access_lattice.py` enumerates all `189` nonconstant monotone policies across `1` to `4` factors (`1`, `4`, `18`, and `166`), passing mirror involution and minimal-transversal checks on every case. for `owner AND (financeA OR financeB)`, winning sets are `{owner, A}` and `{owner, B}`, and minimal blocking sets are `{owner}` and `{A, B}`.

## 3. remote socket protocol

1. a remote workstation opens an authenticated session bound to the relying-party origin and audience.
2. the coordinator emits a public coordinate locking the operation digest, policy epoch, recipient session, fresh challenge, and expiry.
3. the user reviews the exact operation on a trusted verification surface (iphone, dedicated authenticator, or independent signing device) with spec-compliant webauthn or device-protocol origin and presence checks.
4. required factors emit fresh session-bound proofs over an authenticated receiver channel, and the verifier checks all proofs and consumes the nonce atomically.
5. the service authorizes the exact operation or a short-lived scoped session; strict physical-root mode requires fresh factor proof per sensitive operation.
6. an offline-verifiable receipt records the signed transition while requesting workstations hold zero master or hardware private keys.

public coordinate bytes are safe to publish by construction; signed responses travel strictly over authenticated recipient-bound channels to prevent relay or front-running.

## 4. signer forms and trust boundaries

- **device-bound security keys:** enforce hardware key isolation and user-presence controls under certified authenticator specifications.
- **platform passkeys:** enforce relying-party scoped webauthn credentials with explicit distinction between device-bound and synchronized passkeys.
- **dice-derived phrases:** act as private recovery or signing witnesses kept off public channels and paired with reviewed augmented pake protocols when password authentication applies.
- **quantum-witness adapters:** target unclonable physical states integrated with operation-bound verification transcripts.
- **composable organization policies:** support `1`-of-`1`, `2`-of-`3`, and nested expressions such as `(owner AND phone) OR (two recovery trustees AND expiry delay)` with explicit compromise and availability bounds.

## 5. security target formulation

because a freely copyable public transcript can be replayed by any observer, authorization requires at least one private witness or fresh interactive resource outside that transcript. under euf-cma signature security, nonexportable authenticators, domain- and session-bound challenges, complete effect decoding, exact policy enforcement, and atomic nonce consumption, an observer holding only public state coordinates must forge a witness or obtain a valid quorum of authorized device signatures to authorize a new session. formal compositional proofs over chosen-message queries, adaptive corruption, and transport adversaries form the formal-methods verification track.

## 6. quantum research track

- `npj quantum information` 2019 (`https://www.nature.com/articles/s41534-019-0186-3`): `50` km fibre light-matter entanglement over authenticated classical channels.
- `npj quantum information` 2022 (`https://www.repository.cam.ac.uk/items/b4f3c30a-39db-46c2-bceb-833ae2f7a8bb`): practical quantum tokens without quantum memories.
- unconditional anonymous quantum tokens 2025 (`https://research.google/pubs/unconditional-anonymous-quantum-tokens/`): classical verification features and security assumptions.
- optical quantum memory cryptography 2025 (`https://pmc.ncbi.nlm.nih.gov/articles/PMC12448085/`): physical token storage and error thresholds.
- quantum spectral authentication 2026 (`https://www.nature.com/articles/s41598-026-68782-2`): endpoint-presence witness without revealing hidden state.

an unclonable quantum witness plugs into the same policy lattice over authenticated classical communication obeying quantum no-signalling, with cheating bounds proved per verification protocol.

## 7. policy-to-quantum compilation and state-vector recovery

`research/quantum_access_compiler.py` partitions the minimal winning sets of any finite monotone permission graph into pairwise-intersecting no-cloning-compatible sectors via exact minimum graph coloring of disjoint winning sets. across all `189` nonconstant policies on `1` to `4` factors, `4`-factor policies distribute into `80` single-sector, `75` two-sector, `10` three-sector, and `1` four-sector decompositions with exact boolean truth-table preservation on every policy and subset.

`research/qss_2of3_f5.py` evaluates the `2`-of-`3` branch as an explicit state-vector encoding over three `5`-level registers, passing `75` single-share independence equations, `15` two-share reconstruction equations, and random-superposition recovery. see [`docs/QUANTUM-AUTHORITY.md`](QUANTUM-AUTHORITY.md).

## 8. verified executable receipts

`swift examples/public_sync_socket.swift` (macos cryptokit) verifies:

- `467`-byte public synchronization coordinate with byte-identical published copy.
- `3` token principals requiring `2` valid ed25519 signatures.
- `11` denied cases: public-only copy, incomplete quorum, wrong receiver, wrong effect, missing physical presence, missing user confirmation, duplicate factor, factor substitution, wrong session challenge, expiration, and replay.
- zero private signing keys in the verifier, one accepted operation-bound session, result `PASS`, digest `cc08c82d5fe9af2968497c4f4914324507bdec9d90b22effc8b2cf7091ff3bb4`.

`swift examples/physical_root_gate.swift` verifies `4` devices, `2` joint approval groups, `3` valid ed25519 device signatures, and `9` negative-control rejections using real cryptokit ed25519 signatures.

## next cursor

run live cross-device ctap/webauthn ceremonies with an unexported hardware key or platform passkey, binding authenticated transport, origin, rp id, challenge, `up`/`uv` flags, raw authenticator data, and receiver session checks, followed by bitcoin regtest psbt binding and dedicated quantum-token hardware integration.
