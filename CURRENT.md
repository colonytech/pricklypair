# pricklypair 0.3.0 · 22 December 2026

Install pricklypair on your own machine. Approve an operation with a checkpoint and use [zkqx](https://git.colony.technology/zkqx) to confirm delivery of its receipt digest to a second device. The worker can restart between those two events. The original approval stands.

[Self-host with Node 24 or Docker Compose](https://git.colony.technology/pricklypair/src/tag/v0.3.0/docs/self-host.md) · [Release](https://github.com/colonytech/pricklypair/releases/tag/v0.3.0)

```sh
npm install -g pricklypair@0.3.0
pricklypair init
pricklypair worker
```

In another terminal run `pricklypair invite`. For a phone or a second machine, configure your HTTPS origin before enrollment. The zkqx/1 bound receipt path is experimental. Use synthetic decisions.

[Worker and receipt guide](docs/self-host.md) · [delivery state model](proofs/lean/delivery.lean) · [reference interoperability](test/zkqx-interop.mjs)

---

## Historical engineering notes · November 2026

## objective

build a self-hosted universal authorization system with a public state coordinate, arbitrary factor and key combinations, and an agent-first cli. a short-lived enrollment link attaches a fido key, phone passkey, or privately held dice-derived factor while the operator activates each checkpoint locally. a request link displays the exact intended operation and permission policy. clients request temporary authority or a scoped autonomous agent grant while long-lived private factors stay on their original devices or inside an operator-controlled encrypted vault. copyable world and session references carry zero bearer authority on their own.

## implemented and verified

- a self-hosted node worker persists world metadata, one-use invitation claims, nonexportable webauthn registration public credentials, distinct-factor permissions, challenge-bound session approvals, replay state, and local authorization receipts.
- browser client and cli ship `init`, `worker`, `demo tunnel`, `invite`, `checkpoints`, `approve`, `revoke`, `request`, `policy`, `sessions`, agent controls, and encrypted vault controls.
- human enrollment serves a universal link supporting fido, phone passkey, and dice-derived factors.
- freestanding c11 and zero-import `wasm32-simd128` core (`src/pricklypair_core.h`, `src/pricklypair_core.c`, and `wasm/pricklypair_core.wasm`, `35,818` bytes, `0` imports) passes `-O0 == -O3 == wasm32-simd128` selftest parity (`0x0c820ac3`), `160/160` single-bit `da'at-20` tamper refusal, `256/256` single-bit `domain_merkle` tamper refusal, and lean `4.35.0` formal verification (`proofs/lean/mandate_merkle.lean`).
- http integration tests verify one-use dice enrollment, two independent ed25519 signatures, physical checkpoint activation, `2`-of-`2` operation authorization, fake credential rejection, origin mismatch rejection, replay rejection, expiry rejection, scoped delegated-agent authority, and local aes-256-gcm vault plus sealed x25519 export.
- chromium browser automation verifies virtual ctap2 fido authenticator registration and webauthn assertion together with local cli activation and operation authorization.
- exhaustive mathematical suites verify the mirror dual across `189` monotone access policies, quantum-sector compilation across all `189` policies, and `2`-of-`3` `q = 5` quantum state-vector encoding with `75` single-share independence checks and `15` coherent reconstruction checks.
- version `0.2.0` shipped on the canonical `colony-site` cloudflare worker (`cbc5f032-92a0-4c6c-80d1-2b219299ca15`), serving the public installer, product page, release json, and tarball (`sha-256` `0d583a7832a5150a61e41eaf4d47914b0d1aefe45472e2ba85c12f2d046a9bf3`) with http `200`. the retired `pricklypair-web` worker was deleted after deployment verification.

## security architecture

the public coordination object may be copied freely because it holds zero bearer privilege. one-time enrollment invitation links carry pre-activation scope until claimed and belong exclusively to the intended recipient. device signatures enforce authenticated recipient binding, origin and issuer validation, freshness, and atomic replay protection. signed live assertions, passphrases, and dice-roll sequences remain private authority material. exporting a reusable credential into an agent environment requires explicit operator approval and target-service rotation policy.

the self-hosted worker stores zero fido signing private keys and encrypts its local json vault with aes-256-gcm under an operator recovery phrase. browser autofill, audited vault backup and recovery, external provider adapters, physical fido hardware acceptance, dealerless dkg/frost, bitcoin taproot signing, and quantum hardware authorization form the next delivery milestones.
