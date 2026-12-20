# pricklypair | canonical product cursor

- **date:** `2026-11-21`
- **maintainer:** `colony` engineering
- **product spelling:** `pricklypair`, lowercase throughout
- **repository:** `https://git.colony.technology/pricklypair` (public release source commit `d2981e196073a43b4f823c5f30f8db0618c2a5fe`)
- **canonical company website source:** `colonytech/colony-technology`, branch `main`, published through `ops/publish-colony-site.sh`; the product route is `site/public/pricklypair/` and `site-export/index.html` mirrors it.
- **pricing model:** `$7` usd per month per operator, one complete product with zero feature tiers. payment link configured in the `colony.technology` account (`acct ..bikXo1`, product `prod_Vfju4dbEtekJu1`, price `price_1UeOQQAkhAbikXo1BsGantnn`) since `2026-11-22`. worker-side paid-license verification is queued on the release roadmap.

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

## canonicalization rules

1. keep `https://git.colony.technology/pricklypair` as the authoritative public source tree and keep credentials, account keys, private operator state, and local worker databases out of version control.
2. integrate product routes and install assets into the canonical `colony-site` tree while preserving the existing shell, routes, checkout, mathematics engine, and branding.
3. build future site releases through `site/scripts/sync-pricklypair-assets.mjs` pinned to the public source release and archive `sha-256`.
4. keep every authorization worker operator-controlled while `colony.technology` distributes the software and documentation.
5. rebuild from source, verify local installation and end-to-end receipts, and execute physical hardware enrollment checkpoints.

## next cursor

- **hardware enrollment:** mac installed the canonical `0.2.0` release while preserving its self-hosted local world. the test origin `https://pricklypair-test.colony.technology` passes remote health, page, and browser-script checks over a mode-`0600` cloudflare tunnel forwarding to the loopback worker. three one-use eight-hour invites were generated locally for fido, iphone passkey, and dice checkpoints without entering public source or shared vaults.
- **following milestones:** complete physical enrollment via `pricklypair checkpoints`, activate with `pricklypair approve ID`, run combined policy authorization, verify revocation and replay rejection, then ship an independently authenticated receiver session, the first external provider adapter, and browser extensions for chromium, firefox, and safari.
