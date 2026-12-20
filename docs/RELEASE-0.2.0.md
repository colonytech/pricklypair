# pricklypair 0.2.0 | source-bound release receipt

- **date:** `2026-11-21`
- **naming invariant:** `pricklypair` and `colony.technology` stay lowercase throughout.

## canonical authority and distribution

- **public source:** `https://git.colony.technology/pricklypair`
- **build source commit:** `d2981e196073a43b4f823c5f30f8db0618c2a5fe`
- **company website source:** `colonytech/colony-technology`, additive release commit `098fb4a3dcdd4326a6a2f96a0c0c2047e2a57996`
- **live distribution:** `https://colony.technology/pricklypair/`
- **canonical cloudflare service:** `colony-site` worker (`cbc5f032-92a0-4c6c-80d1-2b219299ca15`). the retired `pricklypair-web` worker was deleted after deployment checks passed. homepage, installer, manifest, and archive return http `200`, and bare `/pricklypair` returns http `308` to `/pricklypair/`.
- **release archive:** `pricklypair-0.2.0.tgz` (`sha-256` `0d583a7832a5150a61e41eaf4d47914b0d1aefe45472e2ba85c12f2d046a9bf3`). installer `VERSION='0.2.0'` and pinned archive `sha-256` passed live readback, clean `npm ci --omit=dev`, and fresh worker initialization with a one-use invitation.

## end-to-end verification receipts

- `npm run build`: browser webauthn and dice client bundled cleanly.
- `npm test`: `2/2` full http journeys pass, exercising live ed25519 proofs across two enrolled dice factors plus key-bound delegated agent authorization, usage quotas, nonces, revocation, and policy conditions.
- `node test/browser-journey.mjs`: passes in chromium/brave using a virtual fido authenticator for registration, cli activation, signed webauthn assertion, and operation acceptance.
- `src/vault.mjs`: aes-256-gcm local json vault and explicit x25519 public-key sealed export pass round-trip functional tests.
- `research/`: exact classical computation and `q = 5` state-vector verification pass across all `189` monotone access policies and `2`-of-`3` qss equations.

## physical device rollout

the mac-owned https test worker serves health, enrollment page, and browser client with http `200` over a registered cloudflare tunnel. three one-use invitations were created locally for fido key, iphone passkey, and dice-derived checkpoint while keeping invite tokens private to their recipients and activating each checkpoint via operator cli approval.

## distribution model

open local and self-hosted software with a single `$7` usd monthly operator plan and identical feature scope across individual and institutional deployments. the live product and recurring price reside in the canonical `colony.technology` account, while an erroneously created duplicate link in an unrelated account was deactivated.

## security boundaries

public state coordinates carry zero bearer privilege. one-use enrollment invitations carry pre-activation scope until claimed. passwords, recovery phrases, exported credentials, session tokens, and live signed authorizations remain private to their authorized endpoints. remote signers verify exact operation digests, audiences, sessions, and policies before emitting authority receipts.
