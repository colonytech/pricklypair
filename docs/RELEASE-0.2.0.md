# pricklypair 0.2.0 | source-bound release receipt
Date: 2026-11-21. Product and company name must remain lowercase.

## Canonical authority and distribution
Public source: https://github.com/colony-technology/pricklypair.
Build source commit: `d2981e196073a43b4f823c5f30f8db0618c2a5fe`.
Company website source: `colony-technology/colony-technology`, branch `company/physical-circuit-platform`, additive release commit `098fb4a3dcdd4326a6a2f96a0c0c2047e2a57996`.
Live distribution: https://colony.technology/pricklypair/.
Canonical Cloudflare service: the original `colony-site` Worker. The redundant `pricklypair-web` Worker was retired after the canonical deployment. The homepage, installer, manifest and archive each returned HTTP 200 on external readback. The existing company homepage and products remained visible after deployment. The bare `/pricklypair` path returns HTTP 308 to `/pricklypair/`. Final Cloudflare `colony-site` version: `cbc5f032-92a0-4c6c-80d1-2b219299ca15`.

Release archive: `pricklypair-0.2.0.tgz`.
SHA-256: `0d583a7832a5150a61e41eaf4d47914b0d1aefe45472e2ba85c12f2d046a9bf3`.
Installer `VERSION='0.2.0'` and pinned archive SHA were verified against bytes retrieved from the live website. The downloaded package passed a clean `npm ci --omit=dev` and initialized a new worker with a one-use invitation.

## E2E receipts
- `npm run build`: browser WebAuthn/dice client bundled.
- `npm test`: 2/2 full HTTP journeys PASS. One uses real Ed25519 proofs for two independently enrolled dice factors; the other verifies an agent's own key, physically approved scoped delegation (through simulated software factors), limits, nonces, revocation, and service/environment conditions.
- `node test/browser-journey.mjs`: PASS in a real Brave/Chromium browser using a **virtual FIDO authenticator**. Registration, operator CLI activation, signed WebAuthn assertion and operation acceptance each completed.
- Experimental vault: AES-256-GCM local JSON store and explicitly requested X25519 public-key sealed export round-trip PASS in the functional test. The full password manager, backup/recovery design, vendor login and autofill are not implemented.
- Previous mathematical research in `research/` remains scoped to exact classical computation or software simulation and is not a physical quantum-key security demonstration.

## Physical device acceptance
A Mac-owned HTTPS test worker has a stable origin and registered Cloudflare tunnel. Its remote health, enrollment page and browser client all responded with HTTP 200. Three separate, one-use invitations were created for FIDO key, iPhone passkey and dice-derived checkpoint. Links remain private to the recipient, and no physical factor has yet been enrolled. Operator approval by CLI is required after each enrollment. Actual owner-device acceptance, combined policy authorization, replay and revocation E2E remain the next cursor.

## Billing
Owner price: **open local/self-hosted software**, one product with the same feature set for individual and institutional operators. Correct open-source distribution account is the existing colony.technology account; its pricklypair live product and recurring price were created and read back. The unrelated open-source distribution account's mistakenly created link, price and product were all made inactive. No checkout or license entitlement is enabled in the preview, and no customer charges are claimed.

## Explicit threat boundaries
The public state coordinate alone is not a bearer grant. One-use enrollment invitations have pre-activation scope and need recipient confidentiality until claimed. A real password, recovery phrase, exported credential, session token or complete signed authorization is not automatically safe to publish. The current remote recipient-binding and real-device security guarantee await independent testing. A remote signer must verify the exact operation, audience, session and policy before granting authority. An exported reusable secret can be copied by the recipient.

The release is a developer preview, not a certified password manager, hardware-signing system or quantum security product.
