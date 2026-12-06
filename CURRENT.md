# pricklypair | canonical product cursor

Date: 2026-11-21. Maintainer: colony engineering. Product spelling: **pricklypair**, lowercase throughout.
Repository: https://github.com/colony-technology/pricklypair. **PUBLIC**, GitHub readback confirmed on 2026-11-21. Release source commit: `d2981e196073a43b4f823c5f30f8db0618c2a5fe`.
Developer source: ~/Developer/pricklypair. Canonical company website source: colony-technology/colony-technology, branch `main`, published only with `ops/publish-colony-site.sh` from the Mac clone at ~/Desktop/Claude/Work/repos/colony-technology after it equals origin/main; the product page is `site/public/pricklypair/` and `site-export/index.html` here is a copy of it. Never deploy the site from any other tree or branch.
Pricing decision: **$7 USD per month per operator, one product, no feature tiers**. Payment is live in the colony.technology open-source distribution account (acct ..bikXo1, product prod_Vfju4dbEtekJu1, price price_1UeOQQAkhAbikXo1BsGantnn): https://github.com/colony-technology/pricklypair on the page since 2026-11-22. An erroneous payment link created in a different open-source distribution account (partofthis) was disabled on 2026-11-21 and stays disabled. OPEN: worker-side verification of a paid licence.

## Objective
Build a self-hosted universal authorization system with a public state coordinate, many factor/key combinations, and an agent-first CLI. A short-lived enrollment link lets a recipient attach a FIDO key, phone passkey or privately held dice-derived factor; the operator activates the new checkpoint. A request link shows exact intended operation and permission policy. Clients can request temporary authority or an explicitly scoped autonomous agent grant. Long-lived private factors remain on their original devices or in an operator-controlled encrypted vault. Copyable world/session references have no bearer authority on their own.

## Implemented and observed
- A self-hosted Node worker persists world metadata, one-use invitation claims, nonexportable WebAuthn registration public credentials, distinct-factor permissions, challenge-bound session approvals, replay state, and local authorization receipts.
- Browser client and CLI: init, worker, demo tunnel, invite, checkpoints, approve/revoke, request, policy, sessions, agent controls, encrypted vault controls.
- Human enrollment offers universal link with choice of FIDO, phone passkey and a dice-derived factor.
- HTTP test: full one-use dice enrollment, two independent Ed25519 signatures, physical checkpoint activation, 2-of-2 operation authorization, fake credential, origin mismatch, replay, expiry, limited delegated-agent authority, and local AES-GCM vault plus sealed X25519 export. PASS.
- Real browser simulation: Chromium virtual CTAP2 FIDO authenticator registration and WebAuthn assertion, with local CLI activation and operation authorization. PASS. **No physical FIDO key or iPhone exercised yet.**
- Mathematical experiments: mirror dual for 189 monotone access policies, quantum-sector compilation across those policies, 2-of-3 q=5 classical quantum state-vector simulation with 75 independence and 15 coherent reconstruction checks. PASS within stated models, not a field quantum protocol.
- Version 0.2.0 has shipped on the existing **colony-site** worker (Cloudflare version `cbc5f032-92a0-4c6c-80d1-2b219299ca15`). Public installer, page, release JSON and tarball all returned 200; the tarball SHA-256 is `0d583a7832a5150a61e41eaf4d47914b0d1aefe45472e2ba85c12f2d046a9bf3`. The separate `pricklypair-web` worker was deleted after the canonical deployment passed. Root colony page content remains intact and links to the new product.

## Security scope
The public coordination object may be copied freely because it contains no bearer grant. One-time enrollment invitation links are sensitive until claimed because they permit a recipient to propose a checkpoint. Device signatures require authenticated recipient binding, origin/issuer validation, freshness and replay protection. A signed live assertion or an actual password is not public coordination data. Current remote-access test fixtures and demo tunnels do not establish negative-control relay resistance. A passphrase or dice roll sequence is private authority and must not be published. Export of a reusable credential into an agent environment makes that credential copyable; operator approval and later rotation are distinct responsibilities.

The development worker holds no FIDO signing private key; its self-hosted vault is an experimental AES-256-GCM JSON store protected by an operator recovery phrase. Browser autofill, audited vault backup/recovery, standards-compliant passwordless logins to outside services, actual FIDO hardware tests, audited DKG/FROST, production Bitcoin signing and quantum hardware authorization remain open.

## Canonicalization requirements
1. Keep this repository as the authoritative publicly inspectable pricklypair source. GitHub PUBLIC readback is accepted. Never commit credentials, open-source distribution account keys, private operator state, or local worker databases.
2. Add the product route and install assets to the **existing** colony-site source. Do not replace the original shell, existing site routes, checkout, mathematics engine or branding.
3. The separate pricklypair Cloudflare Worker has been retired. Future site builds use `site/scripts/sync-pricklypair-assets.mjs` with the public source release and pinned archive SHA.
4. Preserve the worker as operator-controlled. The colony website distributes the software and documentation only.
5. Rebuild product from source and prove local install and end-to-end receipts, then exercise physical hardware.

## Next cursor: pricklypair-006
**Hardware acceptance now:** Mac installed the canonical 0.2.0 release, preserving its self-hosted local world. The Mac-owned test origin `https://pricklypair-test.colony.technology` passes remote health, page and browser-script checks. Its Cloudflare tunnel token is local mode 0600, with Cloudflare forwarding to the Mac's loopback worker. Three separate one-use, eight-hour invites have been generated for FIDO, iPhone passkey, and dice; invite tokens are deliberately NOT copied into public source or the company vault. Await actual hardware enrollment, then record each factor via `pricklypair checkpoints`, activate with `pricklypair approve ID`, exercise a combined policy and verify revocation/replay. Next build an independently authenticated receiver session and the first external provider adapter. Browser extensions for Chromium/Brave, Firefox and Safari are a separate concrete delivery track.

Commercial: open local/self-hosted software flat; payment link live in the colony.technology open-source distribution account since 2026-11-22; worker-side paid-licence verification OPEN.
