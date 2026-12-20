# pricklypair | buyer and price thesis

- **date:** `2026-11-21`
- **market position:** cryptographic authorization for machine-produced actions paired with a verifiable record of intended and decoded effects. operators integrate once to protect many end users, tracking paying organizations, active developers, api keys, protected identities, and signed operations as separate metrics.

## priority buyer segments

1. **ai agent orchestration and agent-finance infrastructure:** agents require bounded authority, delegated access, spending limits, and verifiable receipts for every action. initial integrations guard transfers and production deployments with an independent operation decoder at the platform layer.
2. **wallet-as-a-service and treasury platforms:** integrate policy enforcement, reproducible authorization proofs, and multi-party custody controls alongside native threshold key generation and audited seed migration.
3. **ci/cd, build-release, and software-signing vendors:** verify artifact hashes, release channels, and deployment targets by independent agreement prior to signing, complementing keyless signing and transparency infrastructure such as sigstore.
4. **enterprise machine identity and infrastructure control:** govern short-lived workload permissions, fleet firmware authorization, privileged changes, and certificate issuance with independent policy witnesses.
5. **payment service providers, fintech, and institutions:** enforce multi-party approvals, immutable transaction evidence, and regulated operational controls.

## competitor price anchors

- turnkey pay as you go: `$0.10` per signature after `25` free; pro `$99`/month plus `$0.05`/signature; enterprise down to `$0.0015`/signature (`https://www.turnkey.com/pricing`).
- privy developer: `50,000` free signatures monthly up to `499` mau; core `$299`/month; scale `$499`/month; payg base `$2,000` plus `$0.01` per extra signature above `50,000`; enterprise down to `$0.001` (`https://www.privy.io/pricing`).
- circle wallets signing api: first `1,000` active wallets free, then `$0.038` per wallet/month in the `1,001-5,000` band (`https://www.circle.com/wallets`).
- aws kms: hosted signing and key management billed per key and per request (`https://aws.amazon.com/kms/pricing/`).
- sigstore: public signed-artifact transparency and identity-based code signing (`https://www.sigstore.dev/how-it-works`).

these figures anchor distinct billing units and trust models across hosted signing services.

## pricklypair pricing model: open local and self-hosted software

one flat model covers personal, agent, professional, enterprise, and institutional installations with identical feature scope, zero feature tiers, zero per-device or per-agent surcharges, and zero per-signature fees. operators manage their own hosting and third-party provider infrastructure.

on `2026-11-21` the owner retired the earlier multi-tier pricing draft in favor of open local and self-hosted distribution. the public installer delivers the full local worker directly, with locally verifiable license receipts planned so billing operates without centralized accounts or credential custody.

see [`docs/GO-TO-MARKET.md`](GO-TO-MARKET.md) for product milestones. the current release ships physical checkpoint enrollment, conditional multi-factor policies, key-bound agent delegation, local authorization receipts, and an aes-256-gcm encrypted local json vault with x25519 sealed export; upcoming milestones add browser autofill, provider adapters, password generation, totp, and audited recovery.

## scaling to one million protected identities

platform integration scales reach multiplicatively: `10` partner platforms protecting `100,000` active identities each reaches `1,000,000` protected identities. execution follows a strict verification loop: public verifier and exact signed receipts -> zero-value sandbox integration -> red-team verification -> first paid platform workload -> oem embed -> measured active identities, recording every gate with concrete receipts.

## pilot evaluation metrics

each pilot evaluates one concrete operation class, one builder, and an independent decoder against the incumbent signer. pilots measure mismatched-operation interception rate, `p50`/`p99` signature latency, multi-host availability, denied-request classification, proof verification time, and cost per `1,000` signatures. initial outreach targets three technical design-partner reviews across an agent operator, a wallet/mpc platform, and a ci/cd signer operator.
