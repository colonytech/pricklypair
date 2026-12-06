# pricklypair | buyer and price thesis | 2026-11-21

**Market position:** cryptographic authorization for machine-produced actions with a verifiable account of intended and actual effects. The buyer is a developer or enterprise operator. One integration may protect many end users. Distinguish **paying organizations**, **active developers**, **API keys**, **protected end-user identities**, and **signed operations** as separate counters.

## First buyers in order

1. **AI agent orchestration and agent-finance infrastructure**: agents need bounded authority, delegated access, spending caps and a verifiable reason for every action. First integration is signing a restricted transfer or production deployment with a second independent operation decoder. Reach platform operators rather than individual bot users.
2. **Wallet-as-a-service providers and treasury platforms**: replacement or enhancement for threshold/MPC permissioning and audit trails. Purchase triggers are policy enforcement, a reproducible proof of authorization, integration with current wallets and custody requirements. A new key can be born distributed; importing an existing seed requires an audited migration.
3. **CI/CD, build-release and software-signing vendors**: protect artifact hash, intended release channel and deployment target by independent agreement before the signature. Sigstore already supplies keyless signing and transparency; compete on independently validated intent/effect rather than raw signing.
4. **Enterprise machine identity and infrastructure control**: short-lived workload permissions, fleet firmware authorization, privileged changes and certificate issuance with independent policy witnesses. FIPS/industry certification is a later gate.
5. **Payment service providers, fintech and institutions**: higher assurance transactional authorizations, multi-party approvals and immutable evidence. Longer sales cycle and regulated operational review.

## Direct competitors, grounded in current first-party pages

- Turnkey Pay As You Go: $0.10 per signature after 25 free; Pro $99/month + $0.05/signature; enterprise as low as $0.0015/signature: https://www.turnkey.com/pricing .
- Privy Developer: 50,000 free signatures monthly, free up to 499 MAU; Core $299/month; Scale $499/month; PAYG base $2,000 above scale and $0.01 per extra signature above 50,000; enterprise custom rates can reach $0.001: https://www.privy.io/pricing .
- Circle Wallets Signing API: first 1,000 active wallets free, then $0.038 per wallet/month in the 1,001–5,000 band, decreasing by volume: https://www.circle.com/wallets .
- AWS KMS is a mature low-cost hosted signing and key-management alternative, with pricing by key and request: https://aws.amazon.com/kms/pricing/ .
- Sigstore already implements public signed-artifact transparency and identity-based code signing. It is a partner/alternative depending on the workflow: https://www.sigstore.dev/how-it-works .

These prices describe different billing units and trust models; they are anchors, not interchangeable service quotes.

## pricklypair product price: open local/self-hosted software

**One price, one complete product.** open local/self-hosted software per operator installation, same feature scope for personal, agent, professional, enterprise and institutional use. No feature tiers, per-device or per-agent add-ons, or per-signature charges. Self-hosted infrastructure and third-party provider fees remain the operator's responsibility.

The owner replaced the previous multi-tier pricing concept on 2026-11-21. The public installer presently delivers an experimental release without a functioning payment checkout. Billing will require a customer-independent receipt verification protocol; no paid license has been sold or issued through this release.

See `docs/GO-TO-MARKET.md` for the full product and launch acceptance gates. The intended scope includes replacing standalone password managers with local encrypted vault, password generation, passkeys, TOTP, autofill, account recovery and password-free agent credentials. Current implementation adds an experimental encrypted local JSON vault and optional recipient-sealed export to checkpoint enrollment and agent authorization; browser autofill, provider adapters, auditable recovery and production hardening remain open.

## Route to a million protected identities

A million **direct paying clients in 30 days** is an unvalidated forecast. Distribution by integration makes a million *protected identities* possible as a milestone scenario: 10 platforms × 100,000 active identities each = 1,000,000. This requires ten shipped partner integrations and user activation evidence. It is not a forecast of earned revenue. A million integrations is a separate, far harder outcome.

Do not optimize for end-user signup before earning a security evaluation. Distribution loop: public verifier + exact signed receipt -> zero-value sandbox integration -> independently checked red-team demo -> first paid platform with an authorized workload -> OEM embed -> measured protected identities. Count each gate with a provider or customer receipt.

## Customer proof and pilot economics

Pilot customer selects one operation class, one real builder and a separately implemented decoder. Baseline is its incumbent signer and control plane. Capture mismatched-operation interception rate, p50/p99 signature latency, independent-host availability, failed authorization classification, proof-check time and costs per 1,000 successful signatures. Purchase condition is an independently observed meaningful improvement, audited compatible cryptography and acceptable operational cost. The first paid contract can be one OEM or agent platform, not a million speculative self-serve accounts.

**Go-to-market next cursor:** get three design-partner technical reviews: one agent operator, one wallet/MPC platform and one CI/CD signer operator. No contact has been sent; contacts and companies are targets, not customers.
