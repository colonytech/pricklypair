# pricklypair | universal product and commercial cursor
Date: 2026-11-21. Single price set by owner. Private development and real public software installer, no customer payments accepted through this worker yet.

## Product

One product across basic consumers, autonomous agents, developers, organizations and institutions. The user controls its own worker and its own keys, checkpoints, password-vault records and policies. The colony website serves the browser entry point, software distribution and public API specification. Each customer provides its own private authorization server and HTTPS domain.

The universal control plane is the CLI. Temporary web links are the human-facing interaction surface: enroll a FIDO key, phone passkey or dice-derived factor, or approve a particular operation. An agent uses the same policy through a signed HTTP API. Institutions express additional limits as finite auditable policy graphs.

## One price: $7 USD per month

**open local/self-hosted software per operator installation**, with identical functional scope and no feature tiers, per-device charges, per-agent charges, or metered signature add-ons. All available personal, agent, organization, institutional, password-manager and signer features are included. Operator pays separately for its own computing and network infrastructure, and for third-party services it elects to integrate.

Payment enforcement is not yet implemented. The public download currently installs a preview at no charge; do not state that checkout is live, payments have settled or institution deployment is audited. A future payment receipt can be verified locally using public payment-validation keys without an account or hosted credential vault. Payment metadata is separate from cryptographic authority and carries no permission to sign.

The previous $49/$299/$1,999/$5,000-tier price proposal is retired. All product and company cursors should use open local/self-hosted software only.

## Replacing password managers

pricklypair must mature into a full password manager, not an auxiliary unlock button. Product requirements: audited encrypted local vault, secure password generator, import/export, browser extension and autofill, TOTP/HOTP support, passkey management where supported by platform interfaces, credential changes, recovery, audit trail and local or customer-owned sync. The same CLI exposes every action, with human web flows consuming a small subset. Client-side decryption and true key isolation are fundamental boundaries.

Present development source: physical checkpoint enrollment, conditional multi-factor policies, agent key-bound delegation, local authorization receipts and an experimental AES-256-GCM encrypted JSON vault with explicit X25519 sealed export. **Password generation/autofill, provider login adapters, TOTP, vault backup/recovery, actual FIDO hardware acceptance and independent auditing remain open.** Release pages must maintain this distinction.

## Agent distribution loop

1. A terminal or agent installs software from colony.technology. No signup.
2. An operator initializes a self-hosted worker and shares one temporary enrollment URL.
3. The recipient selects a FIDO key, device passkey or dice-derived checkpoint. The operator approves the new checkpoint.
4. An agent creates its own Ed25519 key, and the operator issues an exact delegation request bound to that key and a finite condition graph.
5. The operator approves the delegation with a physical checkpoint once.
6. The agent operates independently within expiry, audience, resource, environment claim, amount and quota limits. Every request is uniquely signed and replay protected. The operator may revoke at any time.
7. Real target-service login, credential brokering and browser management require adapters; a local allow receipt alone is not an external login.

## Buyers

Individuals: replace password and authenticator friction through one permission interface once vault and browser integration are complete.

Advanced users: self-hosted CLI, configurable physical roots, agent delegation, recovery, multiple independent keys, zero-signup worker.

Developers/agent platforms: installation and signed APIs, scoped delegation instead of giving every agent an API key or password.

Enterprises/institutions: explicit machine attestations, nested conditional policy, segregation of duties, trusted decoders, revocation, logs, customer-owned runtime and internal deployment. Third-party security review and compliance depend on target jurisdiction and service.

## Market execution gates

A: confirm the real FIDO and iPhone enrollment against an authenticated permanent domain, restart/recovery and browser E2E.

B: ship a local encrypted password vault, controlled secret use and password-generation CLI; then browser/TOTP integration and recovery.

C: connect the signed agent delegation envelope to one actual target service with sender-constrained sessions and no broad reusable password exposure.

D: implement institutional policy audits and host/agent attestation, separate signer roles and independent receipt verification.

E: make a open local/self-hosted software payment flow that does not create an account or centrally host credentials, with locally validated proof of purchase.

One million protected identities in 30 days is a distribution hypothesis, separate from installed workers, billable installations and observed active accounts. Track actual receipts and use records.
