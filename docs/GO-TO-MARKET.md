# pricklypair | universal product and commercial cursor

- **date:** `2026-11-21`
- **distribution:** open local and self-hosted software with a single `$7` usd monthly operator plan and zero feature tiers.

## product

one unified product serves individuals, autonomous agents, developers, organizations, and institutions. every operator controls its own worker, keys, checkpoints, encrypted vault records, and permission policies. `colony.technology` distributes the browser entry point, installer, and public api specification while each operator runs its own private authorization server on its own https domain.

the cli provides the universal control plane. temporary web links handle human interactions: enrolling a fido key, phone passkey, or dice-derived factor, or approving a specific operation. agents invoke the same policy engine through a signed http api, and institutions express complex governance as finite auditable policy graphs.

## single plan: $7 usd per month

every operator installation ships with identical functional scope across personal, agent, organization, institutional, vault, and signer workflows with zero feature tiers, per-device surcharges, per-agent surcharges, or metered signature add-ons. operators supply their own compute, network infrastructure, and third-party integrations.

payment receipts validate locally against public validation keys without creating hosted accounts or centralized credential vaults. payment metadata stays strictly separate from cryptographic authority and carries zero signing permission. the earlier multi-tier pricing draft (`$49`/`$299`/`$1,999`/`$5,000`) is retired in favor of open local and self-hosted software.

## password manager trajectory

`pricklypair` consolidates checkpoint enrollment, conditional multi-factor policies, agent key-bound delegation, local authorization receipts, and an aes-256-gcm encrypted local json vault with explicit x25519 sealed export inside a single cli control plane. client-side decryption and strict key isolation form the foundation for the upcoming delivery track covering password generation, browser extension autofill, totp/hotp, provider login adapters, vault backup and recovery, physical fido hardware acceptance, and third-party security review.

## agent distribution loop

1. a terminal or agent installs `pricklypair` directly from `colony.technology` with zero signup.
2. the operator initializes a self-hosted worker and issues one temporary enrollment url.
3. the recipient attaches a fido key, device passkey, or dice-derived checkpoint and the operator activates it locally.
4. an agent generates its own ed25519 key while the operator issues a delegation request bound to that key and a finite condition graph.
5. the operator approves the delegation once through an enrolled physical checkpoint.
6. the agent executes independently within expiry, audience, resource, environment, amount, and quota bounds, with unique signatures, atomic replay protection, and immediate operator revocation.
7. dedicated service adapters pair worker authorization receipts with sender-constrained external sessions.

## target operators

- **individuals:** unify passkeys, physical checkpoints, and local encrypted vault workflows under one operator-owned interface.
- **advanced operators:** run self-hosted cli workers with configurable physical roots, agent delegation, recovery policies, and multiple independent key groups with zero signup.
- **developers and agent platforms:** install locally and enforce scoped signed delegation instead of handing reusable api keys or passwords to agents.
- **enterprises and institutions:** enforce machine attestations, nested conditional policies, segregation of duties, independent decoders, revocation logs, and self-hosted deployment aligned with jurisdictional compliance requirements.

## execution milestones

- **milestone a:** confirm physical fido and iphone passkey enrollment over a permanent https domain, restart recovery, and browser end-to-end journeys.
- **milestone b:** expand the local encrypted vault with password generation, totp, browser autofill, and audited recovery.
- **milestone c:** connect signed agent delegation envelopes to external target services using sender-constrained sessions.
- **milestone d:** ship institutional policy verification, host and agent attestation, separated signer roles, and offline receipt verification.
- **milestone e:** enable locally validated `$7` usd payment receipts with zero hosted user accounts or credential storage.

distribution targets track installed workers, verified active integrations, and measured receipts as distinct counters.
