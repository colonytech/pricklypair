# pricklypair | universal authority surfaces

one authorization contract coordinates many credential types through a typed effect, an isolated key group, an independently evaluated permission graph, and a verifiable receipt. every external protocol keeps its native cryptographic format and relying-party boundaries while the unified api mediates policy and verification across them.

## core objects

- **identity:** human, agent, device, organization, or machine principal with revocation and attestation metadata.
- **key_group:** group identifier, tenant, ciphersuite, `t`-of-`n` threshold, distinct signer owners, public key, epoch, and recovery policy with per-tenant isolation and unbounded registry cardinality.
- **key_space:** namespace organizing arbitrarily many key groups, credentials, and aliases through one control surface.
- **permission_graph:** nested `all`, `any`, `at_least(k, n)`, role, principal, resource, amount, time, tenant, and chain predicates evaluated distinctly from the cryptographic signing threshold.
- **effect:** typed, complete representation of the executable operation independently decoded from raw protocol bytes, rejecting unknown or omitted side effects.
- **seam_witness:** canonical intent/effect digest, mirror chart mapping, active epoch, and policy checked locally by every signer.
- **receipt:** source-bound proof linking the approved operation, policy, key group, and standard signature while excluding recovery seeds and authentication secrets.

## surface adapters

1. **agents, mcp, a2a, and rest:** agents propose concrete operations signed only after the independent decoder and policy graph pass, returning a standard signature and verifiable receipt or an explicit denial.
2. **bitcoin:** `bip 340` taproot threshold signing with independent psbt decoding of every input, output, network, amount, fee, script, and change rule across multiple wallets and governance policies.
3. **webauthn and passkey providers:** present relying-party-scoped credentials through platform apis while preserving rp id, origin, challenge, and user-verification bindings organized under one root control surface.
4. **password managers:** integrate through supported sdks, extension interfaces, cli, or partner apis with narrow revocable connector tokens while keeping master passwords isolated.
5. **totp and hotp bridges:** derive `rfc 6238` codes inside a secured per-service vault with rate limiting and explicit target-app matching.
6. **security-key hardware and fido ctap:** enforce native browser and os authenticator flows with certified keys and full user-presence and user-verification checks.
7. **software release and ci:** verify built artifact hashes, trusted workflow identity, release channels, and provenance alongside sigstore and existing ci pipelines.
8. **enterprise and machine identity:** authorize certificate requests, control-plane changes, and workload attestations using least-privilege graphs, short-lived credentials, and spiffe/mtls identities.

## mirror pairs at arbitrary depth

for each hilbert depth `k`, the finite double-sheet ring contains `2 * 4^k` coordinates with involution `j <-> 2 * 4^k - 1 - j`. every tenant and policy tree scales via paged finite graphs with signed canonical digests, supplying public consistency evidence paired with independent threshold signature shares for cryptographic separation.

## composable examples

- **daily agent invoice:** agent delegated capability `AND` `amount <= $100` `AND` tenant approval with a `2`-of-`3` signing key group.
- **high-value bitcoin transfer:** `owner AND at_least(2, [treasurer, finance, custodian])` paired with distinct `t`-of-`n` bitcoin signing participants across separate wallet key groups.
- **production deploy:** ci artifact digest match `AND` release manager `AND` policy engine `AND` `3`-of-`4` signing key group.
- **login:** relying-party webauthn credential `AND` local verification, optionally gated on two-party enrollment approval.
- **legacy otp autofill:** service-scoped secret `AND` explicit target application match over an authenticated channel.
