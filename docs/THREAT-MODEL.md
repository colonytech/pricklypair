# pricklypair | security model and acceptance gates

## protected assets

share material `s_i`, nonces and precomputed nonce state, signer policy, signed operation bytes, requester identity and entitlement, monotonic epoch and replay state, verifiable transcripts and receipts, and external attestation roots.

## threat surface

a single nonconforming coordinator with full api control, up to `t - 1` compromised participants, hostile transport with delayed or replayed messages, malformed request encodings, compromised transaction builders, parser discrepancies, signer crashes and restarts, nonconforming dkg contributions, denial of service, and forced rollback attempts.

## security invariants

a `2`-of-`3` threshold configuration tolerates one compromised share while maintaining unforgeability under the chosen signature suite and independent signers. independent semantic decoders reject compromised request builders across all declared side effects. public mirrored coordinates verify chart consistency alongside threshold signing for cryptographic secrecy.

## deployment verification gates

1. execute `rfc 9591` frost and dealerless dkg across separately administered hosts.
2. verify raw transaction encoding across two independent decoder implementations and lock the observation vector.
3. bind tenant, domain, raw byte digest, effect digest, chain or host, policy version, key epoch, signer roster, monotonic counter, and expiry into every partial signature and receipt.
4. crash and restart each node across nonce allocation, commitment, partial signing, and completion to verify zero nonce reuse.
5. verify rejection of coordinator tampering, stale approvals, duplicate requests, rollbacks, wrong chains, signed-byte substitutions, mismatched signer sets, corrupted dkg shares, and revoked principals.
6. verify quorum availability with one offline node plus sealed backup and recovery independent of normal signing policy.
7. run side-channel, randomness, dependency-pinning, and secret-free logging audits.
8. benchmark plain frost against mirror-seam frost on identical workloads across caught mismatches, cpu, memory, latency, and bandwidth.
