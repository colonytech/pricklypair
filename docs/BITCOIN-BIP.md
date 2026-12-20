# pricklypair | bitcoin wallet track and standards specification

- **scope:** internal architecture specification for taproot, psbt, and threshold-policy receipt envelopes.

## taproot and threshold signing foundation

bitcoin taproot uses `bip 340` `secp256k1` schnorr signatures. a threshold signer aggregates partial shares into a standard `bip 340` signature for an existing taproot key path, keeping on-chain transaction structure standard while enforcing `pricklypair` policy approvals at the off-chain signer layer alongside any on-chain spending conditions.

referenced standards:

- `bip 340` schnorr: `https://bitcoin.org/bip/340/`
- `bip 327` musig2 for `n`-of-`n` aggregation: `https://bitcoin.org/bip/327/`
- `bip 373` psbt musig2 fields: `https://bitcoin.org/bip/373/`
- `rfc 9591` frost threshold signing: `https://www.rfc-editor.org/rfc/rfc9591.html`
- `bip 174` psbt and `bip 370` psbtv2: `https://bitcoin.org/bip/174/` and `https://bitcoin.org/bip/370/`

`bip 327` handles `n`-of-`n` aggregation while frost supports `t`-of-`n` thresholds with explicit bitcoin-compatible ciphersuite, dkg, nonce, and psbt field separation.

## wallet application flow

the signer accepts a psbt byte buffer, wallet descriptor, and policy set. an independent psbt decoder parses every input (prevouts, amounts, scripts, sequences, network), output (addresses, scripts, amounts), change policy, fee budget, sighash mode, and ordering to build the south view directly from raw bytes while the north view expresses intended recipients and limits. both views bind to the exact psbt hash and finalized signing digest. signers inspect selected sighashes and authorize all outputs independently. once the quorum passes, the service returns the signed psbt and verifiable receipt, keeping broadcast a separately authorized action.

verification gates cover bitcoin core regtest and wallet psbt fixtures, `bip 340` verification, descriptor key paths, test vectors, funding and spend across restarts, fees, rbf replacement and change, corrupted utxo input rejection, wrong network rejection, unknown proprietary field rejection, psbt merge and replay protection, and independent same-transaction parsing prior to mainnet key migration.

## receipt envelope proposal

after completing reference implementation and two independent wallet integrations, `pricklypair` targets an application-level informational bip titled `pricklypair: portable threshold signing intent and evidence for psbt`. the specification defines canonical threshold-policy receipt envelopes carrying psbt binding, signer-group commitments, key epochs, policy identifiers, intended-effect digests, signer acknowledgments, and offline verification over psbt proprietary fields, coordinated with existing musig2, frost, and chilldkg drafts through `bitcoin-dev` review.

## user experience

one visible control surface manages many bitcoin wallets and role groups while preserving isolated cryptographic key groups, chain-bound policies, and independent recovery per wallet. agents submit signing requests over one unified api and receive standard signatures paired with verifiable evidence.
