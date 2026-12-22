# pricklypair | formal primitive

## physical objective

a caller obtains a cryptographic signature over an authorized message without an offline network air gap and without exposing a complete private signing scalar to the api service or any single signer. security rests on independent signer failure domains, threshold cryptography, authenticated requests, explicit policies, persistent nonce tracking, and a nonconforming peer budget strictly below the signing threshold.

the protocol adds a **semantic seam** enforcing exact agreement between a caller's stated intent and an independent decoder's derivation of what the signed bytes execute.

## mirrored geometry

the winding formulation defines `z(t) = tanh(c t / 2)`, involution `M(z) = -z`, and mobius chart `W(z) = (1+z)/(1-z)` satisfying `W(M(z)) = 1/W(z)` on ordinary coordinates and exchanging `0` and infinity in the extended projective plane. its discrete two-sheet hilbert ring satisfies `C(2 * 4^k - 1 - j) = mu(C(j))`, formalized in the companion lean paper (`https://doi.org/10.5281/zenodo.24417767`).

these identities are deterministic and publicly computable, supplying an exact public consistency representation paired with threshold cryptography for secrecy.

## joint-state signing contract

let raw request bytes be `b`, intended effect `I(b)`, and independently decoded executable effect `E(b)`. let `O` be the declared observation vector covering target, network, asset, amount, recipient, contract, method, byte digest, deployment hash, identity, expiry, and counter.

define the quotient `q_O(x) = [x]` under equivalence `x ~ y` iff `O(x) = O(y)`. an operation clears the seam iff:

1. independent parsers accept canonical syntax and bind raw input bytes.
2. `q_O(I(b)) = q_O(E(b))` across all policy-relevant effects in `O`.
3. north and south chart witnesses match under the involution and bind to the same request hash.
4. independent policies accept the canonical effect under the active signer epoch and replay counter.
5. at least `t` distinct private signing shares sign the same canonical message.

```text
A(b) = [q_O(I(b)) = q_O(E(b))] AND P_N(b) AND P_S(b) AND Mirror(b) AND Quorum_t(b)
```

## cryptographic signing

dealerless dkg distributes shares `s_i = f(i)` over a prime-order field without assembling a standing scalar. for a uniformly random degree-`(t-1)` polynomial `f`, fewer than `t` shares reveal zero information about a fixed secret prior to public-key publication, and discrete logarithm hardness protects the secret thereafter. `rfc 9591` frost combines threshold partial schnorr signatures (`zG = R + H(R, Y, m)Y`) with two-round nonce binding, authenticated dkg, local policy checks, share verification, unique sessions, and persistent anti-replay (`https://www.rfc-editor.org/rfc/rfc9591.html`, candidate implementation `https://github.com/ZcashFoundation/frost`).

## role of the two charts

a signature verifies that a key authorized specific bytes, while the semantic seam verifies that those bytes encode the intended operation across independent decoders and signing nodes. independent decoders catch coordinator substitution of recipients, contracts, build artifacts, commands, or model endpoints before any partial signature is emitted. mirror geometry supplies a regular, formally verifiable correspondence between the two charts alongside threshold signing for cryptographic confidentiality.

## analytic modulus selection

number-theoretic estimates such as generalized riemann hypothesis and dirichlet bounds (`https://math.mit.edu/~drew/grh/`) guide bounded modulus selection and deterministic analytic sizing, while reviewed threshold signature schemes provide cryptographic hardness and entropy.

## next formalization milestones

formalize a minimal-adequate observation map for an ai agent transfer, pair two independent decoders against adversarial re-encoding cases to measure acceptance and rejection rates, and deploy an `rfc 9591` frost integration across independent hosts on top of the verified finite reference model and geometric proof.
