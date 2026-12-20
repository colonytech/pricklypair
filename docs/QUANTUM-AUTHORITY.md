# pricklypair | quantum-compatible permission compilation

- **date:** `2026-11-21`
- **scope:** exhaustive finite mathematical verification across all `189` nonconstant monotone policies (`1` to `4` devices) and `2`-of-`3` `f_5` quantum state-vector recovery (`research/dual_access_lattice.py`, `research/quantum_access_compiler.py`, `research/qss_2of3_f5.py`).

## objective

public synchronization coordinates copy freely without granting authority while policies specify arbitrary finite monotone combinations of physical or personal factors, including disjoint recovery paths. compiling any finite monotone policy into no-cloning-compatible quantum-secret sectors unifies classical and quantum authorization structures under one mathematical representation.

## quantum secret sharing and the no-cloning boundary

for participants `D`, monotone access predicate `A(S)`, and minimal winning sets `W`, two disjoint authorized sets `X` and `Y` cannot reconstruct the same unknown arbitrary quantum state without violating no-cloning. for a `t`-of-`n` quantum threshold scheme, `2t > n` holds (cleve, gottesman, and lo), and gottesman characterizes general quantum secret sharing through monotonicity and pairwise intersection.

references:

- `https://doi.org/10.1103/PhysRevLett.83.648`
- `https://doi.org/10.1103/PhysRevA.61.042311`
- `https://arxiv.org/abs/quant-ph/0001087`

protocol properties:

- classical authorization policies allow disjoint recovery branches directly.
- separate quantum states minted for disjoint branches satisfy no-cloning cleanly without copying a single unknown state.
- quantum challenge tokens pair sector compilation with protocol-specific security games and error models.
- entangled links distribute correlations alongside authenticated classical communication obeying no-signalling.

## graph compiler

given minimal winners `W = {W_1, ..., W_m}`, build the incompatibility graph `G` with one vertex per minimal winner and edge `(i, j)` iff `W_i` and `W_j` are disjoint. properly color `G` using the chromatic number `q = chi(G)`. for each color `c`, define:

```text
A_c(S) = 1 iff some W_i with color(i) = c satisfies W_i subset S
```

no two same-color winners are disjoint, so every `A_c` satisfies the no-cloning intersection criterion, and:

```text
A(S) = OR_c A_c(S)
```

holds for every `S subset D`.

- **combinatorial proposition:** among decompositions assigning each minimal winning set to one quantum-secret sector, the minimum sector count equals `chi(G)`, since each pairwise-intersecting sector is an independent set of `G` and every proper coloring yields valid compatible sectors.

the original boolean access function `A` is preserved identically while each sector maps to an independently minted quantum resource referenced by the public coordinate.

## mirror dual and outage vs compromise

defining `M(A)(L) = 1 - A(D \ L)` over unavailable devices `L`, `M(M(A)) = A` holds identically and the minimal winners of `M(A)` equal the minimal hitting sets of `W` (minimal outage sets). for any single-sector quantum-compatible policy, every authorized set `W` is also an outage set because `D \ W` is unauthorized, yielding:

```text
A(S) = 1 implies M(A)(S) = 1
```

mirrored authorization diagrams expose both security quorum and availability cutset simultaneously, flagging fragile `1`-of-`1` availability before deployment.

## verified exhaustive receipts

`python3 research/dual_access_lattice.py` enumerates all `189` nonconstant monotone boolean access functions on `1` to `4` devices and verifies mirror involution, minimal hitting-set duality, and no-cloning intersection criteria:

| devices | nontrivial monotone policies | single-sector quantum compatible | mirror self-dual |
|---|---:|---:|---:|
| 1 | 1 | 1 | 1 |
| 2 | 4 | 3 | 2 |
| 3 | 18 | 11 | 4 |
| 4 | 166 | 80 | 12 |

`python3 research/quantum_access_compiler.py` compiles every one of those `189` policies into minimum pairwise-intersecting sectors and verifies exact boolean truth-table equivalence across all subsets:

| device count | 1 sector | 2 sectors | 3 sectors | 4 sectors |
|---|---:|---:|---:|---:|
| 1 | 1 | 0 | 0 | 0 |
| 2 | 3 | 1 | 0 | 0 |
| 3 | 11 | 6 | 1 | 0 |
| 4 | 80 | 75 | 10 | 1 |

illustrative compilations:

- `2`-of-`3`: `1` compatible sector (three pairwise-intersecting minimal winners).
- `1`-of-`3`: `3` separately minted sectors.
- `owner AND (backup A OR backup B)`: `1` compatible sector intersecting at `owner`.
- `backup A OR backup B`: `2` independently minted sectors.

## deployment routes

- **route a:** physical fido and passkey authentication over the shared public-state socket using standard webauthn assertions today.
- **route b:** discrete quantum-token witnesses minted per compiled sector with explicit cheating bounds and operation-bound classical verification.
- **route c:** distributed `2`-of-`3` quantum-secret-sharing reconstruction across independent nodes governed by the sector compiler.
- **route d:** entangled optical links paired with authenticated classical channels (`50` km fibre entanglement demonstrated in `https://www.nature.com/articles/s41534-019-0186-3`).

## verified qss state-vector reconstruction

`python3 research/qss_2of3_f5.py` implements the finite-field `2`-of-`3` polynomial quantum sharing code over three `5`-level registers (`f_5`, `x = (1, 2, 3)`):

```text
|psi_encoded> = sum_s (alpha_s / sqrt(5)) * sum_{a=0}^4 |s+a, s+2a, s+3a> (mod 5)
```

every single register has reduced density matrix `I / 5` independent of `alpha_s` (`Tr_other_two |s_L><s'_L| = delta(s, s') I / 5`), and any two registers decode `|psi>` coherently by reversible linear inversion over `f_5`.

- **verified receipt:** `125` complex amplitudes, `75` single-share cross-state independence checks (max numerical residual `2.78e-17`), `15` two-share basis decoder checks (`0` error), and `3` random-superposition decoder checks (`0` error).

## next milestones

1. formalize the chromatic-number sector decomposition and mirror hitting-set duality in lean `4.35.0`.
2. benchmark noisy `2`-of-`3` qss circuit fidelity and unauthorized-coalition bounds alongside physical qubit resource synthesis.
3. integrate physical fido and passkey sockets live while advancing quantum-token hardware experiments on their dedicated physics track.
