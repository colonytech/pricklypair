import glean.speak
open glean

/-! closed-world reversible cavity mandate transition and ARX DA'AT-20 MAC witness for pricklypair.
    written once and forward: mandate_step matches apply_cavity_mandate_step and
    daat_mac_witness matches pp_arx_mix64 / pp_daat20_seal bit-for-bit. -/

world pp_cavity closed where
  registers
    gen[k < 3]        : u64
    particle[k < 4]   : u32
    n2_overlay[k < 4] : u32
    shell_cell[k < 4] : u32
    mac[k < 2]        : u32
  fns
    pp_m1(v) = mull(v, -4658895280553007687)
    pp_m2(v) = mull(v ^ shrl(v, 30), -7723592293110705685)
    pp_mix(x, k) = pp_m2(pp_m1(x ^ k)) ^ shrl(pp_m2(pp_m1(x ^ k)), 31)
    pp_fold32(v) = (v ^ shrl(v, 32)) & 4294967295

/-- reversible 3-layer cavity mandate XOR transition and generation advance -/
law mandate_step(d0, d1, d2, d3) of pp_cavity {
  particle[0] ^= d0    n2_overlay[0] ^= d0    shell_cell[0] ^= d0
  particle[1] ^= d1    n2_overlay[1] ^= d1    shell_cell[1] ^= d1
  particle[2] ^= d2    n2_overlay[2] ^= d2    shell_cell[2] ^= d2
  particle[3] ^= d3    n2_overlay[3] ^= d3    shell_cell[3] ^= d3
  gen[0] += 1
  gen[1] += 1
  gen[2] += 1
}

/-- reversible DA'AT-20 ARX MAC32 witness matching pp_arx_mix64 -/
law daat_mac_witness(w0, w1, k0, k1) of pp_cavity {
  mac[0] ^= pp_fold32(pp_mix(w0 ^ k0, w1 ^ k1))
}

def main : IO Unit := speak "" pp_cavity [mandate_step.c, daat_mac_witness.c]
