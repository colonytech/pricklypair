import cavity_core

/-!
# mandate_merkle — lean-first specification for single-use task-scoped mandates and canonical domain merkle composition

proves:
1. `single_use_consume_terminal`: consuming an approved mandate transitions to terminal `.consumed`
   and refuses every subsequent consume attempt with `.replay_refused`.
2. `replay_consumed_mandate_refused`: any consumed mandate refuses replay unconditionally.
3. `target_drift_refused`: any drift in `target_root_hash` prevents mandate consumption.
4. `cross_task_reuse_refused`: any drift in `task_id_hash` or `goal_chain_hash` prevents mandate consumption.
5. `domain_merkle_deterministic`: canonical domain merkle root composition is invariant under any
   permutation of its child list (leaves and subtrees).
6. `mandate_cavity_transition`: binding a mandate transition into `unified_cavity` via `pass_h_carrier`
   forms an exact two-sided reversible `cavity_transition` preserving `cavity_confined` with zero
   exterior history bytes.
-/

namespace leanonme.mandate_merkle

open leanonme.jolt_spec
open leanonme.cavity_core

/-- 256-bit cryptographic digest split across four 64-bit little-endian lanes. -/
structure digest256 where
  w0 : UInt64
  w1 : UInt64
  w2 : UInt64
  w3 : UInt64
  deriving DecidableEq, Repr

def digest256.zero : digest256 := ⟨0, 0, 0, 0⟩

/-- lifecycle states of a single-use task-scoped cryptographic mandate. -/
inductive mandate_state where
  | pending
  | approved
  | consumed
  | rejected
  | revoked
  deriving DecidableEq, Repr

def mandate_state.is_terminal : mandate_state → Bool
  | .consumed => true
  | .rejected => true
  | .revoked  => true
  | _         => false

/-- deterministic refusal reasons for mandate state transitions. -/
inductive mandate_error where
  | invalid_state
  | approval_bypass
  | replay_refused
  | target_drift
  | cross_task_reuse
  | proposal_drift
  | state_base_rev_drift
  | revoked_mandate
  | rejected_mandate
  deriving DecidableEq, Repr

/-- exact task-scoped cryptographic binding carried by every mandate. -/
structure mandate_binding where
  task_id_hash : digest256
  goal_chain_hash : digest256
  target_root_hash : digest256
  proposal_binding_hash : digest256
  state_base_rev : UInt64
  deriving DecidableEq, Repr

/-- immutable-field mandate record advancing monotonically by sequence number. -/
structure mandate_record where
  mandate_id : UInt64
  seq : UInt64
  state : mandate_state
  binding : mandate_binding
  approver_hash : digest256
  assertion_hash : digest256
  deriving DecidableEq, Repr

/-- create a fresh pending task-scoped mandate bound to exact cryptographic commitments. -/
def mandate_create (mandate_id : UInt64) (binding : mandate_binding) : mandate_record :=
  { mandate_id := mandate_id
    seq := 1
    state := .pending
    binding := binding
    approver_hash := digest256.zero
    assertion_hash := digest256.zero }

/-- verify exact cryptographic binding equality between stored mandate and request. -/
def check_binding (stored req : mandate_binding) : Option mandate_error :=
  if req.task_id_hash != stored.task_id_hash then
    some .cross_task_reuse
  else if req.goal_chain_hash != stored.goal_chain_hash then
    some .cross_task_reuse
  else if req.target_root_hash != stored.target_root_hash then
    some .target_drift
  else if req.proposal_binding_hash != stored.proposal_binding_hash then
    some .proposal_drift
  else if req.state_base_rev != stored.state_base_rev then
    some .state_base_rev_drift
  else
    none

/-- approve a pending mandate under exact cryptographic binding match. -/
def mandate_approve (m : mandate_record) (req : mandate_binding)
    (approver_hash assertion_hash : digest256) : Except mandate_error mandate_record :=
  match m.state with
  | .consumed => .error .replay_refused
  | .revoked  => .error .revoked_mandate
  | .rejected => .error .rejected_mandate
  | .approved => .error .invalid_state
  | .pending  =>
    match check_binding m.binding req with
    | some err => .error err
    | none =>
      .ok { m with
        seq := m.seq + 1
        state := .approved
        approver_hash := approver_hash
        assertion_hash := assertion_hash }

/-- reject a pending mandate under exact cryptographic binding match. -/
def mandate_reject (m : mandate_record) (req : mandate_binding) :
    Except mandate_error mandate_record :=
  match m.state with
  | .consumed => .error .replay_refused
  | .revoked  => .error .revoked_mandate
  | .rejected => .error .rejected_mandate
  | .approved => .error .invalid_state
  | .pending  =>
    match check_binding m.binding req with
    | some err => .error err
    | none =>
      .ok { m with
        seq := m.seq + 1
        state := .rejected
        approver_hash := digest256.zero
        assertion_hash := digest256.zero }

/-- revoke a pending or approved mandate, transitioning it to terminal `.revoked`. -/
def mandate_revoke (m : mandate_record) : Except mandate_error mandate_record :=
  match m.state with
  | .consumed => .error .replay_refused
  | .revoked  => .error .revoked_mandate
  | .rejected => .error .rejected_mandate
  | .pending | .approved =>
    .ok { m with
      seq := m.seq + 1
      state := .revoked
      approver_hash := digest256.zero
      assertion_hash := digest256.zero }

/-- single-use consumption of an approved task-scoped mandate under exact binding match. -/
def mandate_consume (m : mandate_record) (req : mandate_binding) :
    Except mandate_error mandate_record :=
  match m.state with
  | .pending  => .error .approval_bypass
  | .consumed => .error .replay_refused
  | .revoked  => .error .revoked_mandate
  | .rejected => .error .rejected_mandate
  | .approved =>
    match check_binding m.binding req with
    | some err => .error err
    | none =>
      .ok { m with
        seq := m.seq + 1
        state := .consumed }

private theorem check_binding_none_iff (stored req : mandate_binding) :
    check_binding stored req = none ↔ req = stored := by
  cases stored with | mk st sg sr sp sb =>
  cases req with | mk rt rg rr rp rb =>
  unfold check_binding
  constructor
  · intro h
    by_cases h1 : rt = st
    · subst h1
      by_cases h2 : rg = sg
      · subst h2
        by_cases h3 : rr = sr
        · subst h3
          by_cases h4 : rp = sp
          · subst h4
            by_cases h5 : rb = sb
            · subst h5; rfl
            · simp [h5] at h
          · simp [h4] at h
        · simp [h3] at h
      · simp [h2] at h
    · simp [h1] at h
  · intro h
    cases h
    simp

/-- theorem m1: replay of any consumed mandate is unconditionally refused. -/
theorem replay_consumed_mandate_refused (m : mandate_record) (req : mandate_binding)
    (h_consumed : m.state = .consumed) :
    mandate_consume m req = .error .replay_refused := by
  simp [mandate_consume, h_consumed]

/-- theorem m2: single-use consumption transitions to terminal `.consumed` and blocks every replay. -/
theorem single_use_consume_terminal (m m' : mandate_record) (req : mandate_binding)
    (h_ok : mandate_consume m req = .ok m') :
    m'.state = .consumed ∧
    m'.state.is_terminal = true ∧
    m'.seq = m.seq + 1 ∧
    m'.binding = m.binding ∧
    ∀ req2 : mandate_binding, mandate_consume m' req2 = .error .replay_refused := by
  unfold mandate_consume at h_ok
  cases h_st : m.state with
  | pending => simp [h_st] at h_ok
  | consumed => simp [h_st] at h_ok
  | revoked => simp [h_st] at h_ok
  | rejected => simp [h_st] at h_ok
  | approved =>
    simp only [h_st] at h_ok
    cases h_chk : check_binding m.binding req with
    | some err => simp [h_chk] at h_ok
    | none =>
      simp only [h_chk] at h_ok
      cases h_ok
      refine ⟨rfl, rfl, rfl, rfl, ?_⟩
      intro req2
      exact replay_consumed_mandate_refused _ req2 rfl

/-- theorem m3: approval bypass on any pending mandate is unconditionally refused. -/
theorem approval_bypass_refused (m : mandate_record) (req : mandate_binding)
    (h_pending : m.state = .pending) :
    mandate_consume m req = .error .approval_bypass := by
  simp [mandate_consume, h_pending]

/-- theorem m4: any drift in `target_root_hash` prevents mandate consumption. -/
theorem target_drift_refused (m : mandate_record) (req : mandate_binding)
    (h_drift : req.target_root_hash ≠ m.binding.target_root_hash) :
    ∀ m' : mandate_record, mandate_consume m req ≠ .ok m' := by
  intro m' h_ok
  unfold mandate_consume at h_ok
  cases h_st : m.state with
  | pending => simp [h_st] at h_ok
  | consumed => simp [h_st] at h_ok
  | revoked => simp [h_st] at h_ok
  | rejected => simp [h_st] at h_ok
  | approved =>
    simp only [h_st] at h_ok
    cases h_chk : check_binding m.binding req with
    | some err => simp [h_chk] at h_ok
    | none =>
      have h_eq : req = m.binding := (check_binding_none_iff m.binding req).mp h_chk
      exact h_drift (congrArg mandate_binding.target_root_hash h_eq)

/-- theorem m5: on an approved mandate with matching task and goal, target drift emits `.target_drift`. -/
theorem target_drift_exact_error (m : mandate_record) (req : mandate_binding)
    (h_app : m.state = .approved)
    (h_task : req.task_id_hash = m.binding.task_id_hash)
    (h_goal : req.goal_chain_hash = m.binding.goal_chain_hash)
    (h_drift : req.target_root_hash ≠ m.binding.target_root_hash) :
    mandate_consume m req = .error .target_drift := by
  simp [mandate_consume, check_binding, h_app, h_task, h_goal, h_drift]

/-- theorem m6: cross-task grant reuse (drifted `task_id_hash` or `goal_chain_hash`) prevents consumption. -/
theorem cross_task_reuse_refused (m : mandate_record) (req : mandate_binding)
    (h_cross : req.task_id_hash ≠ m.binding.task_id_hash ∨
               req.goal_chain_hash ≠ m.binding.goal_chain_hash) :
    ∀ m' : mandate_record, mandate_consume m req ≠ .ok m' := by
  intro m' h_ok
  unfold mandate_consume at h_ok
  cases h_st : m.state with
  | pending => simp [h_st] at h_ok
  | consumed => simp [h_st] at h_ok
  | revoked => simp [h_st] at h_ok
  | rejected => simp [h_st] at h_ok
  | approved =>
    simp only [h_st] at h_ok
    cases h_chk : check_binding m.binding req with
    | some err => simp [h_chk] at h_ok
    | none =>
      have h_eq : req = m.binding := (check_binding_none_iff m.binding req).mp h_chk
      cases h_cross with
      | inl h_t => exact h_t (congrArg mandate_binding.task_id_hash h_eq)
      | inr h_g => exact h_g (congrArg mandate_binding.goal_chain_hash h_eq)

/-- theorem m7: proposal binding drift or state_base_rev drift prevents consumption. -/
theorem proposal_or_rev_drift_refused (m : mandate_record) (req : mandate_binding)
    (h_drift : req.proposal_binding_hash ≠ m.binding.proposal_binding_hash ∨
               req.state_base_rev ≠ m.binding.state_base_rev) :
    ∀ m' : mandate_record, mandate_consume m req ≠ .ok m' := by
  intro m' h_ok
  unfold mandate_consume at h_ok
  cases h_st : m.state with
  | pending => simp [h_st] at h_ok
  | consumed => simp [h_st] at h_ok
  | revoked => simp [h_st] at h_ok
  | rejected => simp [h_st] at h_ok
  | approved =>
    simp only [h_st] at h_ok
    cases h_chk : check_binding m.binding req with
    | some err => simp [h_chk] at h_ok
    | none =>
      have h_eq : req = m.binding := (check_binding_none_iff m.binding req).mp h_chk
      cases h_drift with
      | inl h_p => exact h_p (congrArg mandate_binding.proposal_binding_hash h_eq)
      | inr h_r => exact h_r (congrArg mandate_binding.state_base_rev h_eq)

/-- theorem m8: revoked and rejected mandates refuse consumption unconditionally. -/
theorem revoked_or_rejected_refused (m : mandate_record) (req : mandate_binding)
    (h_term : m.state = .revoked ∨ m.state = .rejected) :
    ∀ m' : mandate_record, mandate_consume m req ≠ .ok m' := by
  intro m' h_ok
  cases h_term with
  | inl h_rev => simp [mandate_consume, h_rev] at h_ok
  | inr h_rej => simp [mandate_consume, h_rej] at h_ok

/-!
## canonical in-memory domain_merkle subtree root composition
-/

/-- child kind in a canonical domain merkle tree: attested leaf or nested subtree. -/
inductive merkle_child_kind where
  | leaf
  | subtree
  deriving DecidableEq, Repr

def merkle_child_kind.rank : merkle_child_kind → UInt32
  | .leaf    => 1
  | .subtree => 2

/-- canonical attested child entry bound to a namespace digest and content/subtree root digest. -/
structure merkle_child where
  namespace_hash : digest256
  kind : merkle_child_kind
  child_root_hash : digest256
  deriving DecidableEq, Repr

/-- total comparison over unsigned 64-bit integers via canonical natural value. -/
def cmp_u64 (a b : UInt64) : Ordering :=
  compareOfLessAndEq a.toNat b.toNat

/-- total comparison over unsigned 32-bit integers via canonical natural value. -/
def cmp_u32 (a b : UInt32) : Ordering :=
  compareOfLessAndEq a.toNat b.toNat

/-- total lexicographic key comparison over 256-bit digests. -/
def digest256.cmp (a b : digest256) : Ordering :=
  match cmp_u64 a.w0 b.w0 with
  | .eq =>
    match cmp_u64 a.w1 b.w1 with
    | .eq =>
      match cmp_u64 a.w2 b.w2 with
      | .eq => cmp_u64 a.w3 b.w3
      | o   => o
    | o => o
  | o => o

/-- total lexicographic ordering over canonical merkle children. -/
def merkle_child.cmp (a b : merkle_child) : Ordering :=
  match digest256.cmp a.namespace_hash b.namespace_hash with
  | .eq =>
    match cmp_u32 a.kind.rank b.kind.rank with
    | .eq => digest256.cmp a.child_root_hash b.child_root_hash
    | o   => o
  | o => o

def merkle_child.le (a b : merkle_child) : Bool :=
  merkle_child.cmp a b != .gt

private theorem cmp_u64_eq_iff (a b : UInt64) : cmp_u64 a b = .eq ↔ a = b := by
  unfold cmp_u64 compareOfLessAndEq
  constructor
  · intro heq
    have hnat : a.toNat = b.toNat := by
      split at heq
      · cases heq
      · split at heq
        · assumption
        · cases heq
    exact UInt64.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hnat)
  · intro heq
    subst heq
    simp

private theorem cmp_u32_eq_iff (a b : UInt32) : cmp_u32 a b = .eq ↔ a = b := by
  unfold cmp_u32 compareOfLessAndEq
  constructor
  · intro heq
    have hnat : a.toNat = b.toNat := by
      split at heq
      · cases heq
      · split at heq
        · assumption
        · cases heq
    exact UInt32.eq_of_toBitVec_eq (BitVec.eq_of_toNat_eq hnat)
  · intro heq
    subst heq
    simp

private theorem cmp_u64_lt_iff (a b : UInt64) : cmp_u64 a b = .lt ↔ a.toNat < b.toNat := by
  unfold cmp_u64 compareOfLessAndEq
  split
  · rename_i h; exact ⟨fun _ => h, fun _ => rfl⟩
  · rename_i h; split <;> constructor <;> intro x <;> first | cases x | exact absurd x h

private theorem cmp_u64_gt_iff (a b : UInt64) : cmp_u64 a b = .gt ↔ b.toNat < a.toNat := by
  unfold cmp_u64 compareOfLessAndEq
  split
  · rename_i h; constructor <;> intro x <;> first | cases x | omega
  · rename_i h; split
    · rename_i heq; constructor <;> intro x <;> first | cases x | omega
    · rename_i hne; constructor <;> intro _ <;> first | rfl | omega

private theorem cmp_u32_lt_iff (a b : UInt32) : cmp_u32 a b = .lt ↔ a.toNat < b.toNat := by
  unfold cmp_u32 compareOfLessAndEq
  split
  · rename_i h; exact ⟨fun _ => h, fun _ => rfl⟩
  · rename_i h; split <;> constructor <;> intro x <;> first | cases x | exact absurd x h

private theorem cmp_u32_gt_iff (a b : UInt32) : cmp_u32 a b = .gt ↔ b.toNat < a.toNat := by
  unfold cmp_u32 compareOfLessAndEq
  split
  · rename_i h; constructor <;> intro x <;> first | cases x | omega
  · rename_i h; split
    · rename_i heq; constructor <;> intro x <;> first | cases x | omega
    · rename_i hne; constructor <;> intro _ <;> first | rfl | omega

private theorem cmp_u64_swap (a b : UInt64) : (cmp_u64 a b).swap = cmp_u64 b a := by
  cases h : cmp_u64 a b with
  | lt =>
    have hlt := (cmp_u64_lt_iff a b).mp h
    have hgt := (cmp_u64_gt_iff b a).mpr hlt
    simp [hgt]
  | eq =>
    have heq := (cmp_u64_eq_iff a b).mp h
    subst heq
    have hself : cmp_u64 a a = .eq := (cmp_u64_eq_iff a a).mpr rfl
    simp [hself]
  | gt =>
    have hgt := (cmp_u64_gt_iff a b).mp h
    have hlt := (cmp_u64_lt_iff b a).mpr hgt
    simp [hlt]

private theorem cmp_u32_swap (a b : UInt32) : (cmp_u32 a b).swap = cmp_u32 b a := by
  cases h : cmp_u32 a b with
  | lt =>
    have hlt := (cmp_u32_lt_iff a b).mp h
    have hgt := (cmp_u32_gt_iff b a).mpr hlt
    simp [hgt]
  | eq =>
    have heq := (cmp_u32_eq_iff a b).mp h
    subst heq
    have hself : cmp_u32 a a = .eq := (cmp_u32_eq_iff a a).mpr rfl
    simp [hself]
  | gt =>
    have hgt := (cmp_u32_gt_iff a b).mp h
    have hlt := (cmp_u32_lt_iff b a).mpr hgt
    simp [hlt]

private theorem cmp_u64_trans_lt (a b c : UInt64)
    (h1 : cmp_u64 a b = .lt) (h2 : cmp_u64 b c = .lt) : cmp_u64 a c = .lt := by
  rw [cmp_u64_lt_iff] at h1 h2 ⊢
  omega

private theorem cmp_u32_trans_lt (a b c : UInt32)
    (h1 : cmp_u32 a b = .lt) (h2 : cmp_u32 b c = .lt) : cmp_u32 a c = .lt := by
  rw [cmp_u32_lt_iff] at h1 h2 ⊢
  omega

private theorem digest256_cmp_eq_iff (a b : digest256) : digest256.cmp a b = .eq ↔ a = b := by
  cases a with | mk a0 a1 a2 a3 =>
  cases b with | mk b0 b1 b2 b3 =>
  unfold digest256.cmp
  constructor
  · intro h
    cases h0 : cmp_u64 a0 b0 with
    | lt => simp [h0] at h
    | gt => simp [h0] at h
    | eq =>
      simp only [h0] at h
      have e0 := (cmp_u64_eq_iff a0 b0).mp h0
      cases h1 : cmp_u64 a1 b1 with
      | lt => simp [h1] at h
      | gt => simp [h1] at h
      | eq =>
        simp only [h1] at h
        have e1 := (cmp_u64_eq_iff a1 b1).mp h1
        cases h2 : cmp_u64 a2 b2 with
        | lt => simp [h2] at h
        | gt => simp [h2] at h
        | eq =>
          simp only [h2] at h
          have e2 := (cmp_u64_eq_iff a2 b2).mp h2
          have e3 := (cmp_u64_eq_iff a3 b3).mp h
          subst e0 e1 e2 e3; rfl
  · intro h; cases h
    have s0 : cmp_u64 a0 a0 = .eq := (cmp_u64_eq_iff a0 a0).mpr rfl
    have s1 : cmp_u64 a1 a1 = .eq := (cmp_u64_eq_iff a1 a1).mpr rfl
    have s2 : cmp_u64 a2 a2 = .eq := (cmp_u64_eq_iff a2 a2).mpr rfl
    have s3 : cmp_u64 a3 a3 = .eq := (cmp_u64_eq_iff a3 a3).mpr rfl
    simp [s0, s1, s2, s3]

private theorem digest256_cmp_swap (a b : digest256) :
    (digest256.cmp a b).swap = digest256.cmp b a := by
  cases a with | mk a0 a1 a2 a3 =>
  cases b with | mk b0 b1 b2 b3 =>
  unfold digest256.cmp
  have s0 := cmp_u64_swap a0 b0
  have s1 := cmp_u64_swap a1 b1
  have s2 := cmp_u64_swap a2 b2
  have s3 := cmp_u64_swap a3 b3
  cases h0 : cmp_u64 a0 b0 <;> rw [h0] at s0 <;> simp [← s0]
  cases h1 : cmp_u64 a1 b1 <;> rw [h1] at s1 <;> simp [← s1]
  cases h2 : cmp_u64 a2 b2 <;> rw [h2] at s2 <;> simp [← s2]
  exact s3

private theorem digest256_cmp_trans_lt (a b c : digest256)
    (h1 : digest256.cmp a b = .lt) (h2 : digest256.cmp b c = .lt) :
    digest256.cmp a c = .lt := by
  cases a with | mk a0 a1 a2 a3 =>
  cases b with | mk b0 b1 b2 b3 =>
  cases c with | mk c0 c1 c2 c3 =>
  unfold digest256.cmp at h1 h2 ⊢
  cases ha0 : cmp_u64 a0 b0 <;> simp [ha0] at h1
  · cases hb0 : cmp_u64 b0 c0 <;> simp [hb0] at h2
    · simp [cmp_u64_trans_lt a0 b0 c0 ha0 hb0]
    · have e := (cmp_u64_eq_iff b0 c0).mp hb0; subst e; simp [ha0]
  · have e0 := (cmp_u64_eq_iff a0 b0).mp ha0; subst e0
    cases hb0 : cmp_u64 a0 c0 <;> simp [hb0] at h2 ⊢
    have ec0 := (cmp_u64_eq_iff a0 c0).mp hb0; subst ec0
    cases ha1 : cmp_u64 a1 b1 <;> simp [ha1] at h1
    · cases hb1 : cmp_u64 b1 c1 <;> simp [hb1] at h2
      · simp [cmp_u64_trans_lt a1 b1 c1 ha1 hb1]
      · have e := (cmp_u64_eq_iff b1 c1).mp hb1; subst e; simp [ha1]
    · have e1 := (cmp_u64_eq_iff a1 b1).mp ha1; subst e1
      cases hb1 : cmp_u64 a1 c1 <;> simp [hb1] at h2 ⊢
      have ec1 := (cmp_u64_eq_iff a1 c1).mp hb1; subst ec1
      cases ha2 : cmp_u64 a2 b2 <;> simp [ha2] at h1
      · cases hb2 : cmp_u64 b2 c2 <;> simp [hb2] at h2
        · simp [cmp_u64_trans_lt a2 b2 c2 ha2 hb2]
        · have e := (cmp_u64_eq_iff b2 c2).mp hb2; subst e; simp [ha2]
      · have e2 := (cmp_u64_eq_iff a2 b2).mp ha2; subst e2
        cases hb2 : cmp_u64 a2 c2 <;> simp [hb2] at h2 ⊢
        exact cmp_u64_trans_lt a3 b3 c3 h1 h2

private theorem merkle_child_kind_rank_inj (a b : merkle_child_kind)
    (h : a.rank = b.rank) : a = b := by
  cases a <;> cases b <;> simp [merkle_child_kind.rank] at h <;> rfl

private theorem merkle_child_cmp_eq_iff (a b : merkle_child) :
    merkle_child.cmp a b = .eq ↔ a = b := by
  cases a with | mk an ak ah =>
  cases b with | mk bn bk bh =>
  unfold merkle_child.cmp
  constructor
  · intro h
    cases hn : digest256.cmp an bn with
    | lt => simp [hn] at h
    | gt => simp [hn] at h
    | eq =>
      simp only [hn] at h
      have en := (digest256_cmp_eq_iff an bn).mp hn
      cases hk : cmp_u32 ak.rank bk.rank with
      | lt => simp [hk] at h
      | gt => simp [hk] at h
      | eq =>
        simp only [hk] at h
        have ek := merkle_child_kind_rank_inj ak bk ((cmp_u32_eq_iff ak.rank bk.rank).mp hk)
        have eh := (digest256_cmp_eq_iff ah bh).mp h
        subst en ek eh; rfl
  · intro h; cases h
    have sn : digest256.cmp an an = .eq := (digest256_cmp_eq_iff an an).mpr rfl
    have sk : cmp_u32 ak.rank ak.rank = .eq := (cmp_u32_eq_iff ak.rank ak.rank).mpr rfl
    have sh : digest256.cmp ah ah = .eq := (digest256_cmp_eq_iff ah ah).mpr rfl
    simp [sn, sk, sh]

private theorem merkle_child_cmp_swap (a b : merkle_child) :
    (merkle_child.cmp a b).swap = merkle_child.cmp b a := by
  cases a with | mk an ak ah =>
  cases b with | mk bn bk bh =>
  unfold merkle_child.cmp
  have sn := digest256_cmp_swap an bn
  have sk := cmp_u32_swap ak.rank bk.rank
  have sh := digest256_cmp_swap ah bh
  cases hn : digest256.cmp an bn <;> rw [hn] at sn <;> simp [← sn]
  cases hk : cmp_u32 ak.rank bk.rank <;> rw [hk] at sk <;> simp [← sk]
  exact sh

private theorem merkle_child_cmp_trans_lt (a b c : merkle_child)
    (h1 : merkle_child.cmp a b = .lt) (h2 : merkle_child.cmp b c = .lt) :
    merkle_child.cmp a c = .lt := by
  cases a with | mk an ak ah =>
  cases b with | mk bn bk bh =>
  cases c with | mk cn ck ch =>
  unfold merkle_child.cmp at h1 h2 ⊢
  cases han : digest256.cmp an bn <;> simp [han] at h1
  · cases hbn : digest256.cmp bn cn <;> simp [hbn] at h2
    · simp [digest256_cmp_trans_lt an bn cn han hbn]
    · have e := (digest256_cmp_eq_iff bn cn).mp hbn; subst e; simp [han]
  · have en := (digest256_cmp_eq_iff an bn).mp han; subst en
    cases hbn : digest256.cmp an cn <;> simp [hbn] at h2 ⊢
    have ecn := (digest256_cmp_eq_iff an cn).mp hbn; subst ecn
    cases hak : cmp_u32 ak.rank bk.rank <;> simp [hak] at h1
    · cases hbk : cmp_u32 bk.rank ck.rank <;> simp [hbk] at h2
      · simp [cmp_u32_trans_lt ak.rank bk.rank ck.rank hak hbk]
      · have e := merkle_child_kind_rank_inj bk ck ((cmp_u32_eq_iff bk.rank ck.rank).mp hbk)
        subst e; simp [hak]
    · have ek := merkle_child_kind_rank_inj ak bk ((cmp_u32_eq_iff ak.rank bk.rank).mp hak)
      subst ek
      cases hbk : cmp_u32 ak.rank ck.rank <;> simp [hbk] at h2 ⊢
      exact digest256_cmp_trans_lt ah bh ch h1 h2

private theorem merkle_child_le_total (a b : merkle_child) :
    merkle_child.le a b = true ∨ merkle_child.le b a = true := by
  unfold merkle_child.le
  have sw := merkle_child_cmp_swap a b
  cases h : merkle_child.cmp a b <;> rw [h] at sw <;> simp [← sw]

private theorem merkle_child_le_antisymm (a b : merkle_child)
    (h1 : merkle_child.le a b = true) (h2 : merkle_child.le b a = true) : a = b := by
  unfold merkle_child.le at h1 h2
  have sw := merkle_child_cmp_swap a b
  cases h : merkle_child.cmp a b with
  | eq => exact (merkle_child_cmp_eq_iff a b).mp h
  | lt => rw [h] at sw; simp [← sw] at h2
  | gt => simp [h] at h1

private theorem merkle_child_le_trans (a b c : merkle_child)
    (h1 : merkle_child.le a b = true) (h2 : merkle_child.le b c = true) :
    merkle_child.le a c = true := by
  unfold merkle_child.le at h1 h2 ⊢
  cases hab : merkle_child.cmp a b <;> simp [hab] at h1
  · cases hbc : merkle_child.cmp b c <;> simp [hbc] at h2
    · simp [merkle_child_cmp_trans_lt a b c hab hbc]
    · have e := (merkle_child_cmp_eq_iff b c).mp hbc; subst e; simp [hab]
  · have e := (merkle_child_cmp_eq_iff a b).mp hab; subst e; simp [h2]

/-- deterministic canonical insertion into a sorted list of merkle children. -/
def canonical_insert (x : merkle_child) : List merkle_child → List merkle_child
  | [] => [x]
  | y :: ys =>
    if merkle_child.le x y then
      x :: y :: ys
    else
      y :: canonical_insert x ys

/-- deterministic canonical insertion sort over merkle children. -/
def canonical_sort : List merkle_child → List merkle_child
  | [] => []
  | x :: xs => canonical_insert x (canonical_sort xs)

private theorem canonical_insert_comm (a b : merkle_child) (xs : List merkle_child) :
    canonical_insert a (canonical_insert b xs) = canonical_insert b (canonical_insert a xs) := by
  induction xs with
  | nil =>
    by_cases hab : merkle_child.le a b = true
    · by_cases hba : merkle_child.le b a = true
      · have heq := merkle_child_le_antisymm a b hab hba
        subst heq; rfl
      · simp [canonical_insert, hab, hba]
    · have hba : merkle_child.le b a = true := by
        rcases merkle_child_le_total a b with h | h
        · exact absurd h hab
        · exact h
      simp [canonical_insert, hab, hba]
  | cons y ys ih =>
    by_cases hby : merkle_child.le b y = true
    · by_cases hay : merkle_child.le a y = true
      · by_cases hab : merkle_child.le a b = true
        · by_cases hba : merkle_child.le b a = true
          · have heq := merkle_child_le_antisymm a b hab hba
            subst heq; rfl
          · simp [canonical_insert, hby, hay, hab, hba]
        · have hba : merkle_child.le b a = true := by
            rcases merkle_child_le_total a b with h | h
            · exact absurd h hab
            · exact h
          simp [canonical_insert, hby, hay, hab, hba]
      · have hy_a : merkle_child.le y a = true := by
          rcases merkle_child_le_total a y with h | h
          · exact absurd h hay
          · exact h
        have hba : merkle_child.le b a = true := merkle_child_le_trans b y a hby hy_a
        have hnotab : ¬ merkle_child.le a b = true := by
          intro hab
          have heq := merkle_child_le_antisymm a b hab hba
          subst heq; exact hay hby
        simp [canonical_insert, hby, hay, hnotab]
    · by_cases hay : merkle_child.le a y = true
      · have hy_b : merkle_child.le y b = true := by
          rcases merkle_child_le_total b y with h | h
          · exact absurd h hby
          · exact h
        have hab : merkle_child.le a b = true := merkle_child_le_trans a y b hay hy_b
        have hnotba : ¬ merkle_child.le b a = true := by
          intro hba
          have heq := merkle_child_le_antisymm a b hab hba
          subst heq; exact hby hay
        simp [canonical_insert, hby, hay, hnotba]
      · simp [canonical_insert, hby, hay, ih]

/-- canonical sort produces the exact same sorted list for any two permutations. -/
theorem canonical_sort_perm_invariant {xs ys : List merkle_child} (h_perm : List.Perm xs ys) :
    canonical_sort xs = canonical_sort ys := by
  induction h_perm with
  | nil => rfl
  | cons x _ ih =>
    simp [canonical_sort, ih]
  | swap x y l =>
    simp [canonical_sort, canonical_insert_comm]
  | trans _ _ ih1 ih2 =>
    exact ih1.trans ih2

/-- check that adjacent sorted children hold distinct namespace digests. -/
def no_adjacent_duplicate_ns : List merkle_child → Bool
  | [] => true
  | [_] => true
  | a :: b :: rest =>
    (a.namespace_hash != b.namespace_hash) && no_adjacent_duplicate_ns (b :: rest)

/-- canonical in-memory domain_merkle root composition over non-empty unique-namespace children. -/
def domain_merkle_root
    (init_fn : digest256 → digest256 → Nat → digest256)
    (child_fn : merkle_child → digest256)
    (fold_fn : digest256 → digest256 → digest256)
    (domain_hash scope_hash : digest256)
    (children : List merkle_child) : Option digest256 :=
  let sorted := canonical_sort children
  match sorted with
  | [] => none
  | _ =>
    if no_adjacent_duplicate_ns sorted then
      let acc0 := init_fn domain_hash scope_hash sorted.length
      some (sorted.foldl (fun acc c => fold_fn acc (child_fn c)) acc0)
    else
      none

/-- theorem m9: canonical domain_merkle root composition is deterministic and order-invariant
    under every permutation of leaves and subtrees. -/
theorem domain_merkle_deterministic
    (init_fn : digest256 → digest256 → Nat → digest256)
    (child_fn : merkle_child → digest256)
    (fold_fn : digest256 → digest256 → digest256)
    (domain_hash scope_hash : digest256)
    (xs ys : List merkle_child)
    (h_perm : List.Perm xs ys) :
    domain_merkle_root init_fn child_fn fold_fn domain_hash scope_hash xs =
    domain_merkle_root init_fn child_fn fold_fn domain_hash scope_hash ys := by
  unfold domain_merkle_root
  rw [canonical_sort_perm_invariant h_perm]

/-- theorem m10: empty child lists are refused fail-closed by `domain_merkle_root`. -/
theorem domain_merkle_empty_refused
    (init_fn : digest256 → digest256 → Nat → digest256)
    (child_fn : merkle_child → digest256)
    (fold_fn : digest256 → digest256 → digest256)
    (domain_hash scope_hash : digest256) :
    domain_merkle_root init_fn child_fn fold_fn domain_hash scope_hash [] = none := rfl

/-!
## pass-h cavity confinement coupling (`cavity_core`)
-/

/-- fold the four task-scoped cryptographic mandate bindings into a 16-byte `pass_h_carrier`. -/
def mandate_cavity_carrier (m : mandate_record) : pass_h_carrier :=
  let fold64 (d : digest256) : UInt32 :=
    let x := d.w0 ^^^ d.w1 ^^^ d.w2 ^^^ d.w3
    (x ^^^ (x >>> 32)).toUInt32
  { w0 := fold64 m.binding.goal_chain_hash
    w1 := fold64 m.binding.target_root_hash
    w2 := fold64 m.binding.proposal_binding_hash
    w3 := ((m.binding.state_base_rev ^^^ m.mandate_id) ^^^
           ((m.binding.state_base_rev ^^^ m.mandate_id) >>> 32)).toUInt32 }

/-- reversible cavity transition driven by a task-scoped mandate commitment. -/
def mandate_step_transition (m : mandate_record) (dshell : pass_h_carrier)
    (dlight dphase : Int) (dgen : UInt64) : cavity_transition :=
  coupled_cavity_transition (mandate_cavity_carrier m) dshell dlight dphase dgen

/-- theorem m11: every mandate transition inside `unified_cavity` is two-sided reversible,
    preserves `cavity_confined`, and allocates zero exterior history bytes. -/
theorem mandate_cavity_transition
    (m : mandate_record) (dshell : pass_h_carrier)
    (dlight dphase : Int) (dgen : UInt64)
    (s : unified_cavity) (h_conf : cavity_confined s) :
    let tr := mandate_step_transition m dshell dlight dphase dgen
    tr.rev (tr.fwd s) = s ∧
    tr.fwd (tr.rev s) = s ∧
    cavity_confined (tr.fwd s) ∧
    (tr.fwd s).exterior_history_bytes = 0 := by
  let tr := mandate_step_transition m dshell dlight dphase dgen
  have h_fwd_conf : cavity_confined (tr.fwd s) := tr.h_preserves_confinement s h_conf
  exact ⟨tr.h_left_inv s, tr.h_right_inv s, h_fwd_conf, h_fwd_conf.2.2⟩

#print axioms replay_consumed_mandate_refused
#print axioms single_use_consume_terminal
#print axioms approval_bypass_refused
#print axioms target_drift_refused
#print axioms target_drift_exact_error
#print axioms cross_task_reuse_refused
#print axioms proposal_or_rev_drift_refused
#print axioms revoked_or_rejected_refused
#print axioms canonical_sort_perm_invariant
#print axioms domain_merkle_deterministic
#print axioms domain_merkle_empty_refused
#print axioms mandate_cavity_transition

end leanonme.mandate_merkle
