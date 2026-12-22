/- The delivery journal sits downstream of a committed decision.
   verified means the bound verifier accepted for the stored statement.
   This finite model concerns state transitions, not cryptographic security. -/
namespace Pricklypair.Delivery

inductive State where
  | waiting | confirmed | expired | cancelled
  deriving DecidableEq

def step (s : State) (fresh cancel verified : Bool) : State :=
  match s with
  | .waiting =>
    if !fresh then .expired else if cancel then .cancelled
    else if verified then .confirmed else .waiting
  | stop => stop

theorem confirmation_requires_reply : ∀ f c v,
    step .waiting f c v = .confirmed ↔ f = true ∧ c = false ∧ v = true := by
  decide

theorem terminal : ∀ s f c v,
    s ≠ .waiting → step s f c v = s := by
  intro s f c v h; cases s <;> simp_all [step]

def record {α : Type} (decision : α) (s : State) (f c v : Bool) :=
  (decision, step s f c v)

theorem authority_unchanged {α : Type} (d : α) (s : State) (f c v : Bool) :
    (record d s f c v).1 = d := rfl

theorem bound_bytes : 32 + 16 = 48 ∧ 32 + 64 + 48 + 96 = 240 := by decide

end Pricklypair.Delivery
