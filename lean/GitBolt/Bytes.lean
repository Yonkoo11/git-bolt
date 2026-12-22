import GitBolt.Text

/-!
# Byte strings, and how they come apart again

The proofs about directories and commits take two equal byte strings and show that they were put
together from the same parts. Parts end where a length is known, or at a byte that cannot be in them.
-/

namespace GitBolt

abbrev SP : UInt8 := 0x20
abbrev LF : UInt8 := 0x0A
abbrev NUL : UInt8 := 0x00

def ascii (s : String) : Bytes := s.toList.map (fun c => UInt8.ofNat c.toNat)

/-- The byte ends the part before it: it is not in there. -/
theorem split_at_byte {b : UInt8} (x y : Bytes) (r s : Bytes) (hx : b ∉ x) (hy : b ∉ y)
    (h : x ++ b :: r = y ++ b :: s) : x = y ∧ r = s := by
  induction x generalizing y with
  | nil =>
    cases y with
    | nil => simpa using h
    | cons c y => simp at h; exact absurd h.1 (by intro e; exact hy (by simp [e]))
  | cons c x ih =>
    cases y with
    | nil => simp at h; exact absurd h.1 (by intro e; exact hx (by simp [e]))
    | cons d y =>
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨hxy, hrs⟩ := ih y (by simp at hx; exact hx.2) (by simp at hy; exact hy.2) h.2
      exact ⟨by rw [h.1, hxy], hrs⟩

/-- Parts of the same length. -/
theorem split_at_length (x y r s : Bytes) (hl : x.length = y.length) (h : x ++ r = y ++ s) : x = y ∧ r = s :=
  List.append_inj h hl

/-! ## Digests in hexadecimal -/

def hexDigit (n : Nat) : UInt8 := UInt8.ofNat (if n < 10 then 0x30 + n else 0x57 + n)

theorem hexDigit_injective : ∀ a < 16, ∀ b < 16, hexDigit a = hexDigit b → a = b := by decide

def hex : Bytes → Bytes
  | [] => []
  | b :: rest => hexDigit (b.toNat / 16) :: hexDigit (b.toNat % 16) :: hex rest

theorem hex_length (bytes : Bytes) : (hex bytes).length = 2 * bytes.length := by
  induction bytes with
  | nil => rfl
  | cons b rest ih => simp [hex, ih]; omega

theorem hex_injective (x y : Bytes) (h : hex x = hex y) : x = y := by
  induction x generalizing y with
  | nil => cases y with
    | nil => rfl
    | cons b y => simp [hex] at h
  | cons a x ih => cases y with
    | nil => simp [hex] at h
    | cons b y =>
      simp only [hex, List.cons.injEq] at h
      obtain ⟨h1, h2, h3⟩ := h
      have ha := UInt8.toNat_lt a
      have hb := UInt8.toNat_lt b
      have hdiv := hexDigit_injective _ (by omega) _ (by omega) h1
      have hmod := hexDigit_injective _ (by omega) _ (by omega) h2
      rw [ih y h3, show a = b from UInt8.toNat_inj.mp (by omega)]

/-! ## The hash function -/

/-- BLAKE3 in its `derive_key` mode, or any other function of a context and data with 32 bytes of
output. Nothing else is assumed about it. -/
structure Hash where
  apply : Bytes → Bytes → Bytes
  length : ∀ context data, (apply context data).length = 32

/-- What is hashed for something: the context and the input of each call of the hash function. -/
abbrev Inputs := List (Bytes × Bytes)

/-- Two different inputs with the same hash in the same context, one of them among `a`, the other among `b`.

It is essential that they are among these. *Some* two inputs with the same hash exist for every function with 32
bytes of output, since there are more inputs than outputs. A theorem that ends in "or there are two such inputs"
would be true of every format. This one names a few inputs that were hashed for the two things that are
compared, so whoever has these two things has the collision in hand. -/
def Hash.Collision (H : Hash) (a b : Inputs) : Prop :=
  ∃ context x y, (context, x) ∈ a ∧ (context, y) ∈ b ∧ x ≠ y ∧ H.apply context x = H.apply context y

theorem Hash.same (H : Hash) {context x y : Bytes} {a b : Inputs} (ha : (context, x) ∈ a) (hb : (context, y) ∈ b)
    (h : H.apply context x = H.apply context y) : x = y ∨ H.Collision a b := by
  by_cases hxy : x = y
  · exact .inl hxy
  · exact .inr ⟨context, x, y, ha, hb, hxy, h⟩

theorem Hash.Collision.within {H : Hash} {a b a' b' : Inputs} (h : H.Collision a b) (ha : a ⊆ a') (hb : b ⊆ b') : H.Collision a' b' := by
  obtain ⟨context, x, y, hx, hy, h⟩ := h
  exact ⟨context, x, y, ha hx, hb hy, h⟩

end GitBolt
