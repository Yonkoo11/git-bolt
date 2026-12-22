/-!
# Numbers as digits (for `SPEC.md` §2.2)

A digest is a number with 32 digits in base 256, and its text is one with 52 digits in base 32.
-/

namespace GitBolt

/-- The last `k` digits of `n` in base `b`, the highest first. -/
def digits (b : Nat) : Nat → Nat → List Nat
  | 0, _ => []
  | k + 1, n => digits b k (n / b) ++ [n % b]

/-- The number that has these digits in base `b`. -/
def value (b : Nat) (ds : List Nat) : Nat :=
  ds.foldl (fun n d => n * b + d) 0

theorem value_append (b : Nat) (ds : List Nat) (d : Nat) : value b (ds ++ [d]) = value b ds * b + d := by
  simp [value]

theorem digits_length (b k n : Nat) : (digits b k n).length = k := by
  induction k generalizing n with
  | zero => rfl
  | succ k ih => simp [digits, ih]

theorem digits_lt {b : Nat} (hb : 0 < b) (k n : Nat) : ∀ d ∈ digits b k n, d < b := by
  induction k generalizing n with
  | zero => simp [digits]
  | succ k ih =>
    intro d hd
    rcases List.mem_append.mp hd with h | h
    · exact ih _ d h
    · rw [List.mem_singleton.mp h]; exact Nat.mod_lt _ hb

theorem value_digits {b k n : Nat} (hn : n < b ^ k) : value b (digits b k n) = n := by
  induction k generalizing n with
  | zero => rw [Nat.pow_zero] at hn; simp [digits, value]; omega
  | succ k ih =>
    have : n / b < b ^ k := Nat.div_lt_of_lt_mul (by rw [Nat.pow_succ, Nat.mul_comm] at hn; exact hn)
    rw [digits, value_append, ih this, Nat.mul_comm]
    exact Nat.div_add_mod n b

theorem value_lt {b : Nat} (k : Nat) (ds : List Nat) (hk : ds.length = k) (h : ∀ d ∈ ds, d < b) :
    value b ds < b ^ k := by
  induction k generalizing ds with
  | zero => simp [List.eq_nil_of_length_eq_zero hk, value]
  | succ k ih =>
    rcases List.eq_nil_or_concat ds with rfl | ⟨front, last, rfl⟩
    · simp at hk
    · rw [List.concat_eq_append] at *
      simp at hk
      have hfront := ih front hk (fun d hd => h d (by simp [hd]))
      have hlast := h last (by simp)
      rw [value_append, Nat.pow_succ]
      calc value b front * b + last < value b front * b + b := by omega
        _ = (value b front + 1) * b := by rw [Nat.succ_mul]
        _ ≤ b ^ k * b := Nat.mul_le_mul_right b hfront

theorem digits_value {b : Nat} (k : Nat) (ds : List Nat) (hk : ds.length = k) (h : ∀ d ∈ ds, d < b) :
    digits b k (value b ds) = ds := by
  induction k generalizing ds with
  | zero => simp [List.eq_nil_of_length_eq_zero hk, digits]
  | succ k ih =>
    rcases List.eq_nil_or_concat ds with rfl | ⟨front, last, rfl⟩
    · simp at hk
    · rw [List.concat_eq_append] at *
      simp at hk
      have hlast := h last (by simp)
      have hb : 0 < b := by omega
      rw [digits, value_append]
      have hdiv : (value b front * b + last) / b = value b front := by
        rw [Nat.mul_comm, Nat.mul_add_div hb, Nat.div_eq_of_lt hlast, Nat.add_zero]
      have hmod : (value b front * b + last) % b = last := by
        rw [Nat.mul_comm, Nat.mul_add_mod, Nat.mod_eq_of_lt hlast]
      rw [hdiv, hmod, ih front hk (fun d hd => h d (by simp [hd]))]

end GitBolt
