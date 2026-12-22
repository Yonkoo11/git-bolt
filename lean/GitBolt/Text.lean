import GitBolt.Digits

/-!
# A digest as text (`SPEC.md` §2.2)

52 characters with five bits each hold the 256 bits of a digest and a version number of four bits.
Proved: reading gives back what was written, and nothing else can be read as the same digest and
version. So there is exactly one text for each of them.
-/

namespace GitBolt

abbrev Bytes := List UInt8

def alphabet : List Char := "0123456789abcdefghjkmnpqrstvwxyz".toList

def symbol (i : Nat) : Char := alphabet.getD i '?'

def symbolIndex (c : Char) : Option Nat := (List.range 32).find? (fun i => symbol i == c)

/-- The digest and the version as one number: the digest in front, then four bits. -/
def packed (digest : Bytes) (version : Nat) : Nat :=
  value 256 (digest.map UInt8.toNat) * 16 + version

def writeText (digest : Bytes) (version : Nat) : List Char :=
  (digits 32 52 (packed digest version)).map symbol

/-- `none` if this is not the text of any digest. -/
def readText (text : List Char) : Option (Bytes × Nat) := do
  let indices ← text.mapM symbolIndex
  guard (indices.length = 52)
  let n := value 32 indices
  return ((digits 256 32 (n / 16)).map UInt8.ofNat, n % 16)

theorem symbolIndex_symbol : ∀ i < 32, symbolIndex (symbol i) = some i := by decide

theorem symbol_of_index {c : Char} {i : Nat} (h : symbolIndex c = some i) : symbol i = c ∧ i < 32 :=
  ⟨by simpa using List.find?_some h, List.mem_range.mp (List.mem_of_find?_eq_some h)⟩

theorem mapM_symbolIndex (is : List Nat) (h : ∀ i ∈ is, i < 32) : (is.map symbol).mapM symbolIndex = some is := by
  induction is with
  | nil => rfl
  | cons i is ih =>
    simp [symbolIndex_symbol i (h i (by simp)), ih (fun j hj => h j (by simp [hj]))]

theorem of_mapM_symbolIndex (text : List Char) (is : List Nat) (h : text.mapM symbolIndex = some is) :
    text = is.map symbol ∧ ∀ i ∈ is, i < 32 := by
  induction text generalizing is with
  | nil => simp at h; subst h; simp
  | cons c text ih =>
    simp only [List.mapM_cons, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
    obtain ⟨i, hi, is', his, heq⟩ := h
    simp at heq; subst heq
    obtain ⟨hc, hlt⟩ := symbol_of_index hi
    obtain ⟨htext, hall⟩ := ih is' his
    exact ⟨by simp [hc, ← htext], by simpa using ⟨hlt, hall⟩⟩

theorem bytes_of_toNat (digest : Bytes) : digest.map (UInt8.ofNat ∘ UInt8.toNat) = digest := by
  simp [Function.comp_def]

theorem toNat_of_bytes (ds : List Nat) (h : ∀ d ∈ ds, d < 256) : (ds.map UInt8.ofNat).map UInt8.toNat = ds := by
  induction ds with
  | nil => rfl
  | cons d ds ih =>
    simp only [List.map_cons, ih (fun x hx => h x (by simp [hx]))]
    have : d < 256 := h d (by simp)
    rw [UInt8.toNat_ofNat_of_lt' (by simpa using this)]

theorem bytes_lt (digest : Bytes) : ∀ d ∈ digest.map UInt8.toNat, d < 256 := by
  intro d hd
  obtain ⟨b, _, rfl⟩ := List.mem_map.mp hd
  exact UInt8.toNat_lt b

/-- What was written is read as what it was. -/
theorem read_write (digest : Bytes) (version : Nat) (hd : digest.length = 32) (hv : version < 16) :
    readText (writeText digest version) = some (digest, version) := by
  have hlt : packed digest version < 32 ^ 52 := by
    have := value_lt 32 (digest.map UInt8.toNat) (by simpa using hd) (bytes_lt digest)
    unfold packed
    have h256 : (256 : Nat) ^ 32 * 16 = 32 ^ 52 := by decide
    omega
  have hdiv : packed digest version / 16 = value 256 (digest.map UInt8.toNat) := by unfold packed; omega
  have hmod : packed digest version % 16 = version := by unfold packed; omega
  simp [readText, writeText, mapM_symbolIndex _ (digits_lt (by decide) 52 _), digits_length, value_digits hlt, hdiv, hmod,
    digits_value 32 _ (by simpa using hd) (bytes_lt digest), bytes_of_toNat, guard]

/-- What can be read is what would have been written. -/
theorem write_read (text : List Char) (digest : Bytes) (version : Nat) (h : readText text = some (digest, version)) :
    text = writeText digest version ∧ digest.length = 32 ∧ version < 16 := by
  simp only [readText, Option.bind_eq_bind, Option.bind_eq_some_iff] at h
  obtain ⟨is, his, _, hlen, heq⟩ := h
  have hlen : is.length = 52 := by simpa [guard] using hlen
  obtain ⟨htext, hlt⟩ := of_mapM_symbolIndex text is his
  simp at heq
  obtain ⟨rfl, rfl⟩ := heq
  have hn : value 32 is / 16 < 256 ^ 32 := by
    have := value_lt 52 is hlen hlt
    have h256 : (32 : Nat) ^ 52 = 256 ^ 32 * 16 := by decide
    omega
  refine ⟨?_, by simp [digits_length], Nat.mod_lt _ (by decide)⟩
  have hvalue : packed ((digits 256 32 (value 32 is / 16)).map UInt8.ofNat) (value 32 is % 16) = value 32 is := by
    unfold packed
    have := toNat_of_bytes _ (digits_lt (b := 256) (by decide) 32 (value 32 is / 16))
    simp only [List.map_map] at this ⊢
    rw [this, value_digits hn]
    omega
  rw [writeText, hvalue, digits_value 52 is hlen hlt, htext]

end GitBolt
