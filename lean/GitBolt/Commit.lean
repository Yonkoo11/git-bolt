import GitBolt.Directory

/-!
# Commits (`SPEC.md` §3.3)

The first part reads a commit, the second makes the bytes that are hashed, and the third proves:

- **Fields that are left out change nothing**: with and without them, a commit has the same digest.
- **The digest covers everything else**: two commits with the same digest have the same files, the
  same other fields, the same message, and parents of which the same is true, back to the first
  commits, or among what was hashed for them are two different inputs with the same hash.
-/

namespace GitBolt

def commitContext : Bytes := ascii "git-bolt 2026-12-21 commit b31"

def treeSP : Bytes := [0x74, 0x72, 0x65, 0x65, 0x20]
def parentSP : Bytes := [0x70, 0x61, 0x72, 0x65, 0x6E, 0x74, 0x20]

/-! ## Reading -/

/-- What stands before the first `LF LF`, and what stands after it, if there is one. -/
def splitMessage : Bytes → Bytes × Option Bytes
  | [] => ([], none)
  | b :: rest =>
    if b = LF ∧ rest.head? = some LF then ([], some rest.tail)
    else (b :: (splitMessage rest).1, (splitMessage rest).2)

/-- The fields of a header. A line that begins with `SP` goes on with the field before it, so a field
ends at each `LF` without an `SP` after it. -/
def splitFields : Bytes → List Bytes
  | [] => [[]]
  | b :: rest =>
    if b = LF ∧ rest.head? ≠ some SP then [] :: splitFields rest
    else match splitFields rest with
      | field :: fields => (b :: field) :: fields
      | [] => [[b]]

/-- A commit as it is stored: the IDs on its first lines, its other fields and its message. -/
structure Stored where
  tree : Bytes
  parents : List Bytes
  fields : List Bytes
  message : Option Bytes

def isId (length : Nat) (id : Bytes) : Bool :=
  id.length = length && id.all (fun b => (0x30 ≤ b && b ≤ 0x39) || (0x61 ≤ b && b ≤ 0x66))

/-- `none` if the commit is refused. `length` is that of an ID as text, 40 or 64. -/
def readCommit (length : Nat) (raw : Bytes) : Option Stored :=
  let header := (splitMessage raw).1
  let message := (splitMessage raw).2
  match splitFields header with
  | [] => none
  | first :: others =>
    let parents := others.takeWhile (parentSP.isPrefixOf ·)
    let fields := others.dropWhile (parentSP.isPrefixOf ·)
    if treeSP.isPrefixOf first && isId length (first.drop 5) && parents.all (fun p => isId length (p.drop 7))
        && fields.all (fun f => !treeSP.isPrefixOf f && !parentSP.isPrefixOf f) then
      some ⟨first.drop 5, parents.map (·.drop 7), fields, message⟩
    else none

/-! ## What is hashed -/

/-- Step 3: the fields that do not go into the digest. -/
def leftOut (field : Bytes) : Bool :=
  ["mergetag ", "gpgsig ", "bolt-links ", "bolt-tree ", "bolt-parent ", "bolt-gitlink "].any (fun name => (ascii name).isPrefixOf field)
    || (let gpgsig := ascii "gpgsig-"
        let isName (b : UInt8) := (0x61 ≤ b && b ≤ 0x7A) || (0x30 ≤ b && b ≤ 0x39) || b == 0x2D
        gpgsig.isPrefixOf field && isName ((field.drop 7).headD 0) && ((field.drop 7).dropWhile isName).head? == some SP)

/-- `directory` and `parents` are the digests that take the place of the IDs. -/
def canonical (directory : Bytes) (parents : List Bytes) (fields : List Bytes) (message : Option Bytes) : Bytes :=
  let lines := treeSP ++ hex directory ++ [LF]
    ++ (parents.map (fun d => parentSP ++ hex d ++ [LF])).flatten
    ++ ((fields.filter (!leftOut ·)).map (· ++ [LF])).flatten
  match message with
  | some m => lines ++ [LF] ++ m
  | none => lines.dropLast

/-! ## Taking it apart again -/

/-- Within a field, every `LF` has an `SP` after it. -/
def Inner : Bytes → Prop
  | [] => True
  | b :: rest => (b = LF → rest.head? = some SP) ∧ Inner rest

structure FieldOK (field : Bytes) : Prop where
  notSP : field.head? ≠ some SP
  notLF : field.head? ≠ some LF
  inner : Inner field
  notParent : ¬ parentSP <+: field

/-- The fields as `readCommit` finds them (`readCommit_wellFormed`). Only the last can be empty, when
the header ends in `LF` and there is no message. -/
def WellFormedFields : List Bytes → Option Bytes → Prop
  | [], _ => True
  | f :: fs, m => FieldOK f ∧ (f = [] → fs = [] ∧ m = none) ∧ WellFormedFields fs m

/-- What stands after the `tree` line, with each `LF` put in front of the line that it begins. -/
def rest : List Bytes → List Bytes → Option Bytes → Bytes
  | p :: ps, fs, m => LF :: (parentSP ++ (p ++ rest ps fs m))
  | [], f :: fs, m => LF :: (f ++ rest [] fs m)
  | [], [], some m => LF :: LF :: m
  | [], [], none => []

theorem lines_shift (items : List Bytes) :
    LF :: (items.map (· ++ [LF])).flatten = (items.map (LF :: ·)).flatten ++ [LF] := by
  induction items with
  | nil => rfl
  | cons i is ih => simp only [List.map_cons, List.flatten_cons, List.append_assoc, List.cons_append, List.nil_append]; rw [ih]

theorem rest_eq (ps fs : List Bytes) (m : Option Bytes) :
    rest ps fs m = ((ps.map (parentSP ++ ·) ++ fs).map (LF :: ·)).flatten ++ (match m with | some m => LF :: LF :: m | none => []) := by
  induction ps with
  | cons p ps ih => simp [rest, ih]
  | nil =>
    induction fs with
    | cons f fs ih => simp at ih; simp [rest, ih]
    | nil => cases m <;> simp [rest]

theorem canonical_eq (directory : Bytes) (parents fields : List Bytes) (message : Option Bytes) :
    canonical directory parents fields message
      = treeSP ++ (hex directory ++ rest (parents.map hex) (fields.filter (!leftOut ·)) message) := by
  have hlines : treeSP ++ hex directory ++ [LF]
        ++ (parents.map (fun d => parentSP ++ hex d ++ [LF])).flatten
        ++ ((fields.filter (!leftOut ·)).map (· ++ [LF])).flatten
      = treeSP ++ hex directory
        ++ (((parents.map hex).map (parentSP ++ ·) ++ fields.filter (!leftOut ·)).map (LF :: ·)).flatten ++ [LF] := by
    have h := lines_shift ((parents.map hex).map (parentSP ++ ·) ++ fields.filter (!leftOut ·))
    simp only [List.map_append, List.flatten_append, List.map_map, Function.comp_def] at h ⊢
    simp only [List.append_assoc, List.cons_append, List.nil_append] at h ⊢
    rw [h]
  unfold canonical
  rw [rest_eq]
  cases message with
  | none => simp only [hlines, List.dropLast_concat]; simp
  | some m => simp only [hlines]; simp

/-- A field ends before this: at the end, or at an `LF` without an `SP` after it. -/
def Boundary (r : Bytes) : Prop := ∀ b s, r = b :: s → b = LF ∧ s.head? ≠ some SP

theorem rest_boundary (ps fs : List Bytes) (m : Option Bytes) (hf : WellFormedFields fs m) : Boundary (rest ps fs m) := by
  intro b s h
  match ps, fs, m, hf with
  | p :: ps, fs, m, _ => simp [rest] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨rfl, by simp [parentSP]; decide⟩
  | [], [] :: fs, m, hf =>
    obtain ⟨rfl, rfl⟩ := hf.2.1 rfl
    simp [rest] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨rfl, by simp⟩
  | [], (c :: f) :: fs, m, hf => simp [rest] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨rfl, by simpa using hf.1.notSP⟩
  | [], [], some m, _ => simp [rest] at h; obtain ⟨rfl, rfl⟩ := h; exact ⟨rfl, by simp; decide⟩
  | [], [], none, _ => simp [rest] at h

theorem split_field (f g r s : Bytes) (hf : Inner f) (hg : Inner g) (hr : Boundary r) (hs : Boundary s)
    (h : f ++ r = g ++ s) : f = g ∧ r = s := by
  induction f generalizing g with
  | nil =>
    cases g with
    | nil => exact ⟨rfl, h⟩
    | cons b g =>
      obtain ⟨hb, hsp⟩ := hr b (g ++ s) (by simpa using h)
      have := hg.1 hb
      cases g <;> simp_all
  | cons a f ih =>
    cases g with
    | nil =>
      obtain ⟨hb, hsp⟩ := hs a (f ++ r) (by simpa using h.symm)
      have := hf.1 hb
      cases f <;> simp_all
    | cons b g =>
      simp only [List.cons_append, List.cons.injEq] at h
      obtain ⟨hfg, hrs⟩ := ih g hf.2 hg.2 h.2
      exact ⟨by rw [h.1, hfg], hrs⟩

theorem prefix_of_field (w f r x : Bytes) (hw : LF ∉ w) (hr : Boundary r) (h : f ++ r = w ++ x) : w <+: f := by
  induction w generalizing f with
  | nil => exact List.nil_prefix
  | cons b w ih =>
    cases f with
    | nil => exact absurd (hr b (w ++ x) (by simpa using h)).1 (by intro e; exact hw (by simp [e]))
    | cons c f =>
      simp only [List.cons_append, List.cons.injEq] at h
      rw [h.1]
      exact List.cons_prefix_cons.mpr ⟨rfl, ih f (by simp at hw; exact hw.2) h.2⟩

theorem fields_injective (fs gs : List Bytes) (m n : Option Bytes) (hf : WellFormedFields fs m) (hg : WellFormedFields gs n)
    (h : rest [] fs m = rest [] gs n) : fs = gs ∧ m = n := by
  induction fs generalizing gs with
  | nil =>
    match gs, m, n, hg with
    | [], none, none, _ => exact ⟨rfl, rfl⟩
    | [], none, some n, _ => simp [rest] at h
    | [], some m, none, _ => simp [rest] at h
    | [], some m, some n, _ => simp [rest] at h; exact ⟨rfl, by rw [h]⟩
    | g :: gs, none, n, _ => simp [rest] at h
    | [] :: gs, some m, n, hg => obtain ⟨rfl, rfl⟩ := hg.2.1 rfl; simp [rest] at h
    | (c :: g) :: gs, some m, n, hg => simp [rest] at h; exact absurd (by simp [h.1]) hg.1.notLF
  | cons f fs ih =>
    match gs, n, hg with
    | [], none, _ => simp [rest] at h
    | [], some n, _ =>
      cases f with
      | nil => obtain ⟨rfl, rfl⟩ := hf.2.1 rfl; simp [rest] at h
      | cons c f => simp [rest] at h; exact absurd (by simp [h.1]) hf.1.notLF
    | g :: gs, n, hg =>
      simp only [rest, List.cons.injEq, true_and] at h
      obtain ⟨rfl, hr⟩ := split_field f g _ _ hf.1.inner hg.1.inner (rest_boundary [] fs m hf.2.2) (rest_boundary [] gs n hg.2.2) h
      obtain ⟨rfl, rfl⟩ := ih gs hf.2.2 hg.2.2 hr
      exact ⟨rfl, rfl⟩

theorem parent_is_no_field (p : Bytes) (ps fs gs : List Bytes) (m n : Option Bytes) (hg : WellFormedFields gs n) :
    rest (p :: ps) fs m ≠ rest [] gs n := by
  intro h
  match gs, n, hg with
  | [], none, _ => simp [rest] at h
  | [], some n, _ => simp [rest, parentSP] at h; exact absurd h.1 (by decide)
  | g :: gs, n, hg =>
    simp only [rest, List.cons.injEq, true_and] at h
    exact hg.1.notParent (prefix_of_field _ g _ _ (by decide) (rest_boundary [] gs n hg.2.2) h.symm)

theorem rest_injective (ps qs fs gs : List Bytes) (m n : Option Bytes) (hp : ∀ p ∈ ps, p.length = 64) (hq : ∀ q ∈ qs, q.length = 64)
    (hf : WellFormedFields fs m) (hg : WellFormedFields gs n) (h : rest ps fs m = rest qs gs n) : ps = qs ∧ fs = gs ∧ m = n := by
  induction ps generalizing qs with
  | nil =>
    cases qs with
    | nil => exact ⟨rfl, fields_injective fs gs m n hf hg h⟩
    | cons q qs => exact absurd h.symm (parent_is_no_field q qs gs fs n m hf)
  | cons p ps ih =>
    cases qs with
    | nil => exact absurd h (parent_is_no_field p ps fs gs m n hg)
    | cons q qs =>
      simp only [rest, List.cons.injEq, true_and] at h
      obtain ⟨rfl, hr⟩ := split_at_length p q _ _ ((hp p (by simp)).trans (hq q (by simp)).symm) (List.append_cancel_left h)
      obtain ⟨rfl, hrest⟩ := ih qs (fun p hm => hp p (by simp [hm])) (fun q hm => hq q (by simp [hm])) hr
      exact ⟨rfl, hrest⟩

theorem filter_wellFormed (keep : Bytes → Bool) (fs : List Bytes) (m : Option Bytes) (h : WellFormedFields fs m) :
    WellFormedFields (fs.filter keep) m := by
  induction fs with
  | nil => exact h
  | cons f fs ih =>
    by_cases hk : keep f = true
    · rw [List.filter_cons_of_pos hk]
      exact ⟨h.1, fun he => by obtain ⟨rfl, hm⟩ := h.2.1 he; exact ⟨rfl, hm⟩, ih h.2.2⟩
    · rw [List.filter_cons_of_neg hk]
      exact ih h.2.2

/-! ## What was read is well-formed -/

/-- There is no `LF LF` in it. -/
def Single : Bytes → Prop
  | [] => True
  | b :: r => ¬(b = LF ∧ r.head? = some LF) ∧ Single r

theorem splitMessage_head (raw : Bytes) : (splitMessage raw).1 = [] ∨ (splitMessage raw).1.head? = raw.head? := by
  cases raw with
  | nil => exact .inl rfl
  | cons b r => by_cases h : b = LF ∧ r.head? = some LF <;> simp [splitMessage, h]

theorem splitMessage_empty (raw : Bytes) (h : (splitMessage raw).1 = []) (hm : (splitMessage raw).2 ≠ none) : raw.head? = some LF := by
  cases raw with
  | nil => simp [splitMessage] at hm
  | cons b r =>
    by_cases hb : b = LF ∧ r.head? = some LF
    · simp [hb.1]
    · simp [splitMessage, hb] at h

/-- The header ends at the first `LF LF`, so there is none in it, and it does not end in `LF` if there is a message. -/
theorem splitMessage_single (raw : Bytes) :
    Single (splitMessage raw).1 ∧ ((splitMessage raw).2 ≠ none → (splitMessage raw).1.getLast? ≠ some LF) := by
  induction raw with
  | nil => simp [splitMessage, Single]
  | cons b r ih =>
    by_cases h : b = LF ∧ r.head? = some LF
    · simp [splitMessage, h, Single]
    · have he : splitMessage (b :: r) = (b :: (splitMessage r).1, (splitMessage r).2) := by simp [splitMessage, h]
      rw [he]
      refine ⟨⟨?_, ih.1⟩, fun hm => ?_⟩
      · rintro ⟨hb, hl⟩
        rcases splitMessage_head r with h0 | h0
        · rw [h0] at hl; simp at hl
        · exact h ⟨hb, by rw [← h0, hl]⟩
      · cases hs : (splitMessage r).1 with
        | nil =>
          have := splitMessage_empty r hs hm
          simp only [List.getLast?_singleton]
          intro e; exact h ⟨by simpa using e, this⟩
        | cons c t =>
          have := ih.2 hm
          rw [hs] at this
          simpa [List.getLast?_cons_cons] using this

/-- `WellFormedFields` without what is said about `parent`, which the reader checks on its own. -/
def Divided : List Bytes → Option Bytes → Prop
  | [], _ => True
  | f :: fs, m => (f.head? ≠ some SP ∧ f.head? ≠ some LF ∧ Inner f) ∧ (f = [] → fs = [] ∧ m = none) ∧ Divided fs m

theorem splitFields_divided (h : Bytes) (m : Option Bytes) (hs : Single h) (hl : m ≠ none → h.getLast? ≠ some LF) :
    ∃ first others, splitFields h = first :: others ∧ Inner first ∧ Divided others m
      ∧ (first = [] → others = [] ∧ h = [] ∨ h.head? = some LF) ∧ (first = [] ∨ first.head? = h.head?) := by
  induction h with
  | nil => exact ⟨[], [], rfl, trivial, trivial, by simp, .inl rfl⟩
  | cons b r ih =>
    obtain ⟨first, others, he, hi, hd, h0, hh⟩ := ih hs.2 (by
      intro hm
      have := hl hm
      cases r with
      | nil => simp
      | cons c t => simpa [List.getLast?_cons_cons] using this)
    by_cases hb : b = LF ∧ r.head? ≠ some SP
    · refine ⟨[], first :: others, by simp [splitFields, hb, he], trivial, ⟨⟨?_, ?_, hi⟩, ?_, hd⟩, by simp [hb.1], .inl rfl⟩
      · rcases hh with rfl | hh
        · simp
        · rw [hh]; exact hb.2
      · rcases hh with rfl | hh
        · simp
        · rw [hh]; intro e; exact hs.1 ⟨hb.1, e⟩
      · intro hf
        rcases h0 hf with ⟨ho, hr⟩ | hr
        · refine ⟨ho, ?_⟩
          by_cases hm : m = none
          · exact hm
          · exact absurd (by simp [hr, hb.1]) (hl hm)
        · exact absurd ⟨hb.1, hr⟩ hs.1
    · refine ⟨b :: first, others, by simp [splitFields, hb, he], ⟨?_, hi⟩, hd, by simp, .inr rfl⟩
      intro hLF
      have hr : r.head? = some SP := by
        by_cases hr : r.head? = some SP
        · exact hr
        · exact absurd ⟨hLF, hr⟩ hb
      rcases hh with hf | hh
      · rcases h0 hf with ⟨_, hr'⟩ | hr'
        · rw [hr'] at hr; simp at hr
        · rw [hr'] at hr; exact absurd hr (by decide)
      · rw [hh, hr]

theorem divided_dropWhile (p : Bytes → Bool) (fs : List Bytes) (m : Option Bytes) (h : Divided fs m) : Divided (fs.dropWhile p) m := by
  induction fs with
  | nil => exact h
  | cons f fs ih =>
    by_cases hp : p f = true
    · rw [List.dropWhile_cons_of_pos hp]; exact ih h.2.2
    · rw [List.dropWhile_cons_of_neg hp]; exact h

theorem wellFormed_of_divided (fs : List Bytes) (m : Option Bytes) (h : Divided fs m) (hp : ∀ f ∈ fs, ¬ parentSP <+: f) : WellFormedFields fs m := by
  induction fs with
  | nil => trivial
  | cons f fs ih =>
    exact ⟨⟨h.1.1, h.1.2.1, h.1.2.2, hp f (by simp)⟩, h.2.1, ih h.2.2 (fun g hg => hp g (by simp [hg]))⟩

/-- Whatever is not refused has fields that can be told apart. -/
theorem readCommit_wellFormed (length : Nat) (raw : Bytes) (c : Stored) (h : readCommit length raw = some c) :
    WellFormedFields c.fields c.message := by
  obtain ⟨hs, hl⟩ := splitMessage_single raw
  obtain ⟨first, others, he, _, hd, _, _⟩ := splitFields_divided _ (splitMessage raw).2 hs hl
  simp only [readCommit, he] at h
  split at h
  · rename_i hc
    simp only [Bool.and_eq_true, List.all_eq_true] at hc
    obtain ⟨_, hall⟩ := hc
    cases h
    refine wellFormed_of_divided _ _ (divided_dropWhile _ _ _ hd) (fun f hf hp => ?_)
    have := hall f hf
    simp only [Bool.not_eq_true'] at this
    exact absurd (List.isPrefixOf_iff_prefix.mpr hp) (by simp [this.2])
  · cases h

/-! ## The digest of a commit with its whole history -/

mutual
inductive Commit where
  | mk (files : Entries) (parents : Parents) (fields : List Bytes) (message : Option Bytes)
inductive Parents where
  | nil
  | cons (first : Commit) (others : Parents)
end

mutual
def Commit.digest (H : Hash) : Commit → Bytes
  | .mk files parents fields message => H.apply commitContext (canonical (files.digest H) (parents.digests H) fields message)
def Parents.digests (H : Hash) : Parents → List Bytes
  | .nil => []
  | .cons first others => first.digest H :: others.digests H
end

mutual
/-- All that is hashed for the digest of a commit: for itself, for its files and for its history. -/
def Commit.hashed (H : Hash) : Commit → Inputs
  | .mk files parents fields message =>
    (commitContext, canonical (files.digest H) (parents.digests H) fields message) :: ((Node.directory files).hashed H ++ parents.hashed H)
def Parents.hashed (H : Hash) : Parents → Inputs
  | .nil => []
  | .cons first others => first.hashed H ++ others.hashed H
end

mutual
/-- The commit without the fields that are left out, and so all commits before it. -/
def Commit.covered : Commit → Commit
  | .mk files parents fields message => .mk files parents.covered (fields.filter (!leftOut ·)) message
def Parents.covered : Parents → Parents
  | .nil => .nil
  | .cons first others => .cons first.covered others.covered
end

mutual
def Commit.WellFormed : Commit → Prop
  | .mk files parents fields message => files.WellFormed ∧ parents.WellFormed ∧ WellFormedFields fields message
def Parents.WellFormed : Parents → Prop
  | .nil => True
  | .cons first others => first.WellFormed ∧ others.WellFormed
end

theorem Commit.digest_length (H : Hash) (c : Commit) : (c.digest H).length = 32 := by
  cases c; simp only [Commit.digest]; exact H.length _ _

theorem Parents.hex_length (H : Hash) : (ps : Parents) → ∀ d ∈ (ps.digests H).map hex, d.length = 64
  | .nil => by simp [Parents.digests]
  | .cons first others => by
    intro d hd
    simp only [Parents.digests, List.map_cons, List.mem_cons] at hd
    rcases hd with rfl | hd
    · rw [GitBolt.hex_length, Commit.digest_length]
    · exact Parents.hex_length H others d hd

theorem map_hex_injective (xs ys : List Bytes) (h : xs.map hex = ys.map hex) : xs = ys := by
  induction xs generalizing ys with
  | nil => cases ys <;> simp_all
  | cons x xs ih =>
    cases ys with
    | nil => simp at h
    | cons y ys => simp only [List.map_cons, List.cons.injEq] at h; rw [hex_injective x y h.1, ih ys h.2]

theorem canonical_filter (d : Bytes) (ps fs : List Bytes) (m : Option Bytes) :
    canonical d ps (fs.filter (!leftOut ·)) m = canonical d ps fs m := by
  simp only [canonical, List.filter_filter, Bool.and_self]

mutual
/-- **Fields that are left out change nothing**, in this commit and in all before it. -/
theorem Commit.left_out_changes_nothing (H : Hash) : (c : Commit) → c.covered.digest H = c.digest H
  | .mk files parents fields message => by
    simp only [Commit.covered, Commit.digest, Parents.left_out_changes_nothing H parents, canonical_filter]
theorem Parents.left_out_changes_nothing (H : Hash) : (ps : Parents) → ps.covered.digests H = ps.digests H
  | .nil => rfl
  | .cons first others => by
    simp only [Parents.covered, Parents.digests, Commit.left_out_changes_nothing H first, Parents.left_out_changes_nothing H others]
end

mutual
theorem Commit.same (H : Hash) : (a b : Commit) → a.WellFormed → b.WellFormed → a.digest H = b.digest H →
    a.covered = b.covered ∨ H.Collision (a.hashed H) (b.hashed H)
  | .mk fa pa sa ma, .mk fb pb sb mb, ha, hb, h => by
    simp only [Commit.WellFormed] at ha hb
    simp only [Commit.digest] at h
    rcases H.same (a := (Commit.mk fa pa sa ma).hashed H) (b := (Commit.mk fb pb sb mb).hashed H) (by simp [Commit.hashed]) (by simp [Commit.hashed]) h with he | hc
    · rw [canonical_eq, canonical_eq] at he
      obtain ⟨hd, hr⟩ := split_at_length _ _ _ _ (by rw [GitBolt.hex_length, GitBolt.hex_length]; simp [Entries.digest, H.length]) (List.append_cancel_left he)
      obtain ⟨hp, hf, hm⟩ := rest_injective _ _ _ _ _ _ (Parents.hex_length H pa) (Parents.hex_length H pb)
        (filter_wellFormed _ _ _ ha.2.2) (filter_wellFormed _ _ _ hb.2.2) hr
      rcases directory_covers_everything H fa fb ha.1 hb.1 (hex_injective _ _ hd) with rfl | hc
      · rcases Parents.same H pa pb ha.2.1 hb.2.1 (map_hex_injective _ _ hp) with hp | hc
        · exact .inl (by simp only [Commit.covered, hp, hf, hm])
        · exact .inr (hc.within (by simp [Commit.hashed]) (by simp [Commit.hashed]))
      · exact .inr (hc.within (by simp [Commit.hashed]) (by simp [Commit.hashed]))
    · exact .inr hc
theorem Parents.same (H : Hash) : (a b : Parents) → a.WellFormed → b.WellFormed → a.digests H = b.digests H →
    a.covered = b.covered ∨ H.Collision (a.hashed H) (b.hashed H)
  | .nil, .nil, _, _, _ => .inl rfl
  | .nil, .cons _ _, _, _, h => by simp [Parents.digests] at h
  | .cons _ _, .nil, _, _, h => by simp [Parents.digests] at h
  | .cons a as, .cons b bs, ha, hb, h => by
    simp only [Parents.WellFormed] at ha hb
    simp only [Parents.digests, List.cons.injEq] at h
    rcases Commit.same H a b ha.1 hb.1 h.1 with h1 | hc
    · rcases Parents.same H as bs ha.2 hb.2 h.2 with h2 | hc
      · exact .inl (by simp only [Parents.covered, h1, h2])
      · exact .inr (hc.within (by simp [Parents.hashed]) (by simp [Parents.hashed]))
    · exact .inr (hc.within (by simp [Parents.hashed]) (by simp [Parents.hashed]))
end

/-- **What the digest of a commit covers** (§3.3 and §3.4): if two commits differ in nothing but the fields that are
left out, they have the same digest. And if they have the same digest, then they differ in nothing else, or two
different inputs that were hashed for them have the same hash. -/
theorem digest_covers_exactly (H : Hash) (a b : Commit) (ha : a.WellFormed) (hb : b.WellFormed) :
    (a.covered = b.covered → a.digest H = b.digest H)
      ∧ (a.digest H = b.digest H → a.covered = b.covered ∨ H.Collision (a.hashed H) (b.hashed H)) :=
  ⟨fun h => by rw [← Commit.left_out_changes_nothing H a, h, Commit.left_out_changes_nothing H b], Commit.same H a b ha hb⟩

end GitBolt
