import GitBolt.Bytes

/-!
# Directories (`SPEC.md` §3.1 and §3.2)

Proved: two directories with the same digest have the same entries, with the same modes, names, files
and submodules all the way down, or among what was hashed for them are two different inputs with the
same hash.
-/

namespace GitBolt

/-- What the digest covers of a submodule: the ID of its commit. -/
inductive Submodule where
  | sha1 (id : Bytes)
  | sha256 (id : Bytes)

mutual
/-- What an entry names. The content of a file is that of a symbolic link too. -/
inductive Node where
  | file (content : Bytes)
  | directory (entries : Entries)
  | submodule (s : Submodule)
/-- The entries of a directory, in their order: a mode without zeros in front, a name, and what it names. -/
inductive Entries where
  | nil
  | cons (mode name : Bytes) (node : Node) (rest : Entries)
end

def Submodule.target : Submodule → Bytes
  | .sha1 id => 0x01 :: id
  | .sha256 id => 0x03 :: id

section
variable (H : Hash)

def fileContext : Bytes := ascii "git-bolt 2026-11-28 file"
def directoryContext : Bytes := ascii "git-bolt 2026-11-28 directory"

mutual
def Node.target : Node → Bytes
  | .file content => H.apply fileContext content
  | .directory entries => H.apply directoryContext entries.encode
  | .submodule s => s.target
def Entries.encode : Entries → Bytes
  | .nil => []
  | .cons mode name node rest => mode ++ [SP] ++ name ++ [NUL] ++ node.target ++ rest.encode
end

mutual
/-- All that is hashed for the target of an entry. -/
def Node.hashed : Node → Inputs
  | .file content => [(fileContext, content)]
  | .directory entries => (directoryContext, entries.encode H) :: entries.hashed
  | .submodule _ => []
/-- All that is hashed for the targets of these entries. -/
def Entries.hashed : Entries → Inputs
  | .nil => []
  | .cons _ _ node rest => node.hashed ++ rest.hashed
end

end

def Entries.digest (H : Hash) (entries : Entries) : Bytes := H.apply directoryContext (entries.encode H)

def Submodule.WellFormed : Submodule → Prop
  | .sha1 id => id.length = 20
  | .sha256 id => id.length = 32

inductive Kind where
  | file
  | directory
  | submodule
deriving DecidableEq

def kindOf (mode : Bytes) : Kind :=
  if mode = ascii "40000" then .directory else if mode = ascii "160000" then .submodule else .file

def Node.kind : Node → Kind
  | .file _ => .file
  | .directory _ => .directory
  | .submodule _ => .submodule

mutual
def Node.WellFormed : Node → Prop
  | .file _ => True
  | .directory entries => entries.WellFormed
  | .submodule s => s.WellFormed
/-- What §3.2 asks for, as far as it matters here. That names are in order and there only once keeps
Git and `git-bolt` from reading a tree differently; the digest covers any order. -/
def Entries.WellFormed : Entries → Prop
  | .nil => True
  | .cons mode name node rest => SP ∉ mode ∧ NUL ∉ name ∧ node.kind = kindOf mode ∧ node.WellFormed ∧ rest.WellFormed
end

theorem Submodule.same (a b : Submodule) (r s : Bytes) (ha : a.WellFormed) (hb : b.WellFormed)
    (h : a.target ++ r = b.target ++ s) : a = b ∧ r = s := by
  cases a <;> cases b <;> simp only [Submodule.target, List.cons_append, List.cons.injEq] at h <;>
    first
    | exact absurd h.1 (by decide)
    | (obtain ⟨hd, hr⟩ := split_at_length _ _ _ _ (ha.trans hb.symm) h.2
       exact ⟨by rw [hd], hr⟩)

mutual
theorem Node.same (H : Hash) : (a b : Node) → (r s : Bytes) → a.kind = b.kind → a.WellFormed → b.WellFormed →
    a.target H ++ r = b.target H ++ s → (a = b ∧ r = s) ∨ H.Collision (a.hashed H) (b.hashed H)
  | .file x, .file y, r, s, _, _, _, h => by
    simp only [Node.target] at h
    obtain ⟨hd, hr⟩ := split_at_length _ _ _ _ ((H.length _ _).trans (H.length _ _).symm) h
    rcases H.same (a := (Node.file x).hashed H) (b := (Node.file y).hashed H) (by simp [Node.hashed]) (by simp [Node.hashed]) hd with rfl | hc
    · exact .inl ⟨rfl, hr⟩
    · exact .inr hc
  | .directory x, .directory y, r, s, _, ha, hb, h => by
    simp only [Node.target] at h
    simp only [Node.WellFormed] at ha hb
    obtain ⟨hd, hr⟩ := split_at_length _ _ _ _ ((H.length _ _).trans (H.length _ _).symm) h
    rcases H.same (a := (Node.directory x).hashed H) (b := (Node.directory y).hashed H) (by simp [Node.hashed]) (by simp [Node.hashed]) hd with he | hc
    · rcases Entries.same H x y ha hb he with rfl | hc
      · exact .inl ⟨rfl, hr⟩
      · exact .inr (hc.within (by simp [Node.hashed]) (by simp [Node.hashed]))
    · exact .inr hc
  | .submodule x, .submodule y, r, s, _, ha, hb, h => by
    simp only [Node.WellFormed] at ha hb
    obtain ⟨rfl, hr⟩ := Submodule.same x y r s ha hb h
    exact .inl ⟨rfl, hr⟩
theorem Entries.same (H : Hash) : (a b : Entries) → a.WellFormed → b.WellFormed → a.encode H = b.encode H →
    a = b ∨ H.Collision (a.hashed H) (b.hashed H)
  | .nil, .nil, _, _, _ => .inl rfl
  | .nil, .cons _ _ _ _, _, _, h => by simp [Entries.encode] at h
  | .cons _ _ _ _, .nil, _, _, h => by simp [Entries.encode] at h
  | .cons m n x rest, .cons m' n' x' rest', ha, hb, h => by
    simp only [Entries.WellFormed] at ha hb
    obtain ⟨hm, hn, hk, hx, hrest⟩ := ha
    obtain ⟨hm', hn', hk', hx', hrest'⟩ := hb
    simp only [Entries.encode, List.append_assoc, List.cons_append] at h
    obtain ⟨rfl, h1⟩ := split_at_byte _ _ _ _ hm hm' h
    obtain ⟨rfl, h2⟩ := split_at_byte _ _ _ _ hn hn' h1
    rcases Node.same H x x' _ _ (hk.trans hk'.symm) hx hx' h2 with ⟨rfl, h3⟩ | hc
    · rcases Entries.same H rest rest' hrest hrest' h3 with rfl | hc
      · exact .inl rfl
      · exact .inr (hc.within (by simp [Entries.hashed]) (by simp [Entries.hashed]))
    · exact .inr (hc.within (by simp [Entries.hashed]) (by simp [Entries.hashed]))
end

/-- **The digest of a directory covers everything in it.** -/
theorem directory_covers_everything (H : Hash) (a b : Entries) (ha : a.WellFormed) (hb : b.WellFormed)
    (h : a.digest H = b.digest H) : a = b ∨ H.Collision ((Node.directory a).hashed H) ((Node.directory b).hashed H) := by
  rcases Node.same H (.directory a) (.directory b) [] [] rfl (by simpa [Node.WellFormed]) (by simpa [Node.WellFormed]) (by simpa [Node.target]) with ⟨he, _⟩ | hc
  · exact .inl (by simpa using he)
  · exact .inr hc

end GitBolt
