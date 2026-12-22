import GitBolt.Commit

/-!
# Reading a repository (`SPEC.md` §3 and §4)

`Repository.commit` reads a commit with its files and its whole history, and refuses what has to be
refused. Proved: whatever it accepts is well-formed. So the theorem at the end says without further
conditions what it means that two commits have the same digest. What is proved about stamps is in
`Stamp.lean`.
-/

namespace GitBolt

/-- Where there is no digest, the exit code (§8). -/
abbrev Result := Except Nat
def refused : Result α := .error 1
def wrong : Result α := .error 2

inductive Format where
  | sha1
  | sha256
deriving DecidableEq

def Format.idLength : Format → Nat
  | .sha1 => 20
  | .sha256 => 32

/-- The type and the content of each object that is there. -/
structure Repository where
  format : Format
  object : Bytes → Option (String × Bytes)

/-- Whatever is not a file can have at most 64 MiB (§9). -/
def Repository.get (r : Repository) (type : String) (id : Bytes) : Result Bytes :=
  match r.object id with
  | some (t, content) => if t = type && (type = "blob" || content.length ≤ 64 * 2 ^ 20) then .ok content else refused
  | none => refused

def digit? (b : UInt8) : Option Nat :=
  if 0x30 ≤ b && b ≤ 0x39 then some (b.toNat - 0x30) else if 0x61 ≤ b && b ≤ 0x66 then some (b.toNat - 0x57) else none

def fromHex : Bytes → Option Bytes
  | [] => some []
  | a :: b :: rest => do return UInt8.ofNat ((← digit? a) * 16 + (← digit? b)) :: (← fromHex rest)
  | _ => none

def readId (format : Format) (text : Bytes) : Result Bytes :=
  match isId (2 * format.idLength) text, fromHex text with
  | true, some id => .ok id
  | _, _ => refused

/-! ## Directories (§3.2) -/

structure Entry where
  mode : Bytes
  name : Bytes
  id : Bytes

def modeAllowed (mode : Bytes) : Bool :=
  let number := value 8 (mode.map (·.toNat - 0x30))
  !mode.isEmpty && mode.all (fun b => 0x30 ≤ b && b ≤ 0x37)
    && (number = 0o40000 || number = 0o160000 || (0o100000 ≤ number && number ≤ 0o107777) || (0o120000 ≤ number && number ≤ 0o127777))

def nameAllowed (name : Bytes) : Bool :=
  !name.isEmpty && name != ascii "." && name != ascii ".." && !name.contains 0x2F

/-- The entries of a tree, with their modes without zeros in front. -/
def readEntries (idLength : Nat) (content : Bytes) : Option (List Entry) :=
  if _h : content = [] then some [] else
    let mode := content.takeWhile (· != SP)
    let afterMode := (content.dropWhile (· != SP)).drop 1
    let name := afterMode.takeWhile (· != NUL)
    let afterName := (afterMode.dropWhile (· != NUL)).drop 1
    let id := afterName.take idLength
    if modeAllowed mode && nameAllowed name && id.length = idLength then
      (readEntries idLength (afterName.drop idLength)).map (⟨mode.dropWhile (· == 0x30), name, id⟩ :: ·)
    else none
termination_by content.length
decreasing_by
  have h1 := (List.dropWhile_sublist (· != SP) (l := content)).length_le
  have h2 := (List.dropWhile_sublist (· != NUL) (l := (content.dropWhile (· != SP)).drop 1)).length_le
  have h3 := List.length_pos_iff.mpr _h
  simp only [List.length_drop] at *
  omega

def before (a b : Bytes) : Bool := a.map UInt8.toNat < b.map UInt8.toNat

/-- Git's order, in which the name of a directory counts as if it ended in `/`, and no name twice. -/
def inOrder (entries : List Entry) : Bool :=
  let keys := entries.map fun e => if kindOf e.mode = .directory then e.name ++ [0x2F] else e.name
  (keys.zip (keys.drop 1)).all (fun (a, b) => before a b) && (entries.map (·.name)).eraseDups.length = entries.length

/-- What an entry names. `below` reads a directory. -/
def Repository.node (r : Repository) (below : Bytes → Result Entries) (e : Entry) : Result Node :=
  match kindOf e.mode, r.format with
  | .file, _ => do return .file (← r.get "blob" e.id)
  | .directory, _ => do return .directory (← below e.id)
  | .submodule, .sha1 => return .submodule (.sha1 e.id)
  | .submodule, .sha256 => return .submodule (.sha256 e.id)

def Repository.entries (r : Repository) (below : Bytes → Result Entries) : List Entry → Result Entries
  | [] => .ok .nil
  | e :: rest => do return .cons e.mode e.name (← r.node below e) (← r.entries below rest)

/-- `depth` is how many directories can be within one another, with this one. -/
def Repository.directory (r : Repository) : (depth : Nat) → Bytes → Result Entries
  | 0, _ => refused
  | depth + 1, id => do
    match readEntries r.format.idLength (← r.get "tree" id) with
    | some entries => if inOrder entries then r.entries (r.directory depth) entries else refused
    | none => refused

/-! ## Stamps (§4.1) -/

/-- The parts of a record, `t=` and `p=`: IDs and digests. -/
structure Record where
  tree : Bytes × Bytes
  parents : List (Bytes × Bytes)

/-- What the record says about this directory is right, or it says nothing about it. -/
def Record.agreesOnDirectory (record : Record) (id digest : Bytes) : Bool :=
  record.tree.1 != id || record.tree.2 == digest

/-- The same about each of these parents, which are given by their IDs and digests. -/
def Record.agreesOnParents (record : Record) (parents : List (Bytes × Bytes)) : Bool :=
  parents.all fun parent => record.parents.all fun p => p.1 != parent.1 || p.2 == parent.2

def splitAtSP (line : Bytes) : List Bytes :=
  line.foldr (init := [[]]) fun b parts => if b = SP then [] :: parts else match parts with
    | p :: ps => (b :: p) :: ps
    | [] => [[b]]

/-- `<label><ID>:<digest>` -/
def readPart (format : Format) (label : String) (part : Bytes) : Result (Bytes × Bytes) := do
  if !(ascii label).isPrefixOf part then refused else
    let pair := part.drop label.length
    let id ← readId format (pair.take (2 * format.idLength))
    if (pair.drop (2 * format.idLength)).head? != some 0x3A then refused else
      match readText ((pair.drop (2 * format.idLength + 1)).map (fun b => Char.ofNat b.toNat)) with
      | some (digest, 1) => return (id, digest)
      | _ => refused

def readFormat (part : Bytes) : Result Format :=
  if part = ascii "sha1" then .ok .sha1 else if part = ascii "sha256" then .ok .sha256 else refused

/-- `parts` is what stands after `b31`. -/
def readRecord (parts : List Bytes) : Result (Format × Record) := do
  let format ← readFormat (parts.headD [])
  let tree ← readPart format "t=" (parts.getD 1 [])
  let parents ← (parts.drop 2).mapM (readPart format "p=")
  if parents.all (fun p => parents.lookup p.1 == some p.2 && p.1 != tree.1) then return (format, ⟨tree, parents⟩) else refused

/-- The records of a commit, with that of one more field. -/
def addRecord (found : List (Format × Record)) (field : Bytes) : Result (List (Format × Record)) := do
  let line := field.takeWhile (· != LF)
  let name := ascii "bolt-links"
  if line = name || (name ++ [0x09]).isPrefixOf line || (name ++ [0x0D]).isPrefixOf line then refused
  else if !(name ++ [SP]).isPrefixOf line then return found
  else match splitAtSP (line.drop (name.length + 1)) with
    | [] => refused
    | algorithm :: parts =>
      if algorithm = ascii "b31" then
        if field != line then refused else
          let (format, record) ← readRecord parts
          if found.any (·.1 = format) then refused else return (format, record) :: found
      else if algorithm.isEmpty || algorithm.length > 64 || !algorithm.all (fun b => 0x21 ≤ b && b ≤ 0x7E) then refused
      else return found

/-! ## Commits (§3.3) -/

/-- What the bytes of a commit say, and the record in it that counts in this repository. -/
structure Header where
  tree : Bytes
  parents : List Bytes
  fields : List Bytes
  message : Option Bytes
  record : Option Record

def Repository.header (r : Repository) (id : Bytes) : Result Header := do
  match readCommit (2 * r.format.idLength) (← r.get "commit" id) with
  | none => refused
  | some stored =>
    let tree ← readId r.format stored.tree
    let parents ← stored.parents.mapM (readId r.format)
    let records ← stored.fields.foldlM addRecord []
    return ⟨tree, parents, stored.fields, stored.message, records.lookup r.format⟩

def Repository.parents (commit : Bytes → Result Commit) : List Bytes → Result Parents
  | [] => .ok .nil
  | id :: ids => do return .cons (← commit id) (← Repository.parents commit ids)

/-- `length` is that of the longest history that is read. -/
def Repository.commit (H : Hash) (r : Repository) : (length : Nat) → Bytes → Result Commit
  | 0, _ => refused
  | length + 1, id => do
    let header ← r.header id
    let files ← r.directory 4096 header.tree
    if header.record.all (·.agreesOnDirectory header.tree (files.digest H)) then
      let parents ← Repository.parents (r.commit H length) header.parents
      if header.record.all (·.agreesOnParents (header.parents.zip (parents.digests H))) then
        return .mk files parents header.fields header.message
      else wrong
    else wrong

/-! ## What is accepted is well-formed -/

theorem bind_ok {x : Result α} {f : α → Result β} {b : β} : (x >>= f) = .ok b ↔ ∃ a, x = .ok a ∧ f a = .ok b := by
  cases x <;> simp [bind, Except.bind]

theorem not_refused {b : β} : (refused : Result β) ≠ .ok b := by simp [refused]

theorem not_in_takeWhile (b : UInt8) (bytes : Bytes) : b ∉ bytes.takeWhile (· != b) := by
  intro h
  have := List.all_eq_true.mp (List.all_takeWhile (p := (· != b)) (l := bytes)) b h
  simp at this

theorem readEntries_ok (idLength : Nat) (content : Bytes) (es : List Entry) (h : readEntries idLength content = some es) :
    ∀ e ∈ es, SP ∉ e.mode ∧ NUL ∉ e.name ∧ e.id.length = idLength := by
  induction hn : content.length using Nat.strongRecOn generalizing content es with
  | ind n ih =>
    unfold readEntries at h
    split at h
    · simp at h; subst h; simp
    · rename_i hne
      simp only at h
      split at h
      · rename_i hc
        simp only [Option.map_eq_some_iff] at h
        obtain ⟨rest, hrest, rfl⟩ := h
        intro e he
        rcases List.mem_cons.mp he with rfl | he
        · simp only [Bool.and_eq_true, decide_eq_true_eq] at hc
          exact ⟨fun hm => not_in_takeWhile SP _ ((List.dropWhile_sublist _).mem hm), not_in_takeWhile NUL _, hc.2⟩
        · refine ih _ ?_ _ rest hrest rfl e he
          have h1 := (List.dropWhile_sublist (· != SP) (l := content)).length_le
          have h2 := (List.dropWhile_sublist (· != NUL) (l := (content.dropWhile (· != SP)).drop 1)).length_le
          have h3 := List.length_pos_iff.mpr hne
          simp only [List.length_drop] at *
          omega
      · cases h

theorem node_ok (r : Repository) (below : Bytes → Result Entries) (hbelow : ∀ id d, below id = .ok d → d.WellFormed) (e : Entry)
    (he : e.id.length = r.format.idLength) (node : Node) (h : r.node below e = .ok node) : node.kind = kindOf e.mode ∧ node.WellFormed := by
  unfold Repository.node at h
  split at h
  · rename_i hk
    obtain ⟨content, _, h⟩ := bind_ok.mp h
    simp [pure, Except.pure] at h
    subst h
    exact ⟨hk.symm, trivial⟩
  · rename_i hk
    obtain ⟨d, hd, h⟩ := bind_ok.mp h
    simp [pure, Except.pure] at h
    subst h
    exact ⟨hk.symm, hbelow _ _ hd⟩
  all_goals
    rename_i hk hf
    simp [pure, Except.pure] at h
    subst h
    exact ⟨hk.symm, by rw [hf] at he; exact he⟩

theorem entries_ok (r : Repository) (below : Bytes → Result Entries) (hbelow : ∀ id d, below id = .ok d → d.WellFormed) (es : List Entry)
    (hes : ∀ e ∈ es, SP ∉ e.mode ∧ NUL ∉ e.name ∧ e.id.length = r.format.idLength) (d : Entries) (h : r.entries below es = .ok d) :
    d.WellFormed := by
  induction es generalizing d with
  | nil => simp [Repository.entries] at h; subst h; trivial
  | cons e es ih =>
    simp only [Repository.entries, bind_ok] at h
    obtain ⟨node, hnode, others, hothers, h⟩ := h
    simp [pure, Except.pure] at h
    subst h
    obtain ⟨hm, hn, hi⟩ := hes e (by simp)
    obtain ⟨hk, hw⟩ := node_ok r below hbelow e hi node hnode
    exact ⟨hm, hn, hk, hw, ih (fun e he => hes e (by simp [he])) others hothers⟩

theorem directory_ok (r : Repository) (depth : Nat) : ∀ id d, r.directory depth id = .ok d → d.WellFormed := by
  induction depth with
  | zero => intro id d h; exact absurd h not_refused
  | succ depth ih =>
    intro id d h
    simp only [Repository.directory, bind_ok] at h
    obtain ⟨content, _, h⟩ := h
    split at h
    · rename_i es hes
      split at h
      · exact entries_ok r _ ih es (readEntries_ok _ _ es hes) d h
      · exact absurd h not_refused
    · exact absurd h not_refused

theorem parents_ok (commit : Bytes → Result Commit) (hc : ∀ id c, commit id = .ok c → c.WellFormed) (ids : List Bytes) :
    ∀ ps, Repository.parents commit ids = .ok ps → ps.WellFormed := by
  induction ids with
  | nil => intro ps h; simp [Repository.parents] at h; subst h; trivial
  | cons id ids ih =>
    intro ps h
    simp only [Repository.parents, bind_ok] at h
    obtain ⟨c, hcommit, others, hothers, h⟩ := h
    simp [pure, Except.pure] at h
    subst h
    exact ⟨hc _ _ hcommit, ih _ hothers⟩

theorem header_ok (r : Repository) (id : Bytes) (header : Header) (h : r.header id = .ok header) : WellFormedFields header.fields header.message := by
  simp only [Repository.header, bind_ok] at h
  obtain ⟨raw, _, h⟩ := h
  split at h
  · exact absurd h not_refused
  rename_i stored hstored
  simp only [bind_ok] at h
  obtain ⟨tree, _, parents, _, records, _, h⟩ := h
  simp [pure, Except.pure] at h
  subst h
  exact readCommit_wellFormed _ _ _ hstored

/-- What has to be so for a commit to be accepted. -/
theorem commit_parts (H : Hash) (r : Repository) (length : Nat) (id : Bytes) (c : Commit) (h : r.commit H (length + 1) id = .ok c) :
    ∃ header files parents, r.header id = .ok header ∧ r.directory 4096 header.tree = .ok files
      ∧ header.record.all (·.agreesOnDirectory header.tree (files.digest H)) = true
      ∧ Repository.parents (r.commit H length) header.parents = .ok parents
      ∧ header.record.all (·.agreesOnParents (header.parents.zip (parents.digests H))) = true
      ∧ c = .mk files parents header.fields header.message := by
  simp only [Repository.commit, bind_ok] at h
  obtain ⟨header, hheader, files, hfiles, h⟩ := h
  split at h
  · rename_i hdirectory
    simp only [bind_ok] at h
    obtain ⟨parents, hparents, h⟩ := h
    split at h
    · rename_i hagrees
      simp [pure, Except.pure] at h
      exact ⟨header, files, parents, hheader, hfiles, hdirectory, hparents, hagrees, h.symm⟩
    · simp [wrong] at h
  · simp [wrong] at h

/-- **What is accepted is well-formed**, with its files and its history. -/
theorem commit_ok (H : Hash) (r : Repository) (length : Nat) : ∀ id c, r.commit H length id = .ok c → c.WellFormed := by
  induction length with
  | zero => intro id c h; exact absurd h not_refused
  | succ length ih =>
    intro id c h
    obtain ⟨header, files, parents, hheader, hfiles, _, hparents, _, rfl⟩ := commit_parts H r length id c h
    exact ⟨directory_ok r _ _ _ hfiles, parents_ok _ ih _ _ hparents, header_ok r id header hheader⟩

/-- **What it means that two commits have the same digest.** Take any two commits that are not refused,
in one repository or in two. If their digests are the same, then they have the same files, the same
message and the same fields but for those that are left out, and so have their parents, and all
commits before them. Otherwise two different inputs that were hashed for these two commits have the
same hash. Nobody has ever seen two such inputs for BLAKE3. -/
theorem same_digest_same_commit (H : Hash) (r₁ r₂ : Repository) (n₁ n₂ : Nat) (id₁ id₂ : Bytes) (a b : Commit)
    (ha : r₁.commit H n₁ id₁ = .ok a) (hb : r₂.commit H n₂ id₂ = .ok b) (h : a.digest H = b.digest H) :
    a.covered = b.covered ∨ H.Collision (a.hashed H) (b.hashed H) :=
  Commit.same H a b (commit_ok H r₁ n₁ id₁ a ha) (commit_ok H r₂ n₂ id₂ b hb) h

end GitBolt
