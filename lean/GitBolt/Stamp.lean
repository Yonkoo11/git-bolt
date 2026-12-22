import GitBolt.Repository

/-!
# Stamps (`SPEC.md` §4)

A stamp says something about a directory and about commits, which it names by their IDs. Some tools that
rewrite commits copy it to commits that it was not made for. Proved, for a whole repository:

- Exit code 2 is only given if a stamp says something false. So whoever copies a stamp that is right
  causes no false alarm.
- A stamp that was made for its commit is only accepted if all of it is right. It is then *complete*.
- What a complete stamp says is right wherever it is copied to.
-/

namespace GitBolt

/-- It says something false: there is a directory or a commit with an ID that it names, and it gives
another digest for this ID than the one that is computed. -/
def Record.FalseIn (H : Hash) (r : Repository) (record : Record) : Prop :=
  (∃ depth files, r.directory depth record.tree.1 = .ok files ∧ record.tree.2 ≠ files.digest H)
    ∨ ∃ p ∈ record.parents, ∃ length c, r.commit H length p.1 = .ok c ∧ p.2 ≠ c.digest H

/-- It is for the commit with this directory and these parents: it names exactly these, in order. -/
def Record.IsFor (record : Record) (header : Header) : Prop :=
  record.tree.1 = header.tree ∧ record.parents.map (·.1) = header.parents

/-! ## Only a stamp that says something false gives exit code 2 -/

/-- The only error is exit code 1. -/
def OnlyRefuses (x : Result α) : Prop := ∀ code, x = .error code → code = 1

theorem refuses_refused : OnlyRefuses (refused : Result α) := by simp [OnlyRefuses, refused]

theorem refuses_ok (a : α) : OnlyRefuses (.ok a) := by simp [OnlyRefuses]

theorem refuses_bind {x : Result α} {f : α → Result β} (hx : OnlyRefuses x) (hf : ∀ a, OnlyRefuses (f a)) : OnlyRefuses (x >>= f) := by
  intro code h
  cases x with
  | error c => simp [bind, Except.bind] at h; exact hx code (by rw [h])
  | ok a => exact hf a code h

theorem refuses_mapM (f : α → Result β) (hf : ∀ a, OnlyRefuses (f a)) (as : List α) : OnlyRefuses (as.mapM f) := by
  induction as with
  | nil => simp [pure, Except.pure]; exact refuses_ok _
  | cons a as ih => rw [List.mapM_cons]; exact refuses_bind (hf a) fun _ => refuses_bind ih fun _ => refuses_ok _

theorem refuses_foldlM (f : β → α → Result β) (hf : ∀ b a, OnlyRefuses (f b a)) (as : List α) : ∀ b, OnlyRefuses (as.foldlM f b) := by
  induction as with
  | nil => intro b; simp [pure, Except.pure]; exact refuses_ok _
  | cons a as ih => intro b; rw [List.foldlM_cons]; exact refuses_bind (hf b a) ih

theorem refuses_get (r : Repository) (type : String) (id : Bytes) : OnlyRefuses (r.get type id) := by
  unfold Repository.get
  repeat' split
  all_goals first | exact refuses_ok _ | exact refuses_refused

theorem refuses_readId (format : Format) (text : Bytes) : OnlyRefuses (readId format text) := by
  unfold readId
  split
  · exact refuses_ok _
  · exact refuses_refused

theorem refuses_readPart (format : Format) (label : String) (part : Bytes) : OnlyRefuses (readPart format label part) := by
  unfold readPart
  split
  · exact refuses_refused
  · refine refuses_bind (refuses_readId _ _) fun id => ?_
    repeat' split
    all_goals first | exact refuses_ok _ | exact refuses_refused

theorem refuses_readRecord (parts : List Bytes) : OnlyRefuses (readRecord parts) := by
  unfold readRecord
  refine refuses_bind ?_ fun format => refuses_bind (refuses_readPart _ _ _) fun tree =>
    refuses_bind (refuses_mapM _ (refuses_readPart _ _) _) fun parents => ?_
  · unfold readFormat
    repeat' split
    all_goals first | exact refuses_ok _ | exact refuses_refused
  · split
    · exact refuses_ok _
    · exact refuses_refused

theorem refuses_addRecord (found : List (Format × Record)) (field : Bytes) : OnlyRefuses (addRecord found field) := by
  simp only [addRecord]
  repeat' split
  all_goals first
    | exact refuses_ok _
    | exact refuses_refused
    | (refine refuses_bind (refuses_readRecord _) fun _ => ?_
       repeat' split
       all_goals first | exact refuses_ok _ | exact refuses_refused)

theorem refuses_header (r : Repository) (id : Bytes) : OnlyRefuses (r.header id) := by
  unfold Repository.header
  refine refuses_bind (refuses_get _ _ _) fun raw => ?_
  split
  · exact refuses_refused
  · exact refuses_bind (refuses_readId _ _) fun _ => refuses_bind (refuses_mapM _ (refuses_readId _) _) fun _ =>
      refuses_bind (refuses_foldlM _ refuses_addRecord _ _) fun _ => refuses_ok _

theorem refuses_entries (r : Repository) (below : Bytes → Result Entries) (hb : ∀ id, OnlyRefuses (below id)) (es : List Entry) :
    OnlyRefuses (r.entries below es) := by
  induction es with
  | nil => exact refuses_ok _
  | cons e es ih =>
    refine refuses_bind ?_ fun _ => refuses_bind ih fun _ => refuses_ok _
    unfold Repository.node
    split
    · exact refuses_bind (refuses_get _ _ _) fun _ => refuses_ok _
    · exact refuses_bind (hb _) fun _ => refuses_ok _
    · exact refuses_ok _
    · exact refuses_ok _

theorem refuses_directory (r : Repository) (depth : Nat) : ∀ id, OnlyRefuses (r.directory depth id) := by
  induction depth with
  | zero => intro id; exact refuses_refused
  | succ depth ih =>
    intro id
    refine refuses_bind (refuses_get _ _ _) fun content => ?_
    repeat' split
    all_goals first | exact refuses_entries r _ ih _ | exact refuses_refused

/-- Each parent, with its ID and its digest, is a commit that was accepted. -/
theorem mem_parents (H : Hash) (commit : Bytes → Result Commit) (ids : List Bytes) :
    ∀ ps, Repository.parents commit ids = .ok ps → ∀ parent ∈ ids.zip (ps.digests H), ∃ c, commit parent.1 = .ok c ∧ parent.2 = c.digest H := by
  induction ids with
  | nil => simp
  | cons id ids ih =>
    intro ps h parent hp
    simp only [Repository.parents, bind_ok] at h
    obtain ⟨c, hc, others, hothers, h⟩ := h
    simp [pure, Except.pure] at h
    subst h
    simp only [Parents.digests, List.zip_cons_cons, List.mem_cons] at hp
    rcases hp with rfl | hp
    · exact ⟨c, hc, rfl⟩
    · exact ih _ hothers _ hp

theorem parents_wrong (commit : Bytes → Result Commit) (ids : List Bytes) (h : Repository.parents commit ids = wrong) :
    ∃ id ∈ ids, commit id = wrong := by
  induction ids with
  | nil => simp [Repository.parents, wrong] at h
  | cons id ids ih =>
    cases hc : commit id with
    | error code => simp [Repository.parents, hc, bind, Except.bind, wrong] at h; exact ⟨id, by simp, by rw [hc, h]; rfl⟩
    | ok c =>
      cases hs : Repository.parents commit ids with
      | error code =>
        simp [Repository.parents, hc, hs, bind, Except.bind, wrong] at h
        obtain ⟨id', hid, h'⟩ := ih (by rw [hs, h]; rfl)
        exact ⟨id', by simp [hid], h'⟩
      | ok ps => simp [Repository.parents, hc, hs, bind, Except.bind, wrong, pure, Except.pure] at h

/-- **Exit code 2 is only given if a stamp says something false**: the one of this commit, or one in its history. -/
theorem wrong_only_if_a_stamp_is_false (H : Hash) (r : Repository) (length : Nat) : ∀ id, r.commit H length id = wrong →
    ∃ id' header record, r.header id' = .ok header ∧ header.record = some record ∧ record.FalseIn H r := by
  induction length with
  | zero => intro id h; simp [Repository.commit, refused, wrong] at h
  | succ length ih =>
    intro id h
    cases hh : r.header id with
    | error code =>
      have := refuses_header r id code hh
      subst this
      simp [Repository.commit, hh, bind, Except.bind, wrong] at h
    | ok header =>
      cases hd : r.directory 4096 header.tree with
      | error code =>
        have := refuses_directory r 4096 header.tree code hd
        subst this
        simp [Repository.commit, hh, hd, bind, Except.bind, wrong] at h
      | ok files =>
        by_cases ha : header.record.all (·.agreesOnDirectory header.tree (files.digest H)) = true
        · cases hp : Repository.parents (r.commit H length) header.parents with
          | error code =>
            simp [Repository.commit, hh, hd, ha, hp, bind, Except.bind, wrong] at h
            subst h
            obtain ⟨id', _, h'⟩ := parents_wrong _ _ hp
            exact ih id' h'
          | ok parents =>
            by_cases hb : header.record.all (·.agreesOnParents (header.parents.zip (parents.digests H))) = true
            · simp [Repository.commit, hh, hd, ha, hp, hb, bind, Except.bind, wrong, pure, Except.pure] at h
            · cases hr : header.record with
              | none => simp [hr] at hb
              | some record =>
                refine ⟨id, header, record, hh, hr, .inr ?_⟩
                simp only [hr, Option.all_some, Record.agreesOnParents, List.all_eq_true, Classical.not_forall] at hb
                obtain ⟨parent, hparent, p, hmem, hdiffer⟩ := hb
                simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, beq_iff_eq, not_or, Classical.not_not] at hdiffer
                obtain ⟨c, hc, hdigest⟩ := mem_parents H _ _ _ hp _ hparent
                exact ⟨p, hmem, length, c, by rw [hdiffer.1]; exact hc, by rw [← hdigest]; exact hdiffer.2⟩
        · cases hr : header.record with
          | none => simp [hr] at ha
          | some record =>
            refine ⟨id, header, record, hh, hr, .inl ⟨4096, files, ?_⟩⟩
            simp only [hr, Option.all_some, Record.agreesOnDirectory, Bool.or_eq_true, bne_iff_ne, ne_eq, beq_iff_eq, not_or, Classical.not_not] at ha
            exact ⟨by rw [ha.1]; exact hd, ha.2⟩

/-! ## A stamp for its commit is only accepted if all of it is right -/

theorem parent_is_there (H : Hash) (commit : Bytes → Result Commit) (ids : List Bytes) (id : Bytes) (hid : id ∈ ids) :
    ∀ ps, Repository.parents commit ids = .ok ps → ∃ digest, (id, digest) ∈ ids.zip (ps.digests H) := by
  induction ids with
  | nil => simp at hid
  | cons first ids ih =>
    intro ps h
    simp only [Repository.parents, bind_ok] at h
    obtain ⟨c, _, others, hothers, h⟩ := h
    simp [pure, Except.pure] at h
    subst h
    simp only [Parents.digests, List.zip_cons_cons]
    rcases List.mem_cons.mp hid with rfl | hid
    · exact ⟨_, List.mem_cons_self⟩
    · obtain ⟨digest, hmem⟩ := ih hid _ hothers
      exact ⟨digest, List.mem_cons_of_mem _ hmem⟩

/-- **A stamp that was made for its commit is complete if the commit is accepted**: the directory and all
parents have a digest, and it is what the stamp says. -/
theorem accepted_stamp_is_complete (H : Hash) (r : Repository) (length : Nat) (id : Bytes) (c : Commit) (header : Header) (record : Record)
    (hc : r.commit H (length + 1) id = .ok c) (hh : r.header id = .ok header) (hr : header.record = some record) (hf : record.IsFor header) :
    (∃ files, r.directory 4096 record.tree.1 = .ok files ∧ record.tree.2 = files.digest H)
      ∧ ∀ p ∈ record.parents, ∃ parent, r.commit H length p.1 = .ok parent ∧ p.2 = parent.digest H := by
  obtain ⟨header', files, parents, hh', hfiles, hdirectory, hparents, hagrees, _⟩ := commit_parts H r length id c hc
  rw [hh] at hh'
  cases hh'
  simp only [hr, Option.all_some] at hdirectory hagrees
  refine ⟨⟨files, by rw [hf.1]; exact hfiles, by simpa [Record.agreesOnDirectory, hf.1] using hdirectory⟩, fun p hp => ?_⟩
  have hmem : p.1 ∈ header.parents := by rw [← hf.2]; exact List.mem_map.mpr ⟨p, hp, rfl⟩
  obtain ⟨digest, hzip⟩ := parent_is_there H _ _ _ hmem _ hparents
  obtain ⟨parent, haccepted, hdigest⟩ := mem_parents H _ _ _ hparents _ hzip
  simp only [Record.agreesOnParents, List.all_eq_true] at hagrees
  have := hagrees _ hzip _ hp
  simp at this
  exact ⟨parent, haccepted, this.trans hdigest⟩

/-! ## What it says is right wherever it is copied to

An ID has at most one digest in a repository, however long a history is read for it. -/

theorem entries_mono (r : Repository) (below below' : Bytes → Result Entries) (hb : ∀ id d, below id = .ok d → below' id = .ok d) (es : List Entry) :
    ∀ d, r.entries below es = .ok d → r.entries below' es = .ok d := by
  induction es with
  | nil => intro d h; exact h
  | cons e es ih =>
    intro d h
    simp only [Repository.entries, bind_ok] at h ⊢
    obtain ⟨node, hnode, others, hothers, h⟩ := h
    refine ⟨node, ?_, others, ih _ hothers, h⟩
    unfold Repository.node at hnode ⊢
    split at hnode
    · exact hnode
    · obtain ⟨d', hd, hnode⟩ := bind_ok.mp hnode
      exact bind_ok.mpr ⟨d', hb _ _ hd, hnode⟩
    · exact hnode
    · exact hnode

theorem directory_mono (r : Repository) (depth : Nat) : ∀ id d, r.directory depth id = .ok d → r.directory (depth + 1) id = .ok d := by
  induction depth with
  | zero => intro id d h; exact absurd h not_refused
  | succ depth ih =>
    intro id d h
    unfold Repository.directory at h ⊢
    obtain ⟨content, hcontent, h⟩ := bind_ok.mp h
    refine bind_ok.mpr ⟨content, hcontent, ?_⟩
    split at h
    · split at h
      · rename_i horder
        simp only [horder, ite_true]
        exact entries_mono r _ _ ih _ _ h
      · exact absurd h not_refused
    · exact absurd h not_refused

theorem directory_unique (r : Repository) (m n : Nat) (id : Bytes) (a b : Entries) (ha : r.directory m id = .ok a) (hb : r.directory n id = .ok b) : a = b := by
  have further : ∀ k m d, r.directory m id = .ok d → r.directory (m + k) id = .ok d := by
    intro k
    induction k with
    | zero => intro m d h; exact h
    | succ k ih => intro m d h; exact directory_mono r _ _ _ (ih m d h)
  have := further n m a ha
  rw [Nat.add_comm, further m n b hb] at this
  exact (Except.ok.inj this).symm

theorem parents_mono (commit commit' : Bytes → Result Commit) (hc : ∀ id c, commit id = .ok c → commit' id = .ok c) (ids : List Bytes) :
    ∀ ps, Repository.parents commit ids = .ok ps → Repository.parents commit' ids = .ok ps := by
  induction ids with
  | nil => intro ps h; exact h
  | cons id ids ih =>
    intro ps h
    simp only [Repository.parents, bind_ok] at h ⊢
    obtain ⟨c, hcommit, others, hothers, h⟩ := h
    exact ⟨c, hc _ _ hcommit, others, ih _ hothers, h⟩

theorem commit_mono (H : Hash) (r : Repository) (length : Nat) : ∀ id c, r.commit H length id = .ok c → r.commit H (length + 1) id = .ok c := by
  induction length with
  | zero => intro id c h; exact absurd h not_refused
  | succ length ih =>
    intro id c h
    obtain ⟨header, files, parents, hheader, hfiles, hdirectory, hparents, hagrees, rfl⟩ := commit_parts H r length id c h
    have hp := parents_mono _ _ ih _ _ hparents
    simp [Repository.commit, hheader, hfiles, hdirectory, bind, Except.bind, pure, Except.pure] at hp ⊢
    simp [hp, hagrees]

theorem commit_unique (H : Hash) (r : Repository) (m n : Nat) (id : Bytes) (a b : Commit) (ha : r.commit H m id = .ok a) (hb : r.commit H n id = .ok b) : a = b := by
  have further : ∀ k m c, r.commit H m id = .ok c → r.commit H (m + k) id = .ok c := by
    intro k
    induction k with
    | zero => intro m c h; exact h
    | succ k ih => intro m c h; exact commit_mono H r _ _ _ (ih m c h)
  have := further n m a ha
  rw [Nat.add_comm, further m n b hb] at this
  exact (Except.ok.inj this).symm

/-- **What a complete stamp says is not false in any other commit either.** -/
theorem complete_stamp_is_not_false (H : Hash) (r : Repository) (length : Nat) (id : Bytes) (c : Commit) (header : Header) (record : Record)
    (hc : r.commit H length id = .ok c) (hh : r.header id = .ok header) (hr : header.record = some record) (hf : record.IsFor header) :
    ¬ record.FalseIn H r := by
  cases length with
  | zero => exact absurd hc not_refused
  | succ length =>
    obtain ⟨⟨files, hfiles, hdigest⟩, hparents⟩ := accepted_stamp_is_complete H r length id c header record hc hh hr hf
    rintro (⟨depth, other, hother, hdiffers⟩ | ⟨p, hp, n, other, hother, hdiffers⟩)
    · exact hdiffers (by rw [directory_unique r _ _ _ _ _ hother hfiles]; exact hdigest)
    · obtain ⟨parent, hparent, hdigest⟩ := hparents p hp
      exact hdiffers (by rw [commit_unique H r _ _ _ _ _ hother hparent]; exact hdigest)

/-- **Copied stamps cause no false alarm.** If each stamp in a repository was made for some commit there that is
accepted, then no commit has exit code 2, wherever these stamps were copied to. -/
theorem copied_stamps_are_no_alarm (H : Hash) (r : Repository)
    (made : ∀ id header record, r.header id = .ok header → header.record = some record →
      ∃ id' header' length c, r.header id' = .ok header' ∧ header'.record = some record ∧ record.IsFor header' ∧ r.commit H length id' = .ok c)
    (length : Nat) (id : Bytes) : r.commit H length id ≠ wrong := by
  intro h
  obtain ⟨id', header, record, hh, hr, hfalse⟩ := wrong_only_if_a_stamp_is_false H r length id h
  obtain ⟨id'', header', n, c, hh', hr', hf, hc⟩ := made id' header record hh hr
  exact complete_stamp_is_not_false H r n id'' c header' record hc hh' hr' hf hfalse

end GitBolt
