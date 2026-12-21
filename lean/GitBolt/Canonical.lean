/-!
# Canonical object model for `git-bolt-blake3-v1` (SPEC §2, Layer 1)

Lean-facing model of the commit canonicalization in `SPEC.md` §2.3, stated in
problem vocabulary (headers, digests, bodies), independent of the Rust
implementation in `src/canonical.rs`. The central proved property is the
spec's core invariance: overlay (`bolt-*`/`signet-*`) and signature
(`gpgsig`) headers never change the canonical bytes, hence never change
`b3_commit` for any hash function applied to them (SPEC §5.1).

Scope (honest boundary, SPEC §0.2): this models grouped headers (a header
together with its continuation lines). Byte-level line splitting, hex
decoding, and the hash function itself are outside this model; BLAKE3 is
treated as an arbitrary function `hash` of the canonical bytes.
-/

namespace GitBolt

/-- Header names stripped before canonicalization (SPEC §2.3 step 3). -/
def strippedNames : List String :=
  ["tree", "parent", "bolt-tree", "bolt-parent", "bolt-gitlink",
   "signet-tree", "signet-parent", "gpgsig", "gpgsig-sha256"]

/-- A grouped commit header: its name and its full text lines
(the first line plus any continuation lines, without trailing newlines). -/
structure Header where
  name : String
  lines : List String
deriving DecidableEq, Repr

/-- Is this header stripped by canonicalization? -/
def isStripped (h : Header) : Bool :=
  h.name ∈ strippedNames

/-- The headers canonicalization keeps, in original order. -/
def keepHeaders (hs : List Header) : List Header :=
  hs.filter (fun h => !(isStripped h))

/-- Render kept headers back to canonical text (each line + `\n`). -/
def renderHeaders (hs : List Header) : String :=
  String.join ((keepHeaders hs).map (fun h => String.join (h.lines.map (· ++ "\n"))))

/-- Canonical commit bytes (SPEC §2.3), abstracting hex digests as text:
`tree` line, then `parent` lines, then kept headers, then the body part.
`body = none` means no `\n\n` separator was present; `body = some ""` is a
present-but-empty body, and the two are deliberately distinct (SPEC §2.3.5). -/
def canonicalCommit (treeLine : String) (parentLines : List String)
    (hs : List Header) (body : Option String) : String :=
  let base := "tree " ++ treeLine ++ "\n"
    ++ String.join (parentLines.map (fun p => "parent " ++ p ++ "\n"))
    ++ renderHeaders hs
  match body with
  | some b => base ++ "\n" ++ b
  | none =>
    -- Shipped rule (SPEC §2.3 step 5) for a newline-terminated header block
    -- (the only shape Git itself produces): the split yields a final empty
    -- line that is copied as one blank line, and exactly one trailing
    -- newline is then stripped — the two cancel, leaving `base`. The
    -- unterminated-header-block shape (only constructible via
    -- `hash-object --literally`) is outside this grouped model.
    base

/-- Stripping is idempotent: keeping already-kept headers changes nothing. -/
theorem keepHeaders_idempotent (hs : List Header) :
    keepHeaders (keepHeaders hs) = keepHeaders hs := by
  unfold keepHeaders
  rw [List.filter_filter]
  apply List.filter_congr
  intro h _
  by_cases hh : isStripped h <;> simp [hh]

/-- Filter distributes over append (the workhorse for insertion invariance). -/
theorem keepHeaders_append (a b : List Header) :
    keepHeaders (a ++ b) = keepHeaders a ++ keepHeaders b := by
  unfold keepHeaders
  rw [List.filter_append]

/-- Inserting a stripped header never changes the rendered kept headers. -/
theorem renderHeaders_invariant_under_stripped (a b : List Header) (h : Header)
    (hh : isStripped h = true) :
    renderHeaders (a ++ h :: b) = renderHeaders (a ++ b) := by
  unfold renderHeaders
  rw [keepHeaders_append, keepHeaders_append]
  have hdrop : (h :: b).filter (fun x => !(isStripped x)) = b.filter (fun x => !(isStripped x)) := by
    rw [List.filter_cons]
    simp [hh]
  unfold keepHeaders at hdrop ⊢
  rw [hdrop]

/-- **Core invariance (SPEC §5.1):** inserting a stripped header (overlay or
signature) anywhere in the header list never changes the canonical bytes —
and therefore never changes `b3_commit`, whatever hash is applied. -/
theorem canonical_invariant_under_stripped
    (treeLine : String) (parentLines : List String)
    (a b : List Header) (h : Header) (body : Option String)
    (hh : isStripped h = true) :
    canonicalCommit treeLine parentLines (a ++ h :: b) body
      = canonicalCommit treeLine parentLines (a ++ b) body := by
  unfold canonicalCommit
  rw [renderHeaders_invariant_under_stripped a b h hh]

/-- Corollary: adding a `gpgsig` signature header never changes `b3_commit`. -/
theorem canonical_invariant_under_gpgsig
    (treeLine : String) (parentLines : List String)
    (a b : List Header) (sig : Header) (body : Option String)
    (hsig : sig.name = "gpgsig") :
    canonicalCommit treeLine parentLines (a ++ sig :: b) body
      = canonicalCommit treeLine parentLines (a ++ b) body := by
  apply canonical_invariant_under_stripped
  unfold isStripped strippedNames
  simp [hsig]

/-- Present-but-empty body differs from absent body (SPEC §2.3.5):
the canonical bytes differ by the emitted separator. -/
theorem body_present_empty_ne_absent
    (treeLine : String) (parentLines : List String) (hs : List Header) :
    canonicalCommit treeLine parentLines hs (some "")
      ≠ canonicalCommit treeLine parentLines hs none := by
  unfold canonicalCommit
  intro hEq
  have hlen := congrArg String.length hEq
  simp at hlen

/-!
## Canonical commits for `git-bolt-b31` (`SPEC.md §3`)

In `b31`, canonical commit bytes drop `mergetag ` blocks completely alongside
`tree`, `parent`, all `bolt-*` / `signet-*` headers, and all `gpgsig` / `gpgsig-*`
headers — under a fresh derive-key context `"git-bolt 2026-12-21 commit b31"`.
No embedded-tag parsing or signature-armor heuristics exist anywhere in `b31`.
-/

def isStrippedB31 (h : Header) : Bool :=
  h.name ∈ ["tree", "parent", "mergetag", "bolt-tree", "bolt-parent", "bolt-gitlink",
            "bolt-links", "signet-tree", "signet-parent", "gpgsig"]
    || h.name.startsWith "gpgsig-"

def keepHeadersB31 (hs : List Header) : List Header :=
  hs.filter (fun h => !(isStrippedB31 h))

def renderHeadersB31 (hs : List Header) : String :=
  String.join ((keepHeadersB31 hs).map (fun h => String.join (h.lines.map (· ++ "\n"))))

def canonicalCommitB31 (treeB31 : String) (parentB31s : List String)
    (hs : List Header) (body : Option String) : String :=
  let base := "tree " ++ treeB31 ++ "\n"
    ++ String.join (parentB31s.map (fun p => "parent " ++ p ++ "\n"))
    ++ renderHeadersB31 hs
  match body with
  | some b => base ++ "\n" ++ b
  | none => base

/-- **`b31` stripping invariance (`SPEC.md §3`):** inserting any stripped header
(`mergetag`, `bolt-links`, `gpgsig`, `gpgsig-*`, etc.) anywhere never changes
the canonical commit bytes or its `b31` digest. -/
theorem canonical_b31_invariant_under_stripped
    (treeB31 : String) (parentB31s : List String)
    (a b : List Header) (h : Header) (body : Option String)
    (hh : isStrippedB31 h = true) :
    canonicalCommitB31 treeB31 parentB31s (a ++ h :: b) body
      = canonicalCommitB31 treeB31 parentB31s (a ++ b) body := by
  unfold canonicalCommitB31 renderHeadersB31 keepHeadersB31
  have : (a ++ h :: b).filter (fun x => !(isStrippedB31 x))
       = (a ++ b).filter (fun x => !(isStrippedB31 x)) := by
    rw [List.filter_append, List.filter_append, List.filter_cons]
    simp [hh]
  rw [this]

/-- Corollary: `mergetag` blocks (whether SHA-1, SHA-256 compat, nested, or
containing quoted signature prose) never change a commit's `b31` digest. -/
theorem canonical_b31_invariant_under_mergetag
    (treeB31 : String) (parentB31s : List String)
    (a b : List Header) (mt : Header) (body : Option String)
    (hmt : mt.name = "mergetag") :
    canonicalCommitB31 treeB31 parentB31s (a ++ mt :: b) body
      = canonicalCommitB31 treeB31 parentB31s (a ++ b) body := by
  apply canonical_b31_invariant_under_stripped
  unfold isStrippedB31
  simp [hmt]

/-- Corollary: any `bolt-links` header (including unknown future algorithm tokens)
never changes a commit's `b31` digest. -/
theorem canonical_b31_invariant_under_bolt_links
    (treeB31 : String) (parentB31s : List String)
    (a b : List Header) (bl : Header) (body : Option String)
    (hbl : bl.name = "bolt-links") :
    canonicalCommitB31 treeB31 parentB31s (a ++ bl :: b) body
      = canonicalCommitB31 treeB31 parentB31s (a ++ b) body := by
  apply canonical_b31_invariant_under_stripped
  unfold isStrippedB31
  simp [hbl]

end GitBolt
