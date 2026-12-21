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
## Canonical `mergetag` for `git-bolt-blake3-v3` (`SPEC-v3.md §4`)

Models the H3 canonicalization of embedded `mergetag` commit headers:
replacing a parent-matching `object <native-oid>` with `object <parent-h3>`,
omitting a non-parent native 40/64-hex `object <oid>`, omitting embedded
`gpgsig` / `gpgsig-sha256` headers and trailing Git tag signatures, and
re-folding the canonical embedded tag into a `mergetag ` commit header.

Scope (honest boundary, SPEC §0.2): like `canonicalCommit` above, this is a
structured semantic model over well-formed UTF-8 grouped headers and newline-
terminated header blocks (the shape Git itself writes). Raw byte-level splitting,
non-UTF-8 payloads, and live Git `extensions.compatObjectFormat` conversion are
verified directly in `tests/mergetag_compat.rs` and `tests/conformance.rs`.
-/

def isLowerHexChar (c : Char) : Bool :=
  ('0' ≤ c && c ≤ '9') || ('a' ≤ c && c ≤ 'f')

def isLowerGitOidHex (s : String) : Bool :=
  (s.length == 40 || s.length == 64) && s.toList.all isLowerHexChar

def gitTagSigMarkers : List String :=
  ["-----BEGIN PGP SIGNATURE-----",
   "-----BEGIN PGP MESSAGE-----",
   "-----BEGIN SIGNED MESSAGE-----",
   "-----BEGIN SSH SIGNATURE-----"]

/-- Truncate tag body lines at the first line beginning with one of Git's four
official signature armor prefixes (`gpg-interface.c`, covering LF and CRLF). -/
def stripEmbeddedTagSigLines : List String → List String
  | [] => []
  | l :: ls =>
    if gitTagSigMarkers.any (l.startsWith ·) then []
    else l :: stripEmbeddedTagSigLines ls

/-- A modeled embedded tag inside a `mergetag` header: its grouped tag headers
and an optional list of body lines (`none` = no `\n\n` separator; `some []` =
empty body after `\n\n`). -/
structure EmbeddedTag where
  headers : List Header
  body : Option (List String)
deriving DecidableEq, Repr

def lookupParent (pairs : List (String × String)) (oid : String) : Option String :=
  match pairs.find? (fun p => p.1 == oid) with
  | some (_, h3) => some h3
  | none => none

/-- Strip a character-list prefix cleanly without `String.Slice` wrappers. -/
def stripPrefixChars : List Char → List Char → Option (List Char)
  | [], ys => some ys
  | x :: xs, y :: ys => if x == y then stripPrefixChars xs ys else none
  | _ :: _, [] => none

theorem stripPrefixChars_append (p s : List Char) :
    stripPrefixChars p (p ++ s) = some s := by
  induction p with
  | nil => rfl
  | cons x xs ih => simp [stripPrefixChars, ih]

def stripObjectPrefix (line : String) : Option String :=
  (stripPrefixChars "object ".toList line.toList).map String.ofList

theorem stripObjectPrefix_app (oid : String) :
    stripObjectPrefix ("object " ++ oid) = some oid := by
  unfold stripObjectPrefix
  rw [String.toList_append, stripPrefixChars_append]
  simp [String.ofList_toList]

/-- Canonicalize one embedded tag header for H3. -/
def canonicalizeEmbeddedHeader (pairs : List (String × String)) (h : Header) : Option Header :=
  if h.name == "gpgsig" || h.name == "gpgsig-sha256" then
    none
  else if h.name == "object" then
    match h.lines with
    | [line] =>
      match stripObjectPrefix line with
      | some oid =>
        match lookupParent pairs oid with
        | some h3 => some ⟨"object", ["object " ++ h3]⟩
        | none => if isLowerGitOidHex oid then none else some h
      | none => some h
    | _ => some h
  else
    some h

/-- Render a canonicalized `EmbeddedTag` back to folded `mergetag ` commit header lines. -/
def foldMergetagLines (lines : List String) : List String :=
  match lines with
  | [] => ["mergetag "]
  | first :: rest => ("mergetag " ++ first) :: rest.map (" " ++ ·)

/-- Render raw (un-canonicalized) `EmbeddedTag` into folded `mergetag ` commit header lines. -/
def renderRawMergetag (t : EmbeddedTag) : Header :=
  let hdrLines := t.headers.flatMap (·.lines)
  let allLines := match t.body with
    | none => hdrLines
    | some [] => hdrLines ++ [""]
    | some bl => hdrLines ++ [""] ++ bl
  ⟨"mergetag", foldMergetagLines allLines⟩

/-- Canonicalize an `EmbeddedTag` under `parentPairs` (`(nativeOid, h3Digest)`). -/
def canonicalizeMergetag (pairs : List (String × String)) (t : EmbeddedTag) : Header :=
  let keptHdrs := t.headers.filterMap (canonicalizeEmbeddedHeader pairs)
  let hdrLines := keptHdrs.flatMap (·.lines)
  let allLines := match t.body with
    | none => hdrLines
    | some bl =>
      match stripEmbeddedTagSigLines bl with
      | [] => hdrLines ++ [""]
      | clean => hdrLines ++ [""] ++ clean
  ⟨"mergetag", foldMergetagLines allLines⟩

/-- An H3 commit header is either an ordinary commit header or a modeled `mergetag`. -/
inductive HeaderV3 where
  | plain (h : Header)
  | mergetag (t : EmbeddedTag)
deriving DecidableEq, Repr

def isStrippedV3 (h : Header) : Bool :=
  isStripped h ||
    (h.name == "bolt-links" && match h.lines with
      | l :: _ => l == "bolt-links blake3-v3" || l.startsWith "bolt-links blake3-v3 "
      | [] => false)

def renderHeadersV3 (pairs : List (String × String)) (hs : List HeaderV3) : String :=
  let rendered := hs.filterMap fun
    | .plain h => if isStrippedV3 h then none else some (String.join (h.lines.map (· ++ "\n")))
    | .mergetag t =>
      let ch := canonicalizeMergetag pairs t
      some (String.join (ch.lines.map (· ++ "\n")))
  String.join rendered

def canonicalCommitV3 (treeH3 : String) (parentPairs : List (String × String))
    (hs : List HeaderV3) (body : Option String) : String :=
  let base := "tree " ++ treeH3 ++ "\n"
    ++ String.join (parentPairs.map (fun p => "parent " ++ p.2 ++ "\n"))
    ++ renderHeadersV3 parentPairs hs
  match body with
  | some b => base ++ "\n" ++ b
  | none =>
    -- Matches `canonicalCommit` above for newline-terminated header blocks
    -- (the shape Git writes): the split yields a final empty line whose blank
    -- line and stripped single trailing newline cancel, leaving `base`.
    base

/-- **H3 `mergetag` cross-format & signature-relocation invariance (`SPEC-v3.md §4`):**
A SHA-1 signed `mergetag` (native SHA-1 parent OID + trailing SSH/PGP signature in
body) and its Git `compatObjectFormat` SHA-256 twin (native SHA-256 parent OID +
`gpgsig` signature relocated into embedded tag headers) canonicalize to identical
`mergetag` header bytes whenever the message body contains no signature armor prefix. -/
theorem mergetag_compat_sha1_sha256_invariant
    (sha1Oid sha256Oid parentH3 : String)
    (otherPairs1 otherPairs2 : List (String × String))
    (midHdrs : List Header)
    (sigHdr : Header) (hsigName : sigHdr.name = "gpgsig")
    (msgLines : List String)
    (hMsgClean : ∀ l ∈ msgLines, gitTagSigMarkers.any (l.startsWith ·) = false)
    (sigMarker : String) (hMarker : gitTagSigMarkers.any (sigMarker.startsWith ·) = true)
    (sigRest : List String)
    (hMidClean : ∀ h ∈ midHdrs, h.name ≠ "gpgsig" ∧ h.name ≠ "gpgsig-sha256" ∧ h.name ≠ "object") :
    canonicalizeMergetag ((sha1Oid, parentH3) :: otherPairs1)
      ⟨⟨"object", ["object " ++ sha1Oid]⟩ :: midHdrs, some (msgLines ++ sigMarker :: sigRest)⟩
    =
    canonicalizeMergetag ((sha256Oid, parentH3) :: otherPairs2)
      ⟨⟨"object", ["object " ++ sha256Oid]⟩ :: midHdrs ++ [sigHdr], some msgLines⟩ := by
  have hStripClean : ∀ ls : List String, (∀ l ∈ ls, gitTagSigMarkers.any (l.startsWith ·) = false) →
      stripEmbeddedTagSigLines ls = ls := by
    intro ls
    induction ls with
    | nil => intro _; rfl
    | cons x xs ih =>
      intro hx
      simp [stripEmbeddedTagSigLines, hx x (by simp)]
      exact ih (fun l hl => hx l (by simp [hl]))
  have hStripAppend : ∀ ls : List String, (∀ l ∈ ls, gitTagSigMarkers.any (l.startsWith ·) = false) →
      stripEmbeddedTagSigLines (ls ++ sigMarker :: sigRest) = ls := by
    intro ls
    induction ls with
    | nil =>
      intro _
      simp [stripEmbeddedTagSigLines, hMarker]
    | cons x xs ih =>
      intro hx
      simp [stripEmbeddedTagSigLines, hx x (by simp)]
      exact ih (fun l hl => hx l (by simp [hl]))
  have hObj1 : canonicalizeEmbeddedHeader ((sha1Oid, parentH3) :: otherPairs1)
      ⟨"object", ["object " ++ sha1Oid]⟩ = some ⟨"object", ["object " ++ parentH3]⟩ := by
    unfold canonicalizeEmbeddedHeader lookupParent
    simp [stripObjectPrefix_app]
  have hObj2 : canonicalizeEmbeddedHeader ((sha256Oid, parentH3) :: otherPairs2)
      ⟨"object", ["object " ++ sha256Oid]⟩ = some ⟨"object", ["object " ++ parentH3]⟩ := by
    unfold canonicalizeEmbeddedHeader lookupParent
    simp [stripObjectPrefix_app]
  have hSigNone : canonicalizeEmbeddedHeader ((sha256Oid, parentH3) :: otherPairs2) sigHdr = none := by
    unfold canonicalizeEmbeddedHeader
    simp [hsigName]
  have hMidEq : ∀ p1 p2,
      midHdrs.filterMap (canonicalizeEmbeddedHeader p1) = midHdrs.filterMap (canonicalizeEmbeddedHeader p2) := by
    intro p1 p2
    induction midHdrs with
    | nil => rfl
    | cons x xs ih =>
      have ⟨h1, h2, h3⟩ := hMidClean x (by simp)
      have hx1 : canonicalizeEmbeddedHeader p1 x = some x := by unfold canonicalizeEmbeddedHeader; simp [h1, h2, h3]
      have hx2 : canonicalizeEmbeddedHeader p2 x = some x := by unfold canonicalizeEmbeddedHeader; simp [h1, h2, h3]
      simp [hx1, hx2, ih (fun h hh => hMidClean h (by simp [hh]))]
  unfold canonicalizeMergetag
  simp [List.filterMap_append, hObj1, hObj2, hSigNone,
        hMidEq ((sha1Oid, parentH3) :: otherPairs1) ((sha256Oid, parentH3) :: otherPairs2),
        hStripClean msgLines hMsgClean, hStripAppend msgLines hMsgClean]

end GitBolt
