import GitBolt.Canonical
import GitBolt.Links
import GitBolt.Tree
import GitBolt.Anchor
import GitBolt.CommitHeader
import GitBolt.Pin
import GitBolt.Notebook
import GitBolt.Policy
import GitBolt.Frontier

/-!
# L3 differential conformance vectors (#30)

Generates `lean/test-vectors.txt`: for each modeled case (grouped headers
plus a body), the raw commit text (all headers rendered) and the canonical
commit bytes computed by the *Lean model* (`GitBolt.canonicalCommit`).
The Rust test `tests/lean_conformance.rs` reconstructs each raw commit,
runs the shipped `build_canonical_commit`, and requires byte equality —
so the proved model cannot drift from the shipped code.

Regenerate with: `lake env lean TestVectors.lean > test-vectors.txt`
(CI does exactly this and diffs, so a stale golden file fails the build.)
-/

namespace GitBolt.L3

/-- Render ALL grouped headers (not just kept ones) as raw header text. -/
def renderAll (hs : List Header) : String :=
  String.join (hs.map (fun h => String.join (h.lines.map (· ++ "\n"))))

/-- Raw commit text for a case: tree/parent lines first (as Git stores
them), then all headers, then the body separator/body exactly as modeled. -/
def rawCommit (treeLine : String) (parentLines : List String)
    (hs : List Header) (body : Option String) : String :=
  "tree " ++ treeLine ++ "\n"
    ++ String.join (parentLines.map (fun p => "parent " ++ p ++ "\n"))
    ++ renderAll hs
    ++ match body with
       | some b => "\n" ++ b
       | none => ""

structure Case where
  id : String
  treeLine : String
  parentLines : List String
  headers : List Header
  body : Option String

def treeHex : String := "1111111111111111111111111111111111111111111111111111111111111111"
def parentHex1 : String := "2222222222222222222222222222222222222222222222222222222222222222"
def parentHex2 : String := "3333333333333333333333333333333333333333333333333333333333333333"

def author : Header := ⟨"author", ["author Alice <alice@example.org> 1795850000 +0000"]⟩
def committer : Header := ⟨"committer", ["committer Alice <alice@example.org> 1795850000 +0000"]⟩

def cases : List Case := [
  ⟨"plain_body", treeHex, [], [author, committer], some "root commit\n"⟩,
  ⟨"body_absent", treeHex, [], [author, committer], none⟩,
  ⟨"body_empty", treeHex, [], [author, committer], some ""⟩,
  ⟨"two_parents", treeHex, [parentHex1, parentHex2], [author, committer], some "merge\n"⟩,
  ⟨"gpgsig_with_fake_parent_continuation", treeHex, [],
    [author, committer,
     ⟨"gpgsig", ["gpgsig -----BEGIN SIGNATURE-----", " fake-signature-line",
                  " parent 0000000000000000000000000000000000000000"]⟩],
    some "signed\n"⟩,
  ⟨"carrying_bolt_headers", treeHex, [parentHex1],
    [author, committer,
     ⟨"bolt-tree", ["bolt-tree blake3 1111111111111111111111111111111111111111 " ++ treeHex]⟩,
     ⟨"bolt-parent", ["bolt-parent blake3 " ++ parentHex1]⟩],
    some "carrying\n"⟩,
  ⟨"signet_headers", treeHex, [],
    [author, committer,
     ⟨"signet-tree", ["signet-tree blincs-aaaa"]⟩,
     ⟨"signet-parent", ["signet-parent blincs-bbbb"]⟩],
    some "signet\n"⟩,
  ⟨"kept_custom_header_with_continuation", treeHex, [],
    [author, committer,
     ⟨"x-note", ["x-note first line", " second line kept"]⟩],
    some "noted\n"⟩,
  ⟨"stripped_after_kept", treeHex, [],
    [author, committer,
     ⟨"x-note", ["x-note kept"]⟩,
     ⟨"gpgsig-sha256", ["gpgsig-sha256 -----BEGIN-----", " cont"]⟩],
    some "after\n"⟩,
  ⟨"kept_continuation_mentioning_parent", treeHex, [],
    [author, committer,
     ⟨"x-note", ["x-note first", " parent not-a-header"]⟩],
    some "tricky\n"⟩,
  ⟨"sha256_carrying_bolt_and_gpgsig_sha256", treeHex, [parentHex1],
    [author, committer,
     ⟨"bolt-tree", ["bolt-tree blake3 " ++ treeHex ++ " " ++ treeHex]⟩,
     ⟨"bolt-parent", ["bolt-parent blake3 " ++ parentHex1]⟩,
     ⟨"gpgsig-sha256", ["gpgsig-sha256 -----BEGIN SSH SIGNATURE-----", " cont-line"]⟩],
    some "sha256 carrying\n"⟩
]

/-- Minimal JSON-style string escaping (backslash, quote, newline, carriage return, tab). -/
def esc (s : String) : String :=
  "\"" ++ ((((s.replace "\\" "\\\\").replace "\"" "\\\"").replace "\n" "\\n").replace "\r" "\\r").replace "\t" "\\t" ++ "\""

def emit (c : Case) : String :=
  "CASE " ++ c.id ++ "\n"
    ++ "TREE " ++ c.treeLine ++ "\n"
    ++ "PARENTS " ++ (if c.parentLines.isEmpty then "-" else String.intercalate "," c.parentLines) ++ "\n"
    ++ "RAW " ++ esc (rawCommit c.treeLine c.parentLines c.headers c.body) ++ "\n"
    ++ "EXPECTED " ++ esc (canonicalCommit c.treeLine c.parentLines c.headers c.body) ++ "\n"

-- §6.1 Signed anchor tag differential conformance cases
structure AnchorCase where
  id : String
  headers : List String
  body : Option (List String)

def rawTag (headers : List String) (body : Option (List String)) : String :=
  let h := String.intercalate "\n" headers
  match body with
  | none => h ++ "\n"
  | some bl => h ++ "\n\n" ++ String.intercalate "\n" bl ++ "\n"

def tagObjHeader : List String :=
  ["object 4444444444444444444444444444444444444444",
   "type commit",
   "tag v2.0.0",
   "tagger Alice <alice@example.org> 1795850000 +0000"]

def anchorCases : List AnchorCase := [
  ⟨"valid_both_trailers", tagObjHeader,
    some ["Release v2.0.0", "",
          "Bolt-Tree: blake3:" ++ treeHex,
          "Bolt-Commit: blake3:" ++ parentHex1]⟩,
  ⟨"valid_crlf_trailers", tagObjHeader,
    some ["Release v2.0.0\r", "\r",
          "Bolt-Tree: blake3:" ++ treeHex ++ "\r",
          "Bolt-Commit: blake3:" ++ parentHex1 ++ "\r"]⟩,
  ⟨"armor_spoof_pgp_ignored", tagObjHeader,
    some ["Release v2.0.0", "",
          "Bolt-Tree: blake3:" ++ treeHex,
          "-----BEGIN PGP SIGNATURE-----",
          "Bolt-Tree: blake3:" ++ parentHex2,
          "Bolt-Commit: blake3:" ++ parentHex2,
          "-----END PGP SIGNATURE-----"]⟩,
  ⟨"armor_spoof_ssh_ignored", tagObjHeader,
    some ["Plain signed tag",
          "-----BEGIN SSH SIGNATURE-----",
          "Bolt-Tree: blake3:" ++ parentHex2,
          "-----END SSH SIGNATURE-----"]⟩,
  ⟨"dup_bolt_tree_rejected", tagObjHeader,
    some ["Release v2.0.0",
          "Bolt-Tree: blake3:" ++ treeHex,
          "Bolt-Tree: blake3:" ++ treeHex]⟩,
  ⟨"dup_bolt_commit_rejected", tagObjHeader,
    some ["Release v2.0.0",
          "Bolt-Commit: blake3:" ++ parentHex1,
          "Bolt-Commit: blake3:" ++ parentHex2]⟩,
  ⟨"missing_tag_header_rejected",
    ["object 4444444444444444444444444444444444444444",
     "type commit",
     "tagger Alice <alice@example.org> 1795850000 +0000"],
    some ["Bolt-Tree: blake3:" ++ treeHex]⟩,
  ⟨"dup_tag_header_rejected",
    ["object 4444444444444444444444444444444444444444",
     "type commit",
     "tag v2.0.0",
     "tag v2.0.1",
     "tagger Alice <alice@example.org> 1795850000 +0000"],
    some ["Bolt-Tree: blake3:" ++ treeHex]⟩,
  ⟨"body_tag_line_isolated", tagObjHeader,
    some ["tag forged-in-body",
          "Bolt-Tree: blake3:" ++ treeHex]⟩
]

def emitAnchor (c : AnchorCase) : String :=
  let verdict :=
    match GitBolt.Anchor.parseAnchorTag c.headers c.body with
    | .error _ => "ERR"
    | .ok a =>
      let td := a.treeDigest.getD "-"
      let cd := a.commitDigest.getD "-"
      "OK " ++ a.innerName ++ " " ++ td ++ " " ++ cd
  "ANCHOR_CASE " ++ c.id ++ "\n"
    ++ "RAW " ++ esc (rawTag c.headers c.body) ++ "\n"
    ++ "ANCHOR_EXPECTED " ++ verdict ++ "\n"

-- §2.3 Pre-canonicalization commit header differential conformance cases (#148)
structure CommitHdrCase where
  id : String
  oidLen : Nat
  headers : List String

def sha1Tree : String := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
def sha1Par1 : String := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
def sha1Par2 : String := "cccccccccccccccccccccccccccccccccccccccc"

def commitHdrCases : List CommitHdrCase := [
  ⟨"valid_sha1_root", 40,
    ["tree " ++ sha1Tree,
     "author Alice <alice@example.org> 1795850000 +0000",
     "committer Alice <alice@example.org> 1795850000 +0000"]⟩,
  ⟨"valid_sha1_merge", 40,
    ["tree " ++ sha1Tree,
     "parent " ++ sha1Par1,
     "parent " ++ sha1Par2,
     "author Alice <alice@example.org> 1795850000 +0000",
     "committer Alice <alice@example.org> 1795850000 +0000"]⟩,
  ⟨"valid_sha256_root", 64,
    ["tree " ++ treeHex,
     "author Alice <alice@example.org> 1795850000 +0000",
     "committer Alice <alice@example.org> 1795850000 +0000"]⟩,
  ⟨"leading_continuation_rejected", 40,
    [" leading continuation",
     "tree " ++ sha1Tree,
     "author Alice <alice@example.org> 1795850000 +0000"]⟩,
  ⟨"author_before_tree_rejected", 40,
    ["author Alice <alice@example.org> 1795850000 +0000",
     "tree " ++ sha1Tree]⟩,
  ⟨"dup_tree_rejected", 40,
    ["tree " ++ sha1Tree,
     "tree " ++ sha1Par1,
     "author Alice <alice@example.org> 1795850000 +0000"]⟩,
  ⟨"non_contiguous_parent_rejected", 40,
    ["tree " ++ sha1Tree,
     "author Alice <alice@example.org> 1795850000 +0000",
     "parent " ++ sha1Par1]⟩,
  ⟨"empty_header_rejected", 40, []⟩
]

def emitCommitHdr (c : CommitHdrCase) : String :=
  let raw := if c.headers.isEmpty then "" else String.intercalate "\n" c.headers ++ "\n\nmsg\n"
  let verdict :=
    match GitBolt.CommitHeader.validateCommitHeaders c.oidLen c.headers with
    | .error _ => "ERR"
    | .ok (t, ps) =>
      let pstr := if ps.isEmpty then "-" else String.intercalate "," ps
      "OK " ++ t ++ " " ++ pstr
  "COMMIT_HDR_CASE " ++ c.id ++ "\n"
    ++ "OID_LEN " ++ toString c.oidLen ++ "\n"
    ++ "RAW " ++ esc raw ++ "\n"
    ++ "COMMIT_HDR_EXPECTED " ++ verdict ++ "\n"

-- §4 Digest-bound refname pin parser differential conformance cases (src/hex.rs)
structure PinCase where
  id : String
  refname : String

def pinCases : List PinCase := [
  ⟨"valid_plus_tag_pin", "v2.0.0+blake3-" ++ treeHex⟩,
  ⟨"valid_slash_ref_pin", "refs/tags/v2.0.0+blake3-" ++ treeHex⟩,
  ⟨"valid_dot_delim_pin", "release.blake3-" ++ parentHex1⟩,
  ⟨"valid_duplicate_identical_pins", "v2.0.0+blake3-" ++ treeHex ++ "+blake3-" ++ treeHex⟩,
  ⟨"plain_unpinned_tag", "v2.0.0"⟩,
  ⟨"descriptive_hyphenated_branch_allowed", "blake3-migrate-hashing-subsystem-to-new-streaming-api"⟩,
  ⟨"uppercase_prefix_apfs_alias_rejected", "v2.0.0+BLAKE3-" ++ treeHex⟩,
  ⟨"mixed_case_prefix_rejected", "refs/tags/Blake3-" ++ treeHex⟩,
  ⟨"bad_64char_uppercase_hex_rejected", "v2.0.0+blake3-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"⟩,
  ⟨"bad_64char_non_hex_rejected", "v2.0.0+blake3-zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"⟩,
  ⟨"truncated_hex_pin_rejected", "v2.0.0+blake3-deadbeef0123"⟩,
  ⟨"conflicting_pins_rejected", "v2.0.0+blake3-" ++ treeHex ++ "+blake3-" ++ parentHex1⟩,
  ⟨"misplaced_hyphen_pin_typo_rejected", "v2.0.0-blake3-" ++ treeHex⟩,
  ⟨"revspec_walk_caret_rejected", "v2.0.0+blake3-" ++ treeHex ++ "^"⟩,
  ⟨"revspec_walk_tilde_rejected", "v2.0.0+blake3-" ++ treeHex ++ "~1"⟩,
  ⟨"revspec_walk_range_rejected", "main..v2.0.0+blake3-" ++ treeHex⟩,
  ⟨"utf8_40byte_nonhyphen_rejected", "v2.0.0+blake3-" ++ String.ofList (List.replicate 20 'é')⟩,
  ⟨"utf8_64byte_hyphenated_rejected", "v2.0.0+blake3-" ++ String.ofList (List.replicate 31 'é') ++ "-x"⟩
]

def emitPin (c : PinCase) : String :=
  let verdict :=
    match GitBolt.Pin.extractPin c.refname with
    | .error _ => "ERR"
    | .ok none => "NONE"
    | .ok (some d) => "OK " ++ d
  "PIN_CASE " ++ c.id ++ "\n"
    ++ "RAW " ++ esc c.refname ++ "\n"
    ++ "PIN_EXPECTED " ++ verdict ++ "\n"

-- §6.2 Local collision Notebook differential conformance cases (src/notebook.rs)
structure NotebookCase where
  id : String
  raw : String

def notebookCases : List NotebookCase := [
  ⟨"valid_header_only", "# git-bolt-notebook-v1\n"⟩,
  ⟨"valid_mixed_sha1_sha256_comments_crlf",
    "# git-bolt-notebook-v1\r\n\r\n# comment\r\nblob\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\r\n"
    ++ "commit\t" ++ parentHex1 ++ "\t" ++ parentHex2 ++ "\n"⟩,
  ⟨"valid_idempotent_duplicate_row",
    "# git-bolt-notebook-v1\ntree\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"
    ++ "tree\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"⟩,
  ⟨"truncated_empty_file_rejected", ""⟩,
  ⟨"bad_header_rejected", "# wrong-header\nblob\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"⟩,
  ⟨"tag_kind_rejected", "# git-bolt-notebook-v1\ntag\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"⟩,
  ⟨"extra_tab_column_rejected", "# git-bolt-notebook-v1\nblob\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\textra\n"⟩,
  ⟨"uppercase_hex_rejected", "# git-bolt-notebook-v1\nblob\t" ++ sha1Tree ++ "\t"
    ++ "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"⟩,
  ⟨"internal_digest_collision_rejected",
    "# git-bolt-notebook-v1\nblob\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"
    ++ "blob\t" ++ sha1Tree ++ "\t" ++ parentHex1 ++ "\n"⟩,
  ⟨"internal_cross_type_collision_rejected",
    "# git-bolt-notebook-v1\nblob\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"
    ++ "tree\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"⟩
]

def kindStr : GitBolt.Notebook.ObjKind → String
  | .blob => "blob"
  | .tree => "tree"
  | .commit => "commit"
  | .tag => "tag"

def renderEntries (es : GitBolt.Notebook.Entries) : String :=
  let sorted := es.mergeSort (fun a b => a.1 ≤ b.1)
  if sorted.isEmpty then "-"
  else String.intercalate ";" (sorted.map fun (oid, (k, b3)) => kindStr k ++ "," ++ oid ++ "," ++ b3)

def emitNotebook (c : NotebookCase) : String :=
  let verdict :=
    match GitBolt.Notebook.parseNotebook c.raw with
    | .error _ => "ERR"
    | .ok entries => "OK " ++ toString entries.length ++ " " ++ renderEntries entries
  "NOTEBOOK_CASE " ++ c.id ++ "\n"
    ++ "RAW " ++ esc c.raw ++ "\n"
    ++ "NOTEBOOK_EXPECTED " ++ verdict ++ "\n"

structure NotebookMergeCase where
  id : String
  baseRaw : String
  obs : List (GitBolt.Notebook.ObjKind × String × String)

def baseNbRaw : String :=
  "# git-bolt-notebook-v1\nblob\t" ++ sha1Tree ++ "\t" ++ treeHex ++ "\n"

def notebookMergeCases : List NotebookMergeCase := [
  ⟨"clean_add_and_match_and_ignore_tag", baseNbRaw,
    [(.blob, sha1Tree, treeHex),
     (.commit, sha1Par1, parentHex1),
     (.tag, sha1Tree, parentHex2)]⟩,
  ⟨"existing_digest_collision_rejected", baseNbRaw,
    [(.commit, sha1Par1, parentHex1),
     (.blob, sha1Tree, parentHex1)]⟩,
  ⟨"existing_cross_type_collision_rejected", baseNbRaw,
    [(.tree, sha1Tree, treeHex)]⟩,
  ⟨"intra_batch_digest_collision_rejected", baseNbRaw,
    [(.commit, sha1Par1, parentHex1),
     (.commit, sha1Par1, parentHex2)]⟩,
  ⟨"intra_batch_cross_type_collision_rejected", baseNbRaw,
    [(.blob, sha1Par1, parentHex1),
     (.tree, sha1Par1, parentHex1)]⟩
]

def emitNotebookMerge (c : NotebookMergeCase) : String :=
  let base := match GitBolt.Notebook.parseNotebook c.baseRaw with | .ok e => e | .error _ => []
  let obsStr := String.intercalate ";" (c.obs.map fun (k, o, d) => kindStr k ++ "," ++ o ++ "," ++ d)
  let verdict :=
    match GitBolt.Notebook.mergeObservations base c.obs with
    | .error _ => "ERR"
    | .ok (nb', added, matched) =>
      "OK " ++ toString added ++ " " ++ toString matched ++ " " ++ toString nb'.length ++ " " ++ renderEntries nb'
  "NOTEBOOK_MERGE_CASE " ++ c.id ++ "\n"
    ++ "RAW " ++ esc c.baseRaw ++ "\n"
    ++ "OBS " ++ obsStr ++ "\n"
    ++ "NOTEBOOK_MERGE_EXPECTED " ++ verdict ++ "\n"

-- §6.3 Workflow-pin remote specifier security gate cases (src/pins/policy.rs)
structure RemoteSpecCase where
  id : String
  spec : String
  allowCustom : Bool

def remoteSpecCases : List RemoteSpecCase := [
  ⟨"valid_github_slug", "actions/checkout", false⟩,
  ⟨"valid_slug_dots_hyphens", "servil-software-factory/git-bolt.rs", false⟩,
  ⟨"empty_rejected", "", true⟩,
  ⟨"leading_dash_option_injection_rejected", "--upload-pack=evil", true⟩,
  ⟨"leading_dash_owner_rejected", "-owner/repo", true⟩,
  ⟨"leading_dash_repo_rejected", "owner/-repo", true⟩,
  ⟨"short_dash_flag_rejected", "-o", true⟩,
  ⟨"embedded_space_rejected", "actions/check out", true⟩,
  ⟨"embedded_newline_rejected", "actions/checkout\n", true⟩,
  ⟨"https_url_blocked_by_default", "https://github.com/actions/checkout", false⟩,
  ⟨"https_url_allowed_with_flag", "https://github.com/actions/checkout", true⟩,
  ⟨"file_url_blocked_by_default", "file:///etc/passwd", false⟩,
  ⟨"file_url_allowed_with_flag", "file:///srv/git/mirror", true⟩,
  ⟨"ssh_url_blocked_by_default", "ssh://git@example.org/repo", false⟩,
  ⟨"dotdot_owner_traversal_rejected", "../evil", true⟩,
  ⟨"dotdot_repo_traversal_rejected", "owner/..", true⟩,
  ⟨"extra_slash_rejected", "owner/repo/subpath", false⟩,
  ⟨"non_ascii_slug_rejected", "owner/répô", false⟩
]

def emitRemoteSpec (c : RemoteSpecCase) : String :=
  let verdict :=
    match GitBolt.Policy.validateRemoteSpec c.spec c.allowCustom with
    | .ok () => "OK"
    | .error _ => "ERR"
  "REMOTE_SPEC_CASE " ++ c.id ++ "\n"
    ++ "ALLOW_CUSTOM " ++ (if c.allowCustom then "true" else "false") ++ "\n"
    ++ "RAW " ++ esc c.spec ++ "\n"
    ++ "REMOTE_SPEC_EXPECTED " ++ verdict ++ "\n"

-- §2.2 Canonical tree encoding differential conformance cases (`encode_canonical_tree_oid`)
def hexDigit (n : Nat) : Char :=
  match n with
  | 0 => '0' | 1 => '1' | 2 => '2' | 3 => '3' | 4 => '4' | 5 => '5' | 6 => '6' | 7 => '7'
  | 8 => '8' | 9 => '9' | 10 => 'a' | 11 => 'b' | 12 => 'c' | 13 => 'd' | 14 => 'e' | _ => 'f'

def bytesToHex (bs : List Nat) : String :=
  String.ofList (bs.flatMap fun b => [hexDigit (b / 16), hexDigit (b % 16)])

def asciiBytes (s : String) : List Nat :=
  s.toList.map Char.toNat

def repByte (b n : Nat) : List Nat :=
  List.replicate n b

structure TreeCase where
  id : String
  entries : List GitBolt.Entry

def b3_11 : List Nat := repByte 0x11 32
def b3_22 : List Nat := repByte 0x22 32
def b3_33 : List Nat := repByte 0x33 32
def sha1_aa : List Nat := repByte 0xaa 20
def sha256_bb : List Nat := repByte 0xbb 32

def treeCases : List TreeCase := [
  ⟨"empty_tree", []⟩,
  ⟨"single_blob",
    [⟨asciiBytes "100644", asciiBytes "README.md", .blob b3_11⟩]⟩,
  ⟨"git_dir_sort_order_mixed_modes",
    [⟨asciiBytes "100644", asciiBytes "a-file", .blob b3_11⟩,
     ⟨asciiBytes "40000", asciiBytes "a", .tree b3_22⟩,
     ⟨asciiBytes "100755", asciiBytes "a0", .blob b3_33⟩,
     ⟨asciiBytes "120000", asciiBytes "link", .blob b3_11⟩]⟩,
  ⟨"gitlink_legacy_sha1_tag_01",
    [⟨asciiBytes "160000", asciiBytes "sub", .gitlinkLegacy sha1_aa⟩]⟩,
  ⟨"gitlink_asserted_blake3_tag_02",
    [⟨asciiBytes "160000", asciiBytes "sub", .gitlinkB3 b3_22⟩]⟩,
  ⟨"gitlink_legacy_sha256_tag_03",
    [⟨asciiBytes "160000", asciiBytes "sub", .gitlinkLegacySha256 sha256_bb⟩]⟩,
  ⟨"combined_all_target_kinds",
    [⟨asciiBytes "100644", asciiBytes "file.txt", .blob b3_11⟩,
     ⟨asciiBytes "40000", asciiBytes "pkg", .tree b3_22⟩,
     ⟨asciiBytes "160000", asciiBytes "sub-b3", .gitlinkB3 b3_33⟩,
     ⟨asciiBytes "160000", asciiBytes "sub-sha1", .gitlinkLegacy sha1_aa⟩,
     ⟨asciiBytes "160000", asciiBytes "sub-sha256", .gitlinkLegacySha256 sha256_bb⟩]⟩
]

def renderTreeEntrySpec (e : GitBolt.Entry) : String :=
  let modeStr := String.ofList (e.mode.map Char.ofNat)
  let nameStr := String.ofList (e.name.map Char.ofNat)
  let tgtStr :=
    match e.target with
    | .blob d => "blob:" ++ bytesToHex d
    | .tree d => "tree:" ++ bytesToHex d
    | .gitlinkLegacy s => "gl1:" ++ bytesToHex s
    | .gitlinkB3 d => "gl2:" ++ bytesToHex d
    | .gitlinkLegacySha256 s => "gl3:" ++ bytesToHex s
  modeStr ++ "," ++ nameStr ++ "," ++ tgtStr

def emitTree (c : TreeCase) : String :=
  let spec := if c.entries.isEmpty then "-" else String.intercalate ";" (c.entries.map renderTreeEntrySpec)
  "TREE_CASE " ++ c.id ++ "\n"
    ++ "TREE_ENTRIES " ++ spec ++ "\n"
    ++ "TREE_EXPECTED " ++ bytesToHex (GitBolt.canonicalTree c.entries) ++ "\n"

def linkCases (fmt : String) (n : Nat) : String :=
  let t := bytesToHex (repByte 0x10 n)
  let a := bytesToHex (repByte 0xab n)
  let b := bytesToHex (repByte 0xcd n)
  let render := fun (name : String) (tree : String) (parents claimed : List String) =>
    let line := "bolt-links blake3-v3 " ++ fmt ++ " t=" ++ t ++ ":" ++ treeHex
      ++ String.join (claimed.map (fun p => " p=" ++ p ++ ":" ++ parentHex1))
    let raw := rawCommit tree parents [author, committer, ⟨"bolt-links", [line]⟩] (some "links\n")
    "LINK_CASE " ++ fmt ++ "_" ++ name ++ "\nOID_LEN " ++ toString (2*n) ++ "\nRAW " ++ reprStr raw
      ++ "\nLINK_CURRENT " ++ toString (Links.current tree t parents claimed) ++ "\n"
  render "root" t [] [] ++ render "merge" t [a,b] [a,b] ++ render "swap" t [b,a] [a,b]
    ++ render "moved" a [b] [b] ++ render "reparent" t [a] [b] ++ render "repeat" t [b,b] [b]

def frontierCases : String :=
  -- Subject 1 is present in the store (`mayContain 1 = true`); subject 2 is absent (`mayContain 2 = false`).
  let mayContain : Nat → Bool := fun s => s == 1
  let render (name : String) (pending prior : List (Nat × Nat))
      (cuts : Nat) (used trial : Bool) : String :=
    let pSpec := if prior.isEmpty then "-"
      else String.intercalate "," (prior.map fun p => if p.1 == 1 then "present" else "absent")
    let exp := Frontier.needsReplay pending prior cuts used trial mayContain
    "FRONTIER_CASE " ++ name ++ "\n"
      ++ "FRONTIER_INPUT pending=" ++ toString pending.length
      ++ " prior=" ++ pSpec
      ++ " cuts=" ++ toString cuts
      ++ " used=" ++ toString used
      ++ " trial=" ++ toString trial ++ "\n"
      ++ "FRONTIER_EXPECTED " ++ toString exp ++ "\n"
  render "no_cuts_no_pending" [] [] 0 false false
    ++ render "pending_without_frontier_or_trial" [(1, 10)] [] 0 false false
    ++ render "pending_used_zero_cuts" [(1, 10)] [] 0 true false
    ++ render "pending_with_frontier" [(1, 10)] [] 1 true false
    ++ render "pending_with_coverage_trial" [(1, 10)] [] 0 false true
    ++ render "single_cut_prior_present" [] [(1, 10)] 1 true false
    ++ render "multi_cut_empty_prior" [] [] 2 true false
    ++ render "multi_cut_present_not_used" [] [(1, 10)] 2 false false
    ++ render "multi_cut_prior_absent" [] [(2, 20)] 2 true false
    ++ render "multi_cut_prior_present" [] [(1, 10)] 2 true false
    ++ render "multi_cut_prior_mixed" [] [(2, 20), (1, 10)] 2 true false

def v3MergetagCases : String :=
  let sha1Tree := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  let sha1P1 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  let sha1P2 := "cccccccccccccccccccccccccccccccccccccccc"
  let sha1NonParent := "dddddddddddddddddddddddddddddddddddddddd"
  let sha256Tree := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  let sha256P1 := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
  let sha256P2 := "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
  let sha256NonParent := "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
  let commonTagHdrs : List Header :=
    [⟨"type", ["type commit"]⟩,
     ⟨"tag", ["tag v1.0"]⟩,
     ⟨"tagger", ["tagger Alice <alice@example.org> 1795850000 +0000"]⟩]
  let sshSigHdr : Header :=
    ⟨"gpgsig", ["gpgsig -----BEGIN SSH SIGNATURE-----", " U1NIU0lHAAAA", " -----END SSH SIGNATURE-----"]⟩
  let sha1SignedTag : EmbeddedTag :=
    ⟨⟨"object", ["object " ++ sha1P2]⟩ :: commonTagHdrs,
     some ["signed release tag", "-----BEGIN SSH SIGNATURE-----", "U1NIU0lHAAAA", "-----END SSH SIGNATURE-----"]⟩
  let sha256CompatTag : EmbeddedTag :=
    ⟨⟨"object", ["object " ++ sha256P2]⟩ :: commonTagHdrs ++ [sshSigHdr],
     some ["signed release tag"]⟩
  let sha1EmptyTag : EmbeddedTag :=
    ⟨⟨"object", ["object " ++ sha1P2]⟩ :: commonTagHdrs,
     some ["-----BEGIN SSH SIGNATURE-----", "U1NIU0lHAAAA", "-----END SSH SIGNATURE-----"]⟩
  let sha256EmptyTag : EmbeddedTag :=
    ⟨⟨"object", ["object " ++ sha256P2]⟩ :: commonTagHdrs ++ [sshSigHdr],
     some []⟩
  let sha1NestedTag : EmbeddedTag :=
    ⟨[⟨"object", ["object " ++ sha1NonParent]⟩, ⟨"type", ["type tag"]⟩,
      ⟨"tag", ["tag outer"]⟩, ⟨"tagger", ["tagger Alice <alice@example.org> 1795850000 +0000"]⟩],
     some ["nested tag", "-----BEGIN PGP SIGNATURE-----", "AAAA", "-----END PGP SIGNATURE-----"]⟩
  let sha256NestedTag : EmbeddedTag :=
    ⟨[⟨"object", ["object " ++ sha256NonParent]⟩, ⟨"type", ["type tag"]⟩,
      ⟨"tag", ["tag outer"]⟩, ⟨"tagger", ["tagger Alice <alice@example.org> 1795850000 +0000"]⟩, sshSigHdr],
     some ["nested tag"]⟩
  let renderV3 (id : String) (rawTree : String) (pairs : List (String × String))
      (hs : List HeaderV3) (body : Option String) : String :=
    let rawHdrs := hs.map fun
      | .plain h => h
      | .mergetag t => renderRawMergetag t
    let raw := rawCommit rawTree (pairs.map (·.1)) rawHdrs body
    let exp := canonicalCommitV3 treeHex pairs hs body
    "V3_CASE " ++ id ++ "\n"
      ++ "TREE " ++ treeHex ++ "\n"
      ++ "PARENTS " ++ (if pairs.isEmpty then "-" else String.intercalate "," (pairs.map (·.2))) ++ "\n"
      ++ "RAW " ++ esc raw ++ "\n"
      ++ "V3_EXPECTED " ++ esc exp ++ "\n"
  renderV3 "sha1_signed_mergetag" sha1Tree [(sha1P1, parentHex1), (sha1P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha1SignedTag] (some "merge v1.0\n")
    ++ renderV3 "sha256_compat_signed_mergetag" sha256Tree [(sha256P1, parentHex1), (sha256P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha256CompatTag] (some "merge v1.0\n")
    ++ renderV3 "sha1_empty_mergetag" sha1Tree [(sha1P1, parentHex1), (sha1P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha1EmptyTag] (some "merge empty\n")
    ++ renderV3 "sha256_compat_empty_mergetag" sha256Tree [(sha256P1, parentHex1), (sha256P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha256EmptyTag] (some "merge empty\n")
    ++ renderV3 "sha1_nested_mergetag" sha1Tree [(sha1P1, parentHex1), (sha1P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha1NestedTag] (some "merge nested\n")
    ++ renderV3 "sha256_compat_nested_mergetag" sha256Tree [(sha256P1, parentHex1), (sha256P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha256NestedTag] (some "merge nested\n")
    ++ renderV3 "sha1_bodyless_mergetag" sha1Tree [(sha1P1, parentHex1), (sha1P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha1SignedTag] none
    ++ renderV3 "sha256_compat_bodyless_mergetag" sha256Tree [(sha256P1, parentHex1), (sha256P2, parentHex2)]
      [.plain author, .plain committer, .mergetag sha256CompatTag] none

def main : IO Unit := do
  IO.print (String.join (cases.map emit))
  IO.print (String.join (anchorCases.map emitAnchor))
  IO.print (String.join (commitHdrCases.map emitCommitHdr))
  IO.print (String.join (pinCases.map emitPin))
  IO.print (String.join (notebookCases.map emitNotebook))
  IO.print (String.join (notebookMergeCases.map emitNotebookMerge))
  IO.print (String.join (remoteSpecCases.map emitRemoteSpec))
  IO.print (String.join (treeCases.map emitTree))
  IO.print (linkCases "sha1" 20 ++ linkCases "sha256" 32)
  IO.print frontierCases
  IO.print v3MergetagCases

end GitBolt.L3

def main : IO Unit := GitBolt.L3.main
