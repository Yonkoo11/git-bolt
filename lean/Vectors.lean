import Lean.Data.Json
import GitBolt

/-!
# The model computes the published vectors

This reads `vectors/b31.json` and compares every digest and exit code in it with what the definitions
that the theorems are about give, with BLAKE3 as the hash function. Tags and the names of refs are not
a part of the model. Run `lake exe vectors`.
-/

open GitBolt Lean

def field [FromJson α] (entry : Json) (name : String) : IO α := IO.ofExcept (entry.getObjValAs? α name)
def field? [FromJson α] (entry : Json) (name : String) : Option α := (entry.getObjValAs? α name).toOption

def unhex (text : String) : IO Bytes :=
  match fromHex (ascii text) with
  | some bytes => return bytes
  | none => throw (IO.userError s!"not hexadecimal: {text}")

def readRepository (doc : Json) : IO Repository := do
  let mut objects : Std.HashMap Bytes (String × Bytes) := {}
  for entry in ← field (α := Array Json) doc "objects" do
    let content ← match field? (α := String) entry "hex" with
      | some hex => unhex hex
      | none => pure (ascii (← field entry "text"))
    objects := objects.insert (← unhex (← field entry "id")) (← field entry "type", content)
  return ⟨if (← field (α := String) doc "format") = "sha1" then .sha1 else .sha256, (objects[·]?)⟩

/-- The digest of an object, and that of its files if it is a commit. No history here is longer than 100 commits. -/
def digests (r : Repository) (type : String) (id : Bytes) : Result (Bytes × Option Bytes) := do
  let H := Blake3.hash
  match type with
  | "blob" => return (H.apply fileContext (← r.get "blob" id), none)
  | "tree" => return ((← r.directory 4096 id).digest H, none)
  | _ =>
    let commit ← r.commit H 100 id
    let .mk files _ _ _ := commit
    return (commit.digest H, some (files.digest H))

def show' (digest : Bytes) : String := String.ofList (writeText digest 1)

def main : IO UInt32 := do
  let doc ← IO.ofExcept (Json.parse (← IO.FS.readFile "../vectors/b31.json"))
  let mut results : Array (String × Bool) := #[]
  for entry in ← field (α := Array Json) doc "digests" do
    let (digest, version, text) := (← unhex (← field entry "hex"), ← field (α := Nat) entry "version", ← field (α := String) entry "text")
    results := results.push (text, String.ofList (writeText digest version) == text && readText text.toList == some (digest, version))
  for text in ← field (α := Array String) doc "digests_refused" do
    results := results.push (s!"refused: {text}", (readText text.toList).all (·.2 != 1))
  for repository in ← field (α := Array Json) doc "repositories" do
    let r ← readRepository repository
    for entry in ← field (α := Array Json) repository "objects" do
      let type ← field (α := String) entry "type"
      if type = "tag" then continue
      let id ← field (α := String) entry "id"
      let same := match digests r type (← unhex id) with
        | .ok (digest, files) => field? entry "digest" == some (show' digest) && field? entry "files" == files.map show'
        | .error code => field? entry "exit" == some code
      results := results.push (s!"{type} {id} {(field? (α := String) entry "note").getD ""}", same)
  for (name, same) in results do
    if !same then IO.println s!"differs: {name}"
  let differ := (results.filter (!·.2)).size
  IO.println s!"{results.size} compared, {differ} differ"
  return if differ = 0 && results.size > 200 then 0 else 1
