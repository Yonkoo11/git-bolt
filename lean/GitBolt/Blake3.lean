import GitBolt.Bytes

/-!
# BLAKE3 in its `derive_key` mode

This is only here to compute the test vectors. Nothing is proved about it but the length of its
output, and the theorems hold for any hash function.
-/

namespace GitBolt.Blake3

def iv : Array UInt32 :=
  #[0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19]

def permutation : Array Nat := #[2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8]

def rotate (x n : UInt32) : UInt32 := (x >>> n) ||| (x <<< (32 - n))

def mix (s : Array UInt32) (a b c d : Nat) (x y : UInt32) : Array UInt32 :=
  let sa := s[a]! + s[b]! + x
  let sd := rotate (s[d]! ^^^ sa) 16
  let sc := s[c]! + sd
  let sb := rotate (s[b]! ^^^ sc) 12
  let sa := sa + sb + y
  let sd := rotate (sd ^^^ sa) 8
  let sc := sc + sd
  let sb := rotate (sb ^^^ sc) 7
  (((s.set! a sa).set! b sb).set! c sc).set! d sd

def round (s m : Array UInt32) : Array UInt32 :=
  let s := mix s 0 4 8 12 m[0]! m[1]!
  let s := mix s 1 5 9 13 m[2]! m[3]!
  let s := mix s 2 6 10 14 m[4]! m[5]!
  let s := mix s 3 7 11 15 m[6]! m[7]!
  let s := mix s 0 5 10 15 m[8]! m[9]!
  let s := mix s 1 6 11 12 m[10]! m[11]!
  let s := mix s 2 7 8 13 m[12]! m[13]!
  mix s 3 4 9 14 m[14]! m[15]!

/-- The first eight words of the output. -/
def compress (cv block : Array UInt32) (counter length flags : Nat) : Array UInt32 :=
  let s := cv ++ iv.extract 0 4 ++ #[UInt32.ofNat counter, UInt32.ofNat (counter / 2 ^ 32), UInt32.ofNat length, UInt32.ofNat flags]
  let (s, _) := (List.range 7).foldl (fun (s, m) _ => (round s m, permutation.map (m[·]!))) (s, block)
  (Array.range 8).map (fun i => s[i]! ^^^ s[i + 8]!)

def words (data : Array UInt8) (start count : Nat) : Array UInt32 :=
  (Array.range count).map fun i =>
    let byte (j : Nat) : UInt32 := (data.getD (start + 4 * i + j) 0).toUInt32
    byte 0 ||| (byte 1 <<< 8) ||| (byte 2 <<< 16) ||| (byte 3 <<< 24)

def chunk (key : Array UInt32) (data : Array UInt8) (index flags root : Nat) : Array UInt32 :=
  let blocks := max 1 ((data.size + 63) / 64)
  (List.range blocks).foldl (init := key) fun cv i =>
    let last := i + 1 = blocks
    let length := min 64 (data.size - 64 * i)
    let ends := (if i = 0 then 1 else 0) + (if last then 2 + root else 0)
    compress cv (words (data.extract (64 * i) (64 * i + length)) 0 16) index length (flags + ends)

partial def subtree (key : Array UInt32) (data : Array UInt8) (index flags root : Nat) : Array UInt32 :=
  if data.size ≤ 1024 then chunk key data index flags root
  else
    let left := 2 ^ Nat.log2 ((data.size - 1) / 1024)
    let a := subtree key (data.extract 0 (1024 * left)) index flags 0
    let b := subtree key (data.extract (1024 * left) data.size) (index + left) flags 0
    compress key (a ++ b) 0 64 (flags + 4 + root)

def deriveKey (context data : Bytes) : Bytes :=
  let key := subtree iv context.toArray 0 32 8
  let out := subtree key data.toArray 0 64 8
  (List.range 32).map fun i => (out.getD (i / 4) 0 >>> UInt32.ofNat (8 * (i % 4))).toUInt8

def hash : Hash := ⟨deriveKey, fun _ _ => by simp [deriveKey]⟩

end GitBolt.Blake3
