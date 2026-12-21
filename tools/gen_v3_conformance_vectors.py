#!/usr/bin/env python3
"""Generate vectors/v3-conformance.json: malformed-record and verification cases for SPEC-v3.md.

Object IDs are computed here with hashlib, and v3 digests (H3) with the repo's pure-Python BLAKE3
(tools/blake3_ref.py, via gen_c9_vectors.py), not by running the Rust code. Expected outcomes are derived
from SPEC-v3.md sections 3-5 and 7. The spec does not fix status words or exit codes; those follow
`git bolt check --json`, `git bolt check --strict-v3` and `git bolt id --v3`.

Each object format has one object pool. A case names a target commit; objects a case treats as missing
are never in the pool. The base fixtures reuse the bytes of vectors/v3.json (root, child, plain, merge),
and the script checks that it reproduces their object IDs, canonical bytes and digests.
"""
import hashlib
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gen_c9_vectors import b3_commit, b3_tree, b3_blob, build_canonical_commit  # noqa: E402

PROFILE = "git-bolt-blake3-v3"
TOKEN = b"blake3-v3"
NATIVE_TAG = {"sha1": b"\x01", "sha256": b"\x03"}
PAIR = {"sha1": rb"[0-9a-f]{40}:[0-9a-f]{64}", "sha256": rb"[0-9a-f]{64}:[0-9a-f]{64}"}
ALICE = b"author Alice <alice@example.org> 1795850000 +0000\ncommitter Alice <alice@example.org> 1795850000 +0000\n"


class Malformed(Exception):
    pass


class Ambiguous(Exception):
    pass


def headers(raw: bytes):
    """Complete top-level header lines before the first blank line, each with: is a continuation next."""
    head = raw.split(b"\n\n", 1)[0].split(b"\n")
    return [(l, i + 1 < len(head) and head[i + 1].startswith(b" ")) for i, l in enumerate(head) if not l.startswith(b" ")]


GIT_TAG_SIG_MARKERS = (
    b"-----BEGIN PGP SIGNATURE-----",
    b"-----BEGIN PGP MESSAGE-----",
    b"-----BEGIN SIGNED MESSAGE-----",
    b"-----BEGIN SSH SIGNATURE-----",
)


def is_lower_git_oid_hex(b: bytes) -> bool:
    return len(b) in (40, 64) and all(c in b"0123456789abcdef" for c in b)


def split_header_blocks(header_bytes: bytes):
    blocks = []
    cur = []
    for line in header_bytes.split(b"\n"):
        if line.startswith(b" ") and cur:
            cur.append(line)
        else:
            if cur:
                blocks.append(cur)
            cur = [line]
    if cur:
        blocks.append(cur)
    return blocks


def strip_embedded_tag_sig(body: bytes) -> bytes:
    pos = 0
    while pos < len(body):
        tail = body[pos:]
        if any(tail.startswith(m) for m in GIT_TAG_SIG_MARKERS):
            return body[:pos]
        nl = body.find(b"\n", pos)
        if nl < 0:
            break
        pos = nl + 1
    return body


def canonicalize_mergetag_v3(block_lines: list, parent_map: dict) -> bytes:
    unfolded_lines = [block_lines[0][len(b"mergetag "):]] + [
        l[1:] if l.startswith(b" ") else l for l in block_lines[1:]
    ]
    embedded = b"\n".join(unfolded_lines) + b"\n"
    sep_pos = embedded.find(b"\n\n")
    if sep_pos >= 0:
        tag_hdr, tag_body = embedded[:sep_pos], embedded[sep_pos + 2:]
    else:
        tag_hdr, tag_body = embedded[:-1], None

    canon_tag = bytearray()
    for sub in split_header_blocks(tag_hdr):
        first = sub[0]
        if first.startswith((b"gpgsig ", b"gpgsig-sha256 ")):
            continue
        if len(sub) == 1 and first.startswith(b"object "):
            oid_hex = first[len(b"object "):]
            if oid_hex in parent_map:
                canon_tag += b"object " + parent_map[oid_hex] + b"\n"
            elif not is_lower_git_oid_hex(oid_hex):
                canon_tag += first + b"\n"
            continue
        canon_tag += b"\n".join(sub) + b"\n"

    if tag_body is not None:
        canon_tag += b"\n" + strip_embedded_tag_sig(tag_body)

    folded_src = bytes(canon_tag[:-1]) if canon_tag.endswith(b"\n") else bytes(canon_tag)
    lines = folded_src.split(b"\n")
    return b"mergetag " + lines[0] + b"".join(b"\n " + l for l in lines[1:])


def build_canonical_commit_v3(tree_h3: bytes, parent_oids: list, parent_h3s: list, raw: bytes) -> bytes:
    parent_map = {}
    for p, h in zip(parent_oids, parent_h3s):
        parent_map.setdefault(p.encode(), h.hex().encode())
    pos = raw.find(b"\n\n")
    if pos >= 0:
        header, body = raw[:pos], raw[pos + 2:]
    else:
        header, body = raw, None
    out = bytearray(b"tree " + tree_h3.hex().encode() + b"\n")
    for p in parent_h3s:
        out += b"parent " + p.hex().encode() + b"\n"
    stripped = (b"tree ", b"parent ", b"bolt-tree ", b"bolt-parent ", b"bolt-gitlink ",
                b"signet-tree ", b"signet-parent ", b"gpgsig ", b"gpgsig-sha256 ")
    kept_any = False
    for block in split_header_blocks(header):
        first = block[0]
        if first.startswith(stripped) or recognized(first):
            continue
        if first.startswith(b"mergetag "):
            out += canonicalize_mergetag_v3(block, parent_map) + b"\n"
            kept_any = True
            continue
        out += b"\n".join(block) + b"\n"
        kept_any = True
    if body is not None:
        out += b"\n" + body
    elif (kept_any or parent_h3s) and out.endswith(b"\n"):
        del out[-1]
    return bytes(out)


def recognized(line: bytes) -> bool:
    return line == b"bolt-links " + TOKEN or line.startswith(b"bolt-links " + TOKEN + b" ")


def parse_links(raw: bytes):
    """SPEC-v3 section 3. Returns (records, unsupported tokens); raises Malformed."""
    recs, unsupported = [], []
    for line, cont in headers(raw):
        if line != b"bolt-links" and not line.startswith(b"bolt-links "):
            continue
        token = line[len(b"bolt-links "):].split(b" ", 1)[0]
        if not token or any(c < 0x21 or c > 0x7E for c in token):
            raise Malformed("algorithm token")
        if token != TOKEN:
            unsupported.append(token.decode())
            continue
        if cont:
            raise Malformed("continuation")
        m = re.match(rb"bolt-links blake3-v3 (sha1|sha256) ", line)
        if not m:
            raise Malformed("source format")
        fmt = m.group(1)
        p = PAIR[fmt.decode()]
        m = re.fullmatch(rb"bolt-links blake3-v3 " + fmt + rb" t=(" + p + rb")((?: p=" + p + rb")*)((?: g=" + p + rb")*)", line)
        if not m:
            raise Malformed("grammar")

        def pair(b):
            o, d = b.split(b":")
            return o.decode(), d.decode()
        gs = [pair(x) for x in m.group(3).split(b" g=")[1:]]
        keys = [bytes.fromhex(g[0]) for g in gs]
        if any(a >= b for a, b in zip(keys, keys[1:])):
            raise Malformed("g order")
        recs.append({"fmt": fmt.decode(), "t": pair(m.group(1)), "p": [pair(x) for x in m.group(2).split(b" p=")[1:]], "g": gs})
    return recs, unsupported


def legacy(raw: bytes):
    """The released bolt-tree / bolt-parent / bolt-gitlink stamp (SPEC.md section 3.1), as written by this script."""
    lines = [l.split(b" ") for l, _ in headers(raw) if l.startswith((b"bolt-tree ", b"bolt-parent ", b"bolt-gitlink "))]
    if not lines:
        return None
    tree = [(f[2].decode(), f[3].decode()) for f in lines if f[0] == b"bolt-tree"]
    return {"tree": tree[0], "parents": [f[2].decode() for f in lines if f[0] == b"bolt-parent"],
            "gitlinks": {f[2].decode(): f[3].decode() for f in lines if f[0] == b"bolt-gitlink"}}


class Store:
    def __init__(self, fmt: str):
        self.fmt = fmt
        self.oid_len = hashlib.new(fmt).digest_size
        self.objects = {}
        self.cache = {}

    def put(self, kind: str, raw: bytes) -> str:
        oid = hashlib.new(self.fmt, f"{kind} {len(raw)}\0".encode() + raw).hexdigest()
        self.objects[oid] = (kind, raw)
        return oid

    def tree(self, *entries) -> str:
        return self.put("tree", b"".join(mode + b" " + name + b"\x00" + bytes.fromhex(oid) for mode, name, oid in entries))

    def kind(self, oid: str):
        return self.objects.get(oid, (None, None))[0]

    def fields(self, oid: str):
        lines = self.objects[oid][1].split(b"\n\n", 1)[0].split(b"\n")
        return lines[0][5:].decode(), [l[7:].decode() for l in lines[1:] if l.startswith(b"parent ")]

    def entries(self, oid: str):
        raw, i = self.objects[oid][1], 0
        while i < len(raw):
            sp = raw.index(b" ", i)
            nul = raw.index(b"\x00", sp)
            yield raw[i:sp], raw[sp + 1:nul], raw[nul + 1:nul + 1 + self.oid_len].hex()
            i = nul + 1 + self.oid_len

    def tree_digest(self, oid: str, gmap: dict) -> str:
        """Tree3(T, G): SPEC.md section 2.2, a gitlink in G encodes 0x02 || asserted digest (SPEC-v3 section 4)."""
        out = b""
        for mode, name, target in self.entries(oid):
            mode = mode.lstrip(b"0") or b"0"
            if mode == b"40000":
                tagged = bytes.fromhex(self.tree_digest(target, gmap))
            elif mode == b"160000":
                tagged = b"\x02" + bytes.fromhex(gmap[target]) if target in gmap else NATIVE_TAG[self.fmt] + bytes.fromhex(target)
            else:
                tagged = b3_blob(self.objects[target][1])
            out += mode + b" " + name + b"\x00" + tagged
        return b3_tree(out).hex()

    def gitlinks(self, oid: str) -> set:
        found = set()
        for mode, _, target in self.entries(oid):
            mode = mode.lstrip(b"0")
            if mode == b"160000":
                found.add(target)
            elif mode == b"40000":
                found |= self.gitlinks(target)
        return found

    def gmap(self, oid: str) -> dict:
        """SPEC-v3 section 4: the unique G of well-formed native records on X naming X's tree, else an applicable legacy map."""
        raw = self.objects[oid][1]
        tree, _ = self.fields(oid)
        recs, _ = parse_links(raw)
        maps = {tuple(r["g"]) for r in recs if r["fmt"] == self.fmt and r["t"][0] == tree}
        if len(maps) > 1:
            raise Ambiguous(oid)
        if maps:
            return dict(maps.pop())
        leg = legacy(raw)
        return dict(leg["gitlinks"]) if leg and leg["tree"][0] == tree else {}

    def h3(self, oid: str) -> str:
        if ("h3", oid) not in self.cache:
            raw = self.objects[oid][1]
            tree, parents = self.fields(oid)
            canon = build_canonical_commit_v3(bytes.fromhex(self.tree_digest(tree, self.gmap(oid))),
                                              parents,
                                              [bytes.fromhex(self.h3(p)) for p in parents],
                                              raw)
            self.cache[("h3", oid)] = (b3_commit(canon).hex(), canon)
        return self.cache[("h3", oid)][0]

    def h1(self, oid: str) -> str:
        """SPEC.md H1: bolt-links lines stay as ordinary bytes."""
        raw = self.objects[oid][1]
        tree, parents = self.fields(oid)
        leg = legacy(raw)
        gm = dict(leg["gitlinks"]) if leg and leg["tree"][0] == tree else {}
        canon = build_canonical_commit(bytes.fromhex(self.tree_digest(tree, gm)), [bytes.fromhex(self.h1(p)) for p in parents], raw)
        return b3_commit(canon).hex()

    def record(self, tree: str, parents: list, gmap: dict) -> bytes:
        """The one record a SPEC-v3 section 6 writer emits."""
        out = b"bolt-links blake3-v3 " + self.fmt.encode() + b" t=" + tree.encode() + b":" + self.tree_digest(tree, gmap).encode()
        for p in parents:
            out += b" p=" + p.encode() + b":" + self.h3(p).encode()
        for k in sorted(gmap, key=bytes.fromhex):
            out += b" g=" + k.encode() + b":" + gmap[k].encode()
        return out

    def commit(self, tree: str, parents: list, extra: bytes, body: bytes) -> str:
        return self.put("commit", b"tree " + tree.encode() + b"\n" + b"".join(b"parent " + p.encode() + b"\n" for p in parents) + ALICE + extra + body)

    def stamped(self, tree: str, parents: list, body: bytes, gmap=None) -> str:
        return self.commit(tree, parents, self.record(tree, parents, gmap or {}) + b"\n", body)

    # ---- outcome (SPEC-v3 sections 3 and 5) ----
    def contradiction(self, oid: str) -> bool:
        raw = self.objects[oid][1]
        recs, _ = parse_links(raw)
        seen = {}
        for r in recs:
            if r["fmt"] != self.fmt:
                continue
            gm = dict(r["g"])
            claims = [(("tree", r["t"][0], tuple(r["g"])), r["t"][1])] + [(("commit", o), d) for o, d in r["p"] + r["g"]]
            for key, d in claims:
                if seen.setdefault(key, d) != d:
                    return True
            if self.kind(r["t"][0]) == "tree" and self.tree_digest(r["t"][0], gm) != r["t"][1]:
                return True
            for o, d in r["p"] + r["g"]:
                if self.kind(o) == "commit" and self.h3(o) != d:
                    return True
        leg = legacy(raw)
        tree, parents = self.fields(oid)
        if leg and leg["tree"][0] == tree:
            if self.tree_digest(tree, leg["gitlinks"]) != leg["tree"][1] or [self.h1(p) for p in parents] != leg["parents"]:
                return True
        return False

    def ancestry(self, oid: str):
        todo, seen = [oid], []
        while todo:
            o = todo.pop()
            if o in seen or self.kind(o) != "commit":
                continue
            seen.append(o)
            todo.extend(self.fields(o)[1])
        return seen

    def outcome(self, oid: str) -> dict:
        raw = self.objects[oid][1]
        tree, parents = self.fields(oid)
        fail = lambda code, status: {"check_exit": code, "status": status, "v3": None, "strict_v3_exit": code, "v3_digest": None}
        try:
            recs, unsupported = parse_links(raw)
        except Malformed:
            return fail(1, "malformed")
        native = [r for r in recs if r["fmt"] == self.fmt]
        for r in native:
            if self.kind(r["t"][0]) not in (None, "tree") or any(self.kind(o) not in (None, "commit") for o, _ in r["p"] + r["g"]):
                return fail(1, "malformed")
            if self.kind(r["t"][0]) == "tree" and {g for g, _ in r["g"]} - self.gitlinks(r["t"][0]):
                return fail(1, "malformed")
        if any(self.contradiction(o) for o in self.ancestry(oid)):
            return fail(2, "digest_mismatch")
        try:
            self.gmap(oid)
            ambiguous = False
        except Ambiguous:
            ambiguous = True
        current = len(recs) == 1 and recs[0]["fmt"] == self.fmt and recs[0]["t"][0] == tree and [o for o, _ in recs[0]["p"]] == parents
        named = {o for r in native for o, _ in r["p"]}
        v3 = {
            "status": "none" if not recs else ("verified" if current else "copied"),
            "records": len(recs),
            "current": current,
            "tree": "ambiguous" if ambiguous else ("verified" if any(r["t"][0] == tree for r in native) else "uncovered"),
            "parents": [("verified" if self.kind(p) == "commit" else "unchecked") if p in named else "uncovered" for p in parents],
            "ambiguous": ambiguous,
        }
        leg = legacy(raw)
        if leg:
            status = "verified" if leg["tree"][0] == tree else "stale"
        elif current:
            status = "verified"
        elif recs:
            status = "stale"
        elif unsupported:
            status = "unsupported"
        else:
            status = "absent"
        return {"check_exit": 0, "status": status, "v3": v3, "strict_v3_exit": 0 if current else 1,
                "v3_digest": None if ambiguous else self.h3(oid)}


def flip(hexs: bytes) -> bytes:
    return hexs[:-1] + (b"0" if hexs[-1:] != b"0" else b"1")


def child_record(fmt: str) -> bytes:
    """The record of the vectors/v3.json child example in `fmt`, used as a copied foreign-format record."""
    s = Store(fmt)
    tree = s.tree((b"100644", b"hello.txt", s.put("blob", b"hello git-bolt\n")))
    child = s.stamped(tree, [s.stamped(tree, [], b"\nroot commit\n")], b"\nchild\n")
    return [l for l, _ in headers(s.objects[child][1]) if l.startswith(b"bolt-links")][0]


def build(fmt: str):
    s = Store(fmt)
    L = 2 * s.oid_len
    hello = s.put("blob", b"hello git-bolt\n")
    side_blob = s.put("blob", b"side\n")
    T = s.tree((b"100644", b"hello.txt", hello))
    T2 = s.tree((b"100644", b"hello.txt", hello), (b"100644", b"side.txt", side_blob))
    n = {}
    n["root"] = s.stamped(T, [], b"\nroot commit\n")
    n["child"] = s.stamped(T, [n["root"]], b"\nchild\n")
    n["plain"] = s.commit(T, [], b"", b"\nno trailing newline")
    n["merge"] = s.stamped(T, [n["child"], n["plain"]], b"\nmerge\n")
    n["side"] = s.stamped(T2, [n["root"]], b"\nside\n")
    C = s.objects[n["child"]][1]
    rec = [l for l, _ in headers(C) if l.startswith(b"bolt-links")][0]
    t_pair = re.search(rb" t=(\S+)", rec).group(1)
    p_pair = re.search(rb" p=(\S+)", rec).group(1)
    toid, tdig = t_pair.split(b":")
    poid, pdig = p_pair.split(b":")
    sub = lambda raw, new: raw.replace(rec, new, 1)
    other_fmt = "sha256" if fmt == "sha1" else "sha1"

    malformed = [
        ("trailing_space", "A trailing space after the last field", sub(C, rec + b" ")),
        ("double_space", "Two spaces before t=", sub(C, rec.replace(b" t=", b"  t="))),
        ("uppercase_digest", "Uppercase hex in the tree digest", sub(C, rec.replace(tdig, tdig.upper()))),
        ("tab_separator", "A tab instead of the space before t=", sub(C, rec.replace(b" t=", b"\tt="))),
        ("carriage_return", "A CR before the LF", sub(C, rec + b"\r")),
        ("uppercase_format", "Source format written in uppercase", sub(C, rec.replace(b" " + fmt.encode() + b" ", b" " + fmt.upper().encode() + b" "))),
        ("width_of_other_format", f"Native {fmt} IDs under a record declared {other_fmt}", sub(C, rec.replace(b" " + fmt.encode() + b" ", b" " + other_fmt.encode() + b" "))),
        ("extra_field", "An unknown x= field after the parents", sub(C, rec + b" x=" + p_pair)),
        ("parent_before_tree", "p= before t=", sub(C, b"bolt-links blake3-v3 " + fmt.encode() + b" p=" + p_pair + b" t=" + t_pair)),
        ("abbreviated_oid", "Abbreviated tree ID", sub(C, rec.replace(b"t=" + toid, b"t=" + toid[:12]))),
        ("missing_tree", "No t= field", sub(C, rec.replace(b" t=" + t_pair, b""))),
        ("continuation_line", "A continuation line after the record", sub(C, rec + b"\n continued")),
        ("bare_header_next_to_valid_record", "A valid record plus a bare bolt-links header", sub(C, rec + b"\nbolt-links")),
        ("empty_algorithm_token", "Two spaces after bolt-links, so the algorithm token is empty", sub(C, rec.replace(b"bolt-links ", b"bolt-links  "))),
    ]
    # gitlink fixtures: a tree with a gitlink to the local root commit
    TG = s.tree((b"100644", b"hello.txt", hello), (b"160000", b"sub", n["root"]))
    rg = s.h3(n["root"])
    n["gitlink"] = s.stamped(TG, [n["root"]], b"\nasserted gitlink\n", {n["root"]: rg})
    GR = s.objects[n["gitlink"]][1]
    grec = [l for l, _ in headers(GR) if l.startswith(b"bolt-links")][0]
    g_pair = re.search(rb" g=(\S+)", grec).group(1)
    malformed += [
        ("gitlink_before_parent", "g= before p=", GR.replace(grec, re.sub(rb"( p=\S+)( g=\S+)", rb"\2\1", grec))),
        ("duplicate_gitlink", "The same g= entry twice, so the map is not strictly sorted", GR.replace(grec, grec + b" g=" + g_pair)),
    ]

    head, body = C.split(b"\n\n", 1)
    hl = head.split(b"\n")
    without = b"\n".join(l for l in hl if l != rec)
    M = s.objects[n["merge"]][1]
    mpar = re.findall(rb"^parent (\S+)$", M, re.M)
    orec = child_record(other_fmt)
    verification = [
        ("3", "record_before_author", "The record placed before author is still a complete top-level header", b"\n".join([hl[0], hl[1], rec] + hl[2:4]) + b"\n\n" + body),
        ("3", "record_only_inside_mergetag", "A record inside a mergetag continuation is not a header of this commit",
         without + b"\nmergetag object " + poid + b"\n type commit\n " + rec + b"\n\n" + body),
        ("3", "record_only_in_message", "A record in the message is not a header", without + b"\n\n" + rec + b"\n" + body),
        ("3", "unknown_algorithm_token", "Another algorithm token is unsupported and kept as ordinary bytes in H3", sub(C, rec.replace(b"blake3-v3", b"blake3-v4"))),
        ("5", "duplicate_identical_record", "Two byte-identical records agree once but are not writer form", sub(C, rec + b"\n" + rec)),
        ("5", "extra_record_of_other_format", f"A {other_fmt} record copied next to the native one gives no direct coverage", sub(C, rec + b"\n" + orec)),
        ("5", "same_tree_new_parent", "Parent replaced, record copied: tree still checked, new parent uncovered", C.replace(b"parent " + poid, b"parent " + n["side"].encode())),
        ("5", "new_tree_same_parent", "Tree replaced, record copied: parent still checked, new tree uncovered", C.replace(b"tree " + toid, b"tree " + T2.encode(), 1)),
        ("5", "merge_parents_reordered", "Merge parents swapped, record copied", M.replace(b"parent " + mpar[0] + b"\nparent " + mpar[1], b"parent " + mpar[1] + b"\nparent " + mpar[0])),
        ("5", "merge_parent_dropped", "Second merge parent removed, record copied", M.replace(b"parent " + mpar[1] + b"\n", b"")),
        ("5", "merge_parent_added", "Third parent added, record copied", M.replace(b"parent " + mpar[1] + b"\n", b"parent " + mpar[1] + b"\nparent " + n["root"].encode() + b"\n")),
        ("5", "author_and_message_changed", "Only author name and message change: links still match", C.replace(b"Alice <alice", b"Mallory <alice").replace(b"\n\nchild", b"\n\nreworded")),
        ("5", "tree_digest_altered", "One hex digit of the tree digest changed", sub(C, rec.replace(tdig, flip(tdig)))),
        ("5", "parent_digest_altered", "One hex digit of the parent digest changed", sub(C, rec.replace(pdig, flip(pdig)))),
        ("5", "two_records_disagree", "A second record names the same parent with another digest", sub(C, rec + b"\n" + rec.replace(pdig, flip(pdig)))),
        ("5", "altered_digest_on_copied_record", "A copied, non-current record with an altered tree digest still contradicts",
         C.replace(b"parent " + poid, b"parent " + n["side"].encode()).replace(rec, rec.replace(tdig, flip(tdig)))),
        ("5", "gitlink_not_in_tree", "g= names a commit that is no gitlink of the named tree", sub(C, rec + b" g=" + g_pair)),
        ("5", "tree_names_a_blob", "t= names a blob", sub(C, rec.replace(b"t=" + toid, b"t=" + hello.encode()))),
        ("5", "parent_names_a_tree", "p= names a tree", sub(C, rec.replace(b"p=" + poid, b"p=" + toid))),
        ("5", "extra_parent_claim_for_missing_object", "An extra p= for an object that is not in the store", sub(C, rec + b" p=" + b"1" * L + b":" + pdig)),
    ]
    bad = s.put("commit", sub(C, rec.replace(pdig, flip(pdig))))
    tmp_parents = [bad]
    verification.append(("5", "child_of_contradicting_commit", "A correct stamp on top of a commit whose own record contradicts",
                         None, s.stamped(T, tmp_parents, b"\nchild of bad\n")))
    verification.append(("3", "gitlink_agrees_with_parent_role", "The root is both p= and g= with the same digest", None, n["gitlink"]))
    wrong = flip(rg.encode()).decode()
    line = b"bolt-links blake3-v3 " + fmt.encode() + b" t=" + TG.encode() + b":" + s.tree_digest(TG, {n["root"]: wrong}).encode() \
        + b" p=" + n["root"].encode() + b":" + rg.encode() + b" g=" + n["root"].encode() + b":" + wrong.encode()
    verification.append(("3", "gitlink_disagrees_with_parent_role", "The root is p= and g= with different digests", None,
                         s.commit(TG, [n["root"]], line + b"\n", b"\nconflicting roles\n")))
    # submodule commit Z is not in the store
    Z = "ab" * s.oid_len
    dz = bytes(range(32)).hex()
    TZ = s.tree((b"100644", b"hello.txt", hello), (b"160000", b"sub", Z))
    r1 = b"bolt-links blake3-v3 " + fmt.encode() + b" t=" + TZ.encode() + b":" + s.tree_digest(TZ, {Z: dz}).encode() + b" g=" + Z.encode() + b":" + dz.encode()
    r2 = b"bolt-links blake3-v3 " + fmt.encode() + b" t=" + TZ.encode() + b":" + s.tree_digest(TZ, {}).encode()
    verification.append(("4", "two_gitlink_maps_for_one_tree", "Two self-consistent records for the same tree, with and without g=: no definitive H3",
                         None, s.commit(TZ, [], r1 + b"\n" + r2 + b"\n", b"\nambiguous\n")))
    # mixed generations (section 7)
    leg_tree = lambda t, gm: b"bolt-tree blake3 " + t.encode() + b" " + s.tree_digest(t, gm).encode() + b"\n"
    leg_git = b"bolt-gitlink blake3 " + Z.encode() + b" " + dz.encode() + b"\n"
    l1 = s.commit(TZ, [], leg_tree(TZ, {Z: dz}) + leg_git, b"\nlegacy root\n")
    l2 = s.commit(TZ, [l1], leg_tree(TZ, {Z: dz}) + b"bolt-parent blake3 " + s.h1(l1).encode() + b"\n" + leg_git, b"\nlegacy child\n")
    v = s.stamped(TZ, [l2], b"\nv3 child of legacy\n")
    l3 = s.commit(TZ, [v], leg_tree(TZ, {Z: dz}) + b"bolt-parent blake3 " + s.h1(v).encode() + b"\n" + leg_git, b"\nlegacy child of v3\n")
    l4 = s.commit(TZ, [v], leg_tree(TZ, {Z: dz}) + b"bolt-parent blake3 " + s.h3(v).encode() + b"\n" + leg_git, b"\nlegacy child of v3 with an H3 parent\n")
    verification += [
        ("7", "legacy_root_with_asserted_gitlink", "Legacy stamp: H3 uses the legacy gitlink map", None, l1),
        ("7", "legacy_child", "Legacy child of a legacy root", None, l2),
        ("7", "v3_child_of_legacy", "v3 record whose parent carries only a legacy stamp", None, v),
        ("7", "legacy_child_of_v3", "Legacy child: bolt-parent is H1 of the v3 parent", None, l3),
        ("7", "legacy_child_of_v3_with_h3_parent", "Legacy child whose bolt-parent wrongly uses H3", None, l4),
    ]
    # SPEC-v3 §4: signed mergetag parity between SHA-1 trailing signature and Git compat SHA-256 gpgsig header
    if fmt == "sha1":
        mt_block = (
            b"mergetag object " + poid + b"\n"
            b" type commit\n"
            b" tag v1.0\n"
            b" tagger Alice <alice@example.org> 1795850000 +0000\n"
            b" \n"
            b" signed release tag\n"
            b" -----BEGIN SSH SIGNATURE-----\n"
            b" U1NIU0lHAAAA\n"
            b" -----END SSH SIGNATURE-----\n"
        )
    else:
        mt_block = (
            b"mergetag object " + poid + b"\n"
            b" type commit\n"
            b" tag v1.0\n"
            b" tagger Alice <alice@example.org> 1795850000 +0000\n"
            b" gpgsig -----BEGIN SSH SIGNATURE-----\n"
            b"  U1NIU0lHAAAA\n"
            b"  -----END SSH SIGNATURE-----\n"
            b" \n"
            b" signed release tag\n"
        )
    verification.append((
        "4", "mergetag_cross_format_parity",
        "Signed mergetag in SHA-1 trailing form and Git compat SHA-256 gpgsig form share identical H3 digest",
        without + b"\n" + mt_block + b"\n" + body,
    ))
    return s, n, malformed, verification


def cases(s: Store, malformed, verification):
    out_m, out_v = [], []
    for cid, desc, raw in malformed:
        oid = s.put("commit", raw)
        e = s.outcome(oid)
        assert e["status"] == "malformed", f"{s.fmt} {cid}: {e}"
        out_m.append({"id": cid, "section": "3", "description": desc, "target_oid": oid, "expected": e})
    for item in verification:
        sec, cid, desc, raw = item[:4]
        oid = item[4] if raw is None else s.put("commit", raw)
        out_v.append({"id": cid, "section": sec, "description": desc, "target_oid": oid, "expected": s.outcome(oid)})
    return out_m, out_v


def main():
    root = pathlib.Path(__file__).parent.parent
    published = json.loads((root / "vectors" / "v3.json").read_text())["examples"]
    doc_formats = {}
    for fmt in ("sha1", "sha256"):
        s, n, malformed, verification = build(fmt)
        for name in ("root", "child", "plain", "merge"):
            ex = published[fmt][name]
            assert n[name] == ex["oid"], f"{fmt} {name}: object ID differs from vectors/v3.json"
            assert s.h3(n[name]) == ex["example_commit_digest"], f"{fmt} {name}: digest differs from vectors/v3.json"
            assert s.cache[("h3", n[name])][1].hex() == ex["example_canonical_hex"], f"{fmt} {name}: canonical bytes differ"
        m, v = cases(s, malformed, verification)
        doc_formats[fmt] = {"objects": [{"oid": o, "kind": k, "raw_hex": r.hex()} for o, (k, r) in s.objects.items()],
                            "malformed_records": m, "verification": v}
    for a, b in zip(doc_formats["sha1"]["verification"], doc_formats["sha256"]["verification"]):
        assert a["id"] == b["id"] and {k: v for k, v in a["expected"].items() if k != "v3_digest"} == {k: v for k, v in b["expected"].items() if k != "v3_digest"}, a["id"]
        if a["id"] == "mergetag_cross_format_parity":
            assert a["expected"]["v3_digest"] == b["expected"]["v3_digest"], "mergetag cross-format H3 parity failed"
    doc = {
        "schema_version": 1,
        "profile": PROFILE,
        "header_algorithm_token": TOKEN.decode(),
        "description": "Malformed bolt-links records and SPEC-v3 sections 3-5 and 7 verification cases. Each format has one object pool; "
                       "a case names a target commit, and objects a case treats as missing are absent from the pool. `expected` uses the "
                       "field names of `git bolt check --json`; `strict_v3_exit` is the exit code of `git bolt check --strict-v3`; "
                       "`v3_digest` is the output of `git bolt id --v3`, or null when no v3 digest is defined. Generated by "
                       "tools/gen_v3_conformance_vectors.py.",
        "formats": doc_formats,
    }
    path = root / "vectors" / "v3-conformance.json"
    path.write_text(json.dumps(doc, indent=2) + "\n")
    counts = {f: (len(d["malformed_records"]), len(d["verification"]), len(d["objects"])) for f, d in doc_formats.items()}
    print(f"wrote {path.relative_to(root)}: {counts} (malformed, verification, objects)")


if __name__ == "__main__":
    main()
