#!/usr/bin/env python3
"""The test vectors for SPEC.md, made by a second implementation of it.

This follows SPEC.md and nothing else. It shares no code with `git-bolt`, which is written in
Rust, and gets BLAKE3 from tools/blake3_ref.py. `python3 tools/gen_b31_vectors.py` writes
vectors/b31.json; with `--check` it only compares that file with what it would write.

It calls itself for each directory and each parent, so it is not made for a history of many
thousand commits.
"""
import hashlib
import json
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import blake3_ref

sys.setrecursionlimit(20_000)
ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz"
# Section 9: how many bytes there can be in whatever is not a file, how many directories within one
# another with the first of them, and how many tag objects.
MAX_BYTES, MAX_DEPTH, MAX_TAGS = 64 << 20, 4096, 64
VECTORS = pathlib.Path(__file__).resolve().parent.parent / "vectors" / "b31.json"


class Refused(Exception):
    """Exit code 1."""


class Wrong(Exception):
    """A digest that is stated is not the computed one: exit code 2."""


# ---- Section 2: digests ----


def H(context, data):
    return blake3_ref.derive_key(context, data)


def text(digest, version=1):
    bits = int.from_bytes(digest, "big") << 4 | version
    return "".join(ALPHABET[bits >> 5 * (51 - i) & 31] for i in range(52))


def read_text(written):
    if len(written) != 52 or any(c not in ALPHABET for c in written):
        raise Refused("not 52 characters of the alphabet")
    bits = 0
    for c in written:
        bits = bits << 5 | ALPHABET.index(c)
    if bits & 15 != 1:
        raise Refused(f"version {bits & 15}")
    return (bits >> 4).to_bytes(32, "big")


# ---- Sections 3 to 6, in one repository ----


class Repository:
    def __init__(self, fmt):
        self.fmt, self.id_len = fmt, {"sha1": 20, "sha256": 32}[fmt]
        self.objects, self.notes, self.refs, self.known = {}, {}, [], {}

    def put(self, kind, content, note=None):
        oid = hashlib.new(self.fmt, f"{kind} {len(content)}\0".encode() + content).digest()
        self.objects[oid] = (kind, content)
        self.notes.setdefault(oid, note)
        return oid

    def get(self, oid, *kinds):
        kind, content = self.objects.get(oid) or (None, None)
        if kind not in kinds:
            raise Refused(f"{oid.hex()} is {kind}, not {kinds}")
        if kind != "blob" and len(content) > MAX_BYTES:
            raise Refused(f"{oid.hex()} is too large")
        return content

    def read_id(self, written):
        if not re.fullmatch(rb"[0-9a-f]{%d}" % (2 * self.id_len), written):
            raise Refused("not an ID")
        return bytes.fromhex(written.decode())

    # 3.1
    def file(self, oid):
        return H("git-bolt 2026-11-28 file", self.get(oid, "blob"))

    # 3.2
    def entries(self, content):
        entries, at = [], 0
        while at < len(content):
            found = re.compile(rb"([0-7]+) ([^\0]*)\0", re.DOTALL).match(content, at)
            oid = content[found.end():found.end() + self.id_len] if found else b""
            if len(oid) != self.id_len:
                raise Refused("an entry is not complete")
            value, name, at = int(found[1], 8), found[2], found.end() + self.id_len
            if value == 0o40000:
                what = "tree"
            elif value == 0o160000:
                what = "submodule"
            elif 0o100000 <= value <= 0o107777 or 0o120000 <= value <= 0o127777:
                what = "blob"
            else:
                raise Refused("mode")
            if name in (b"", b".", b"..") or b"/" in name:
                raise Refused("name")
            entries.append((found[1].lstrip(b"0"), what, name, oid))
        order = [name + b"/" if what == "tree" else name for _, what, name, _ in entries]
        if order != sorted(set(order)) or len({name for _, _, name, _ in entries}) != len(entries):
            raise Refused("order")
        return entries

    def directory(self, oid, depth=1):
        if depth > MAX_DEPTH:
            raise Refused("too many directories within one another")
        out = b""
        for mode, what, name, target in self.entries(self.get(oid, "tree")):
            if what == "tree":
                target = self.directory(target, depth + 1)
            elif what == "blob":
                target = self.file(target)
            else:
                target = {"sha1": b"\x01", "sha256": b"\x03"}[self.fmt] + target
            out += mode + b" " + name + b"\0" + target
        return H("git-bolt 2026-11-28 directory", out)

    # 3.3
    def read_commit(self, content):
        header, divider, message = content.partition(b"\n\n")
        fields = []
        for line in header.split(b"\n"):
            if line.startswith(b" ") and fields:
                fields[-1] += b"\n" + line
            else:
                fields.append(line)
        if not fields[0].startswith(b"tree "):
            raise Refused("the first field is not `tree`")
        tree, rest = self.read_id(fields[0][5:]), fields[1:]
        parents = []
        while rest and rest[0].startswith(b"parent "):
            parents.append(self.read_id(rest.pop(0)[7:]))
        if any(field.startswith((b"tree ", b"parent ")) for field in rest):
            raise Refused("`tree` or `parent` in another place")
        return tree, parents, rest, message if divider else None

    def commit(self, oid):
        if oid not in self.known:
            try:
                self.known[oid] = self.compute_commit(oid)
            except (Refused, Wrong) as e:
                self.known[oid] = e
        if isinstance(self.known[oid], Exception):
            raise self.known[oid]
        return self.known[oid]

    def compute_commit(self, oid):
        tree, parents, fields, message = self.read_commit(self.get(oid, "commit"))
        record, files = read_stamp(fields).get(self.fmt), self.directory(tree)
        if record and record["t"][0] == tree and record["t"][1] != files:
            raise Wrong("t=")
        canonical = b"tree " + files.hex().encode() + b"\n"
        for parent in parents:
            digest = self.commit(parent)
            if record and record["p"].get(parent, digest) != digest:
                raise Wrong("p=")
            canonical += b"parent " + digest.hex().encode() + b"\n"
        left_out = rb"(mergetag|gpgsig|gpgsig-[a-z0-9-]+|bolt-(links|tree|parent|gitlink)) "
        for field in fields:
            if not re.match(left_out, field):
                canonical += field + b"\n"
        canonical = canonical[:-1] if message is None else canonical + b"\n" + message
        return H("git-bolt 2026-12-21 commit b31", canonical)

    # 5.3
    def tag_target(self, content):
        found = re.match(rb"object ([0-9a-f]+)\ntype ([a-z]+)\ntag [^\n]+\n", content)
        if not found:
            raise Refused("not a tag as Git writes it")
        if len(re.findall(rb"^(?:object|type) ", content.partition(b"\n\n")[0], re.M)) != 2:
            raise Refused("more than one `object` or `type` field")
        oid = self.read_id(found[1])
        self.get(oid, found[2].decode())
        return oid

    def follow(self, oid):
        """The content of each tag object from here on, and the ID of what is at the end."""
        tags = []
        while self.objects[oid][0] == "tag":
            tags.append(self.get(oid, "tag"))
            if len(tags) > MAX_TAGS:
                raise Refused("too many tag objects")
            oid = self.tag_target(tags[-1])
        return tags, oid

    # 5.2
    def read_tag(self, content):
        starts = [m.start() for m in re.finditer(rb"^-----BEGIN (PGP SIGNATURE|PGP MESSAGE|SIGNED MESSAGE|SSH SIGNATURE)-----", content, re.M)]
        header, _, message = content[:starts[-1] if starts else None].partition(b"\n\n")
        paragraphs = re.split(rb"(?:^[ \t\r]*(?:\n|\Z))+", message, flags=re.M)
        last = next((p for p in reversed(paragraphs) if p.strip(b" \t\r\n")), b"")
        stated = {}
        for line in last.split(b"\n"):
            key = re.match(rb"Bolt-(Tree|Commit):", line)
            if key:
                line = line[:-1] if line.endswith(b"\r") else line
                value = re.fullmatch(rb"Bolt-\w+: b3:(.*)", line, re.DOTALL)
                if not value or key[1] in stated:
                    raise Refused("a line that is not as it should be, or is there twice")
                stated[key[1]] = read_text(value[1].decode("latin-1"))
        return re.findall(rb"^tag (.*)", header, re.M), stated

    # 5.2 and 5.3
    def check_ref(self, name, oid):
        """Returns the commit that a ref leads to, or None. Everything that is stated has to be right."""
        in_name = digest_in_name(name)
        contents, oid = self.follow(oid)
        tags = [self.read_tag(content) for content in contents]
        stated = [(b"Commit", in_name)] if in_name else []
        for _, here in tags:
            stated += here.items()
        for n, (names, here) in enumerate(tags):
            if here or (n == 0 and stated):
                try:
                    [inner] = [name.decode() for name in names]
                except ValueError:
                    raise Refused("more than one `tag` field, or one that is not UTF-8")
                if n == 0 and name.startswith("refs/tags/") and name[10:] != inner:
                    raise Refused("the tag has another name")
        if self.objects[oid][0] != "commit":
            if stated:
                raise Refused("there is no commit at the end")
            return None
        for scope, digest in stated:
            tree = self.read_commit(self.objects[oid][1])[0]
            if digest != (self.commit(oid) if scope == b"Commit" else self.directory(tree)):
                raise Wrong(f"{name}: {scope}")
        self.commit(oid)
        return oid

    # 6
    def index(self):
        commits, todo = set(), []
        for name, oid in self.refs:
            try:
                _, oid = self.follow(oid)
            except Refused:
                continue
            if name.startswith(("refs/heads/", "refs/tags/")) and self.objects[oid][0] == "commit":
                todo.append(oid)
        shards = {}
        while todo:
            oid = todo.pop()
            if oid in commits:
                continue
            commits.add(oid)
            for line in self.get(oid, "commit").split(b"\n")[1:]:
                if not line.startswith(b"parent "):
                    break
                todo.append(self.read_id(line[7:]))
            try:
                digest = self.commit(oid)
            except (Refused, Wrong):
                continue
            shards.setdefault(digest[0], []).append(digest + oid)
        listing = b""
        files = []
        for first, rows in sorted(shards.items()):
            content = b"GBIX" + bytes([3, 4, self.id_len, first]) + b"".join(sorted(rows))
            if len(content) > MAX_BYTES:
                raise Refused("a file of the index would be too large")
            files.append({"name": f"{first:02x}", "hex": content.hex()})
            blob = hashlib.new(self.fmt, f"blob {len(content)}\0".encode() + content).digest()
            listing += f"100644 {first:02x}\0".encode() + blob
        tree = hashlib.new(self.fmt, f"tree {len(listing)}\0".encode() + listing).hexdigest()
        who = "git-bolt <git-bolt@localhost> 0 +0000"
        commit = f"tree {tree}\nauthor {who}\ncommitter {who}\n\ngit-bolt index v3 (b31)\n".encode()
        return {"commit": hashlib.new(self.fmt, f"commit {len(commit)}\0".encode() + commit).hexdigest(), "files": files}


# 4.1
def read_stamp(fields):
    records = {}
    for field in fields:
        line = field.split(b"\n")[0]
        if re.match(rb"bolt-links(\Z|\t|\r)", line):
            raise Refused("no name")
        if not line.startswith(b"bolt-links "):
            continue
        name = line[11:].split(b" ")[0]
        if name != b"b31":
            if not re.fullmatch(rb"[!-~]{1,64}", name):
                raise Refused("name")
            continue
        found = re.fullmatch(rb"bolt-links b31 (sha1|sha256) t=([^ ]+)((?: p=[^ ]+)*)", field)
        if not found or found[1] in records:
            raise Refused("not the form of a record, or a second one")
        length = {b"sha1": 40, b"sha256": 64}[found[1]]

        def pair(written):
            parts = re.fullmatch(rb"([0-9a-f]{%d}):(.*)" % length, written)
            if not parts:
                raise Refused("not an ID and a digest")
            return bytes.fromhex(parts[1].decode()), read_text(parts[2].decode("latin-1"))

        (tree, digest_of_tree), parents = pair(found[2]), {}
        for part in found[3].split(b" p=")[1:]:
            parent, digest = pair(part)
            if parents.setdefault(parent, digest) != digest:
                raise Refused("two digests for one parent")
        if tree in parents:
            raise Refused("the directory is also a parent")
        records[found[1]] = {"t": (tree, digest_of_tree), "p": parents}
    return {fmt.decode(): record for fmt, record in records.items()}


# 5.1
def digest_in_name(name):
    if "+b3-" not in name.lower():
        return None
    before, _, rest = name.partition("+b3-")
    if "+b3-" in before.lower():
        raise Refused("in uppercase")
    return read_text(rest)


SLUG = r"(?!\.\.?(?![A-Za-z0-9_.-]))[A-Za-z0-9_.][A-Za-z0-9_.-]*"
REPOSITORY = f"{SLUG}/{SLUG}"


# 7.1
def read_lockfile(content):
    lines = [line.removesuffix("\r") for line in content.removesuffix("\n").split("\n")]
    if lines[0] != "# git-bolt-pins-v4":
        raise Refused("first line")
    rows = {}
    for line in lines[1:]:
        if line == "" or line.startswith("#"):
            continue
        found = re.fullmatch(rf"({REPOSITORY})\t([0-9a-f]{{40}}|[0-9a-f]{{64}})\t(tree|commit)\tb3:(.*)", line)
        if not found:
            raise Refused("row")
        row = (found[3], text(read_text(found[4])))
        if rows.setdefault((found[1].lower(), found[2]), row) != row:
            raise Refused("two rows")
    return [[*key, *row] for key, row in sorted(rows.items())]


# 7.2
def read_policy(content):
    lines = [line.removesuffix("\r") for line in content.split("\n")]
    if lines[0] != "# git-bolt-policy-v2":
        raise Refused("first line")
    policy = {"pin": {}, "signed-tag": {}}
    for line in lines[1:]:
        line = line.strip(" \t")
        if line == "" or line.startswith("#"):
            continue
        unlisted = re.fullmatch(r"unlisted[ \t]*=[ \t]*(error|ignore)", line)
        rule = re.fullmatch(rf"(pin|signed-tag)[ \t]+({REPOSITORY})(?:[ \t]+(tree|commit))?", line)
        if unlisted and "unlisted" not in policy:
            policy["unlisted"] = unlisted[1]
        elif rule and rule[2].lower() not in policy[rule[1]]:
            policy[rule[1]][rule[2].lower()] = rule[3] or "tree"
        else:
            raise Refused("not a rule, or there already")
    return {"unlisted": "error", **policy}


# ---- The vectors ----

WHO = b"Alice <alice@example.org> 1797913325 +0000"
ARMOR = b"-----BEGIN SSH SIGNATURE-----\n U1NIU0lH\n -----END SSH SIGNATURE-----"


def make(fmt):
    r = Repository(fmt)
    put = r.put

    def tree(*entries, note=None):
        return put("tree", b"".join(mode.encode() + b" " + name + b"\0" + oid for mode, name, oid in entries), note)

    def commit(note, tree, parents=(), more=b"", message=b"\n\nmessage\n", author=b"author " + WHO):
        lines = [b"tree " + tree.hex().encode(), *(b"parent " + p.hex().encode() for p in parents), author, b"committer " + WHO]
        return put("commit", b"\n".join(lines) + (b"\n" + more if more else b"") + message, note)

    def pair(oid, digest):
        return oid.hex() + ":" + text(digest)

    def stamp(t, p=(), fmt=fmt):
        return " ".join([f"bolt-links b31 {fmt}", "t=" + pair(*t), *("p=" + pair(*x) for x in p)]).encode()

    hello, empty = put("blob", b"hello\n"), put("blob", b"", "an empty file")
    binary = put("blob", bytes(range(256)) * 80, "20,480 bytes")
    link = put("blob", b"hello.txt", "the target of a symbolic link")
    nothing = tree(note="an empty directory")
    below = tree(("100644", b"deep", hello))
    submodule = bytes([0x5B]) * r.id_len
    other_submodule = bytes([0x5C]) * r.id_len
    small = tree(("100644", b"hello.txt", hello))
    everything = tree(
        ("100644", b"a.txt", hello), ("40000", b"a", below), ("100644", b"a0", empty), ("100755", b"bin", binary),
        ("40000", b"empty", nothing), ("120000", b"link", link), ("100664", b"old mode", hello), ("100644", b"\xff", hello),
        note="every kind of entry; a directory counts as if its name ended in `/`")
    with_submodule = tree(("100644", b"f", hello), ("160000", b"sub", submodule), note="a submodule")
    nested = tree(("160000", b"again", submodule), ("160000", b"other", other_submodule), ("40000", b"x", with_submodule), note="submodules on two levels")

    tree(("040000", b"a", below), ("0100644", b"b", hello), note="the same digest as with modes 40000 and 100644")
    for note, entries in {
        "not in order": [("100644", b"b", hello), ("100644", b"a", hello)],
        "not in order: a directory counts as if its name ended in `/`": [("40000", b"a", below), ("100644", b"a.txt", hello)],
        "a name twice": [("100644", b"a", hello), ("100644", b"a", hello)],
        "a name twice, as a file and as a directory": [("100644", b"a", hello), ("100644", b"a.b", hello), ("40000", b"a", below)],
        "a mode that Git takes for a submodule": [("160755", b"a", hello)],
        "a mode without a type": [("644", b"a", hello)],
        "a mode that is not octal": [("100648", b"a", hello)],
        "the name `.`": [("100644", b".", hello)],
        "the name `..`": [("40000", b"..", below)],
        "a name with `/`": [("100644", b"a/b", hello)],
        "no name": [("100644", b"", hello)],
        "a file that is a directory": [("100644", b"a", below)],
        "a directory that is a file": [("40000", b"a", hello)],
        "an ID that is cut short": [("100644", b"a", hello[:-1])],
        "a file that is not there": [("100644", b"a", bytes(r.id_len))],
    }.items():
        broken = tree(*entries, note=note)
    in_broken = tree(("40000", b"d", broken), note="a directory below is refused")
    commit("refused: its directory is", in_broken)

    root = commit("a first commit", everything)
    second = commit("a second commit, with other fields", small, [root], b"encoding ISO-8859-1\nx-note one\n two\n\n three".replace(b"\n\n", b"\n \n"))
    commit("the same parent twice", small, [root, root])
    signed = commit("signed: the same digest as without `gpgsig`", small, [root], b"gpgsig " + ARMOR)
    commit("the same without `gpgsig`", small, [root])
    commit("a signature for a later format: the same digest again", small, [root], b"gpgsig-sha3-512 " + ARMOR)
    side = commit("a second line of history", nothing, [root], message=b"\n\n")
    tagged = b"object " + side.hex().encode() + b"\ntype commit\ntag v0\ntagger " + WHO + b"\n\nv0\n"
    merge = commit("a merge of a tag, with the tag in it", small, [second, side], b"mergetag " + tagged.replace(b"\n", b"\n "), b"\n\nmerge\n")
    commit("the same digest without `mergetag`", small, [second, side], message=b"\n\nmerge\n")
    commit("fields that look like those that are left out, but stay", small, [root],
           b"gpgsig-SHA256 x\ngpgsig- x\nmergetagx y\nbolt-linksx y\nbolt-treex y\nbolt-parent\nsignet-tree x\n" + b"tree\tx\nparentx y")
    commit("fields of earlier versions, which are left out", small, [root], b"bolt-tree other x\nbolt-parent other y\nbolt-gitlink blake3 z")
    commit("bytes that are not UTF-8, and a CR", small, [root], b"x-cr a\r", b"\n\n\xff\xfe\r\n", b"author \xc4\xd6 <a@b> 1797913325 +0000")
    commit("no message, but the header ends in LF", small, [root], message=b"\n")
    commit("no message", small, [root], message=b"")
    put("commit", b"tree " + small.hex().encode(), "nothing but a directory")
    put("commit", b"tree " + small.hex().encode() + b"\n", "nothing but a directory, and LF")
    put("commit", b"tree " + small.hex().encode() + b"\n\nmessage", "a directory and a message")
    commit("the message begins at the first empty line", small, [root], message=b"\n\n\n\nparent none\n\ntree none\n")

    d = {oid: r.commit(oid) for oid in (root, second, merge, side)}
    files = r.directory(small)
    t, p = (small, files), [(second, d[second]), (side, d[side])]
    stamped = commit("a stamp: verified", small, [second, side], stamp(t, p), b"\n\nmerge\n")
    commit("a stamp on a first commit", everything, [], stamp((everything, r.directory(everything))))
    commit("a stamp on a commit with the same parent twice", small, [root, root], stamp(t, [(root, d[root])] * 2))
    commit("a copied stamp: it says nothing about this directory, and the right thing about one parent", everything, [side, root], stamp(t, p))
    commit("a copied stamp on a first commit", small, [], stamp(t, [(root, d[root])]))
    commit("records in other formats", small, [root], b"bolt-links b32 anything at all\n that goes on\nbolt-links ! x\nbolt-links " + b"x" * 64)
    of_the_copy = stamp((b"\1" * (52 - r.id_len), files), fmt={"sha1": "sha256", "sha256": "sha1"}[fmt])
    commit("a record for each of Git's formats", small, [root], stamp(t, [(root, d[root])]) + b"\n" + of_the_copy)
    with_module = commit("a submodule", with_submodule, [root])
    commit("the same with a stamp", with_submodule, [root], stamp((with_submodule, r.directory(with_submodule)), [(root, d[root])]))
    commit("submodules on two levels", nested, [root])

    header = b"tree " + small.hex().encode()
    parent = b"\nparent " + root.hex().encode()
    rest = b"\nauthor " + WHO + b"\ncommitter " + WHO + b"\n\nmessage\n"
    good = stamp(t, [(root, d[root])])
    for note, content in {
        "`parent` in another place": header + b"\nauthor " + WHO + parent + b"\ncommitter " + WHO + b"\n\nm\n",
        "a second `tree`": header + b"\n" + header + rest,
        "`tree` goes on": header + b"\n x" + rest,
        "`parent` goes on": header + parent + b"\n x" + rest,
        "`tree` is not first": rest[1:].replace(b"\n\n", b"\n" + header + b"\n\n"),
        "an ID in uppercase": b"tree " + small.hex().upper().encode() + rest,
        "an ID that is cut short": header[:-1] + rest,
        "the first line begins with a blank": b" " + header + rest,
        "a directory that is a file": b"tree " + hello.hex().encode() + rest,
        "a parent that is a directory": header + b"\nparent " + small.hex().encode() + rest,
        "a parent that is not there": header + b"\nparent " + bytes(r.id_len).hex().encode() + rest,
        "no `tree`": rest[1:],
        "`Tree` in place of `tree`": b"T" + header[1:] + rest,
    }.items():
        put("commit", content, "refused: " + note)
    for note, field in {
        "a stamp without a name": b"bolt-links",
        "a stamp with TAB": b"bolt-links\tb31",
        "a stamp with CR": b"bolt-links\rb31",
        "TAB after `b31`": good.replace(b"b31 ", b"b31\t"),
        "a name that is not ASCII": b"bolt-links b3\xc2\xb9",
        "a stamp with two blanks": good.replace(b"links ", b"links  "),
        "a name of 65 characters": b"bolt-links " + b"x" * 65,
        "a stamp without anything in it": b"bolt-links b31",
        "a stamp without t=": b"bolt-links b31 " + fmt.encode() + b" p=" + pair(root, d[root]).encode(),
        "a stamp in an unknown format": good.replace(fmt.encode(), b"sha3", 1),
        "a stamp with the IDs of the other format": good.replace(b" " + fmt.encode(), {"sha1": b" sha256", "sha256": b" sha1"}[fmt], 1),
        "a blank at the end": good + b" ",
        "two blanks between parts": good.replace(b" p=", b"  p="),
        "a stamp that goes on": good + b"\n x",
        "a digest of version 0": good.replace(text(files).encode(), text(files, 0).encode()),
        "a digest that is cut short": good[:-1],
        "a digest in uppercase": good.replace(text(files).encode(), text(files).upper().encode()),
        "an ID in uppercase": good.replace(root.hex().encode(), root.hex().upper().encode()),
        "another character than `:`": good.replace(b":", b"-", 1),
        "p= before t=": f"bolt-links b31 {fmt} p={pair(root, d[root])} t={pair(*t)}".encode(),
        "t= twice": good + b" t=" + pair(*t).encode(),
        "another part": good + b" g=" + pair(submodule, d[root]).encode(),
        "two digests for one parent": stamp(t, [(root, d[root]), (root, d[side])]),
        "two digests for a parent of another commit": stamp(t, [(root, d[root]), (side, d[side]), (side, d[root])]),
        "the directory as a parent": stamp(t, [(small, files)]),
        "the directory as a parent, in a copied stamp": stamp((nothing, files), [(nothing, files)]),
        "two records for one format": good + b"\n" + good,
        "a second record, about another commit": good + b"\n" + stamp((nothing, files)),
    }.items():
        refused = commit("refused: " + note, small, [root], field)
    commit("refused: its parent is", small, [refused])
    wrong = commit("wrong: t=", small, [root], stamp((small, d[root]), [(root, d[root])]))
    commit("wrong: p=", small, [root], stamp(t, [(root, files)]))
    commit("wrong: t=, and the parent is not there", small, [bytes(r.id_len)], stamp((small, d[root]), [(bytes(r.id_len), d[root])]))
    commit("wrong: t=, with a record in the other format before it", small, [root], of_the_copy + b"\n" + stamp((small, d[root])))
    commit("wrong: t=, with a record in the other format after it", small, [root], stamp((small, d[root])) + b"\n" + of_the_copy)
    commit("wrong: p= in a copied stamp", everything, [side], stamp(t, [(side, files)]))
    after_wrong = commit("wrong: the stamp of its parent", small, [wrong])

    b3 = {name: "b3:" + text(digest) for name, digest in {"Tree": files, "Commit": d[merge], "Root": d[root]}.items()}
    lines = f"Bolt-Tree: {b3['Tree']}\nBolt-Commit: {b3['Commit']}\n"

    def tag(name, message, target=merge, kind="commit", inner=None, note=None, header=b""):
        inner = inner.encode() if isinstance(inner, str) else inner or name.encode()
        content = f"object {target.hex()}\ntype {kind}\ntag ".encode() + inner + b"\ntagger " + WHO + b"\n" + header + b"\n" + message.encode()
        oid = put("tag", content, note)
        r.refs.append((f"refs/tags/{name}", oid))
        return oid

    # For the index, a refused commit has the parents that Git finds.
    first = commit("only a refused commit leads to it", small, [root], message=b"\n\nin the index\n")
    other = commit("a refused commit names it where Git does not look", small, [root], message=b"\n\nnot in the index\n")
    second_parent = header + b"\nparent " + first.hex().encode() + b"\nauthor " + WHO + b"\nparent " + other.hex().encode() + b"\ncommitter " + WHO + b"\n\nmessage\n"
    r.refs.append(("refs/heads/refused-second-parent", put("commit", second_parent, "refused: the second `parent` is in another place")))

    r.refs += [("refs/heads/main", stamped), ("refs/heads/wrong", after_wrong), ("refs/heads/b3-20260401", with_module),
               ("refs/heads/side", signed), (f"refs/tags/name+b3-{text(d[merge])}", merge), (f"refs/tags/name-wrong+b3-{text(d[root])}", merge),
               (f"refs/heads/topic+b3-{text(d[side])}", side), (f"refs/heads/ordinary-b3-{text(d[merge])}", side),
               (f"refs/tags/refused-more+b3-{text(d[merge])}-rc1", merge), (f"refs/tags/on-a-file+b3-{text(d[merge])}", hello), ("refs/tags/on-a-directory", small)]
    v1 = tag("v1", "Version 1\n\n" + lines)
    r.refs.append(("refs/other/name", v1))
    tag("v1-signed", "Version 1\n\n" + lines + "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n", note="signed")
    tag("v1-x509", "Version 1\n\n" + lines + "-----BEGIN SIGNED MESSAGE-----\nU1NIU0lH\n-----END SIGNED MESSAGE-----\n", note="signed with X.509")
    tag("v1-pgp-message", "Version 1\n\n" + lines + "-----BEGIN PGP MESSAGE-----\nU1NIU0lH\n-----END PGP MESSAGE-----\n", note="signed by an old GnuPG")
    tag("one-paragraph", "Version 1\n" + lines + "Another-Line: x\n", note="the last paragraph can have other lines")
    tag("crlf", "Version 1\r\n\r\n" + lines.replace("\n", "\r\n") + "\r\n  \t\n", note="lines that end in CR, and blank lines at the end")
    tag("earlier-paragraph", "Version 1\n\nBolt-Tree: is a line that git-bolt writes\n\nThe end\n", note="not in the last paragraph: nothing is stated")
    tag("quotes-a-signature", "Quoted:\n-----BEGIN PGP SIGNATURE-----\n\n" + lines + "-----BEGIN PGP SIGNATURE-----\nx\n", note="the last signature counts")
    tag(f"both+b3-{text(d[merge])}", "Version 1\n\n" + lines)
    tag("on-a-tag", "again\n", target=v1, kind="tag", note="the inner tag states the digests")
    tag("refused-on-a-tag", "again\n", target=v1, kind="tag", inner="v1", note="the inner tag states the digests, and this one has another name than the ref")
    for name, message in {
        "no-blank": lines.replace(": b3", ":b3"), "two-blanks": lines.replace(": b3", ":  b3"), "twice": lines + lines[:lines.index("\n") + 1],
        "version-0": "Bolt-Commit: b3:" + text(d[merge], 0) + "\n", "something-after": lines.replace("\n", " x\n", 1), "not-a-digest": "Bolt-Tree: later\n",
    }.items():
        tag("refused-" + name, "Version 1\n\n" + message)
    tag("refused-other-name", lines, inner="v1")
    tag("refused-two-names", lines, header=b"tag v2\n")
    tag("refused-on-a-directory", lines, target=small, kind="tree")
    tag("wrong-tree", f"Version 1\n\nBolt-Tree: {b3['Root']}\n")
    tag("refused-digest-in-uppercase", f"Version 1\n\nBolt-Tree: b3:{text(files).upper()}\n")
    tag("refused-second-object", "Version 1\n", header=b"object " + root.hex().encode() + b"\n")
    tag("refused-second-type", "Version 1\n", header=b"type commit\n")
    tag("refused-not-what-it-says", "Version 1\n", kind="tree")
    tag("refused-name-not-utf-8", lines, inner=b"v1\xff")
    tag(f"refused-other-name+b3-{text(d[merge])}", "Version 1\n", inner="v1", note="the digest is only in the name of the ref")
    below_wrong = tag("wrong-commit", f"Version 1\n\nBolt-Commit: {b3['Root']}\n")
    tag("wrong-below", "again\n", target=below_wrong, kind="tag", note="the inner tag states a wrong digest")
    put("tag", b"type commit\nobject " + merge.hex().encode() + b"\ntag refused-type-first\ntagger " + WHO + b"\n\nVersion 1\n")
    r.refs.append(("refs/tags/refused-type-first", next(reversed(r.objects))))
    tag(f"wrong-name+b3-{text(d[root])}", "Version 1\n\n" + lines)
    tag("other-name-but-nothing-stated", "x\n", inner="v1", note="nothing is stated, so its name does not matter")
    return r


def outcome(compute):
    try:
        return compute(), 0
    except Refused:
        return None, 1
    except Wrong:
        return None, 2


def show(content):
    try:
        shown = content.decode("ascii")
        if all(c == "\n" or c >= " " for c in shown):
            return {"text": shown}
    except UnicodeDecodeError:
        pass
    return {"hex": content.hex()}


def vectors():
    ramp = bytes((i * 37 + 11) % 256 for i in range(32))
    texts = [bytes(32), b"\xff" * 32, ramp, bytes(31) + b"\1", b"\x80" + bytes(31)]
    out = {
        "spec": "SPEC.md: the formats of git-bolt 6 (b31)",
        "about": "`exit` is the exit code of section 8; without it, everything is right. Content that is not printable ASCII is in `hex`. "
                 "Git computes the same IDs with `git hash-object --literally`.",
        "digests": [{"hex": d.hex(), "version": v, "text": text(d, v)} for d in texts for v in (0, 1, 15)],
        "digests_refused": [text(ramp, v) for v in range(16) if v != 1] + [
            text(ramp)[:-1], text(ramp) + "1", "b3:" + text(ramp), text(ramp).upper(), "i" + text(ramp)[1:], "l" + text(ramp)[1:], "o" + text(ramp)[1:],
            "u" + text(ramp)[1:], "-" + text(ramp)[1:], text(ramp)[:-1] + "=", ""],
        "names": [], "lockfiles": [], "policies": [], "repositories": [],
    }
    assert all(outcome(lambda: read_text(refused))[1] for refused in out["digests_refused"])
    good, other = text(ramp), text(texts[1])
    for name in ["refs/tags/v1+b3-" + good, "refs/heads/feat/x+b3-" + good, "+b3-" + good, "refs/tags/v1", "refs/heads/b3-20260401", "refs/heads/b3", "refs/heads/B3-x",
                 "b3-" + good, "refs/heads/b3-" + good, "refs/tags/v1.b3-" + good, "refs/tags/v1-b3-" + good, "refs/heads/web3-" + good, "refs/heads/+b3", "refs/heads/+b3x-" + good,
                 "refs/tags/v1+b3-", "refs/tags/v1+b3-short", "refs/tags/v1+b3-" + good[:-1], "refs/tags/v1+b3-" + good.upper(), "refs/tags/v1+B3-" + good, "refs/tags/+B3-/v1+b3-" + good,
                 "refs/tags/v1+b3-" + text(ramp, 0), "refs/tags/v1+b3-" + text(ramp, 2), f"refs/tags/v1+b3-{good}-rc1", f"refs/tags/v1+b3-{good}/x", f"refs/tags/v1+b3-{good}+b3-{good}",
                 f"refs/tags/v1+b3-{good}+b3-{other}", f"refs/tags/v1+b3-{good}^", f"v1+b3-{good}~1", f"v1+b3-{good}:file", f"v1+b3-{good}@{{1}}"]:
        digest, code = outcome(lambda: digest_in_name(name))
        out["names"].append({"name": name, **({"digest": text(digest)} if digest else {}), **({"exit": code} if code else {})})
    a, b = "1" * 40, "2" * 64
    first = "# git-bolt-pins-v4\n"
    for content in [first, first + f"acme/demo\t{a}\ttree\tb3:{good}\n", first.replace("\n", "\r\n") + f"# x\n\nAcme/Demo\t{b}\tcommit\tb3:{other}\r\nacme/a\t{a}\ttree\tb3:{good}\n",
                    first + f"acme/demo\t{a}\ttree\tb3:{good}\n" * 2, first + f"_.-/a_b-c.d\t{a}\ttree\tb3:{good}\nacme/.github\t{a}\ttree\tb3:{good}\n",
                    first + f"https://example.org/a/b\t{a}\ttree\tb3:{good}\n", first + f"acme/a/b\t{a}\ttree\tb3:{good}\n", first + f"acme/..\t{a}\ttree\tb3:{good}\n",
                    first + f"acme/\u00e9\t{a}\ttree\tb3:{good}\n", first + f" acme/demo\t{a}\ttree\tb3:{good}\n", first + f"acme/demo\t{a.replace('1', 'A')}\ttree\tb3:{good}\n",
                    first + f"acme/demo\t{a}\ttree\tb3:{good}\nacme/demo\t{a}\tcommit\tb3:{good}\n", first + f"acme/demo\t{a}\ttree\tb3:{text(ramp, 0)}\n",
                    first + f"acme/demo\t{a}\ttree\t{good}\n", first + f"acme/demo\t{a}\ttree:b3:{good}\n", first + f"acme/demo {a} tree b3:{good}\n",
                    first + f"acme/demo\t{a[1:]}\ttree\tb3:{good}\n", first + f"acme\t{a}\ttree\tb3:{good}\n", first + f"acme/demo\t{a}\tfiles\tb3:{good}\n",
                    first + f"acme/demo\t{a}\ttree\tb3:{good}\tx\n", f"acme/demo\t{a}\ttree\tb3:{good}\n", ""]:
        rows, code = outcome(lambda: read_lockfile(content))
        out["lockfiles"].append({"hex": content.encode().hex(), **({"exit": code} if code else {"rows": rows})})
    first = "# git-bolt-policy-v2\n"
    for content in [first, first + "pin acme/demo\nsigned-tag Acme/Demo commit\npin acme/other commit\nunlisted = ignore", first + "unlisted=error\n",
                    first.replace("\n", "\r\n") + " \t# x\r\n\r\n \tpin  \tacme/demo\ttree \r\n", first + "pin _x/.y\nunlisted\t =  ignore\nsigned-tag a/b-c.d",
                    "\n" + first, "# git-bolt-policy-v1\n", "", first + "pin\n", first + "pin acme\n", first + "pin acme/demo files\n", first + "pin acme/demo tree commit\n",
                    first + "pin acme/demo\npin ACME/demo commit\n", first + "pin -acme/demo\n", first + "pin acme/a/b\n", first + "pin acme/..\n", first + "Pin acme/demo\n", first + "pin https://example.org/a/b\n",
                    first + "pin\u00a0acme/demo\n", first + "\u00a0pin acme/demo\n", first + "unlisted = ignore\u00a0\n", first + "pin acme/demo\r\r\n", first + "\f# x\n", first + "unlisted = ignore # x\n",
                    first + "unlisted = warn\n", first + "unlisted = error\nunlisted = error\n", first + "unlisted error\n", first + "trust acme/demo\n"]:
        policy, code = outcome(lambda: read_policy(content))
        out["policies"].append({"hex": content.encode().hex(), **({"exit": code} if code else policy)})
    for fmt in ("sha1", "sha256"):
        r = make(fmt)
        objects = []
        for oid, (kind, content) in r.objects.items():
            compute = {"blob": r.file, "tree": r.directory, "commit": r.commit}.get(kind)
            entry = {"id": oid.hex(), "type": kind, **({"note": r.notes[oid]} if r.notes[oid] else {}), **show(content)}
            if compute:
                digest, code = outcome(lambda: compute(oid))
                entry |= {"exit": code} if code else {"digest": text(digest)}
                if kind == "commit" and not code:
                    entry["files"] = text(r.directory(r.read_commit(content)[0]))
            objects.append(entry)
        refs = []
        for name, oid in r.refs:
            commit, code = outcome(lambda: r.check_ref(name, oid))
            refs.append({"name": name, "id": oid.hex(), **({"exit": code} if code else {"commit": commit.hex()} if commit else {})})
        out["repositories"].append({"format": fmt, "objects": objects, "refs": refs, "index": r.index()})
    return json.dumps(out, indent=1) + "\n"


def check_limits():
    """What is at a limit of section 9 passes, and what is over it is refused. As vectors, these would be large."""
    r = Repository("sha1")
    below, commit = r.put("tree", b""), r.put("commit", b"tree " + r.put("tree", b"").hex().encode())
    for _ in range(MAX_DEPTH):
        below, last = r.put("tree", b"40000 d\0" + below), below
    top = r.put("tag", f"object {commit.hex()}\ntype commit\ntag t\n\n".encode())
    for _ in range(MAX_TAGS):
        top, last_tag = r.put("tag", f"object {top.hex()}\ntype tag\ntag t\n\n".encode()), top
    message = b"tree " + bytes(20).hex().encode() + b"\n\n"
    whole, larger = (r.put("commit", message.ljust(size, b"x")) for size in (MAX_BYTES, MAX_BYTES + 1))
    for compute, right, wrong in [(r.directory, last, below), (lambda oid: r.check_ref("refs/x", oid), last_tag, top), (lambda oid: r.get(oid, "commit"), whole, larger)]:
        assert (outcome(lambda: compute(right))[1], outcome(lambda: compute(wrong))[1]) == (0, 1)


def main():
    check_limits()
    made = vectors()
    if sys.argv[1:] == ["--check"]:
        if VECTORS.read_text() != made:
            sys.exit(f"{VECTORS} is not what tools/gen_b31_vectors.py makes")
        print("vectors/b31.json is what tools/gen_b31_vectors.py makes")
    else:
        VECTORS.write_text(made)
        print(f"wrote {VECTORS} ({len(made)} bytes)")


if __name__ == "__main__":
    main()
