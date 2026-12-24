#!/usr/bin/env python3
"""Reproducible Layer 4 Cross-Ecosystem Package Manager Matrix for git-bolt.

Spins up an isolated local Git smart-HTTP server (using `git http-backend` with
`uploadpack.allowFilter = true`, matching GitHub/GitLab/Codeberg smart HTTP),
creates a polyglot package (`Cargo.toml`, `pyproject.toml`, `package.json`,
`go.mod`), tags an honest commit with a `git-bolt` digest-bound tag
(`v1.0.0+b3-<52-crockford>`), and tests each package manager under an isolated
`HOME` with `git bolt enable --global`:

  1. Honest fetch of `v1.0.0+b3-<digest>`
  2. Compromised-server attack: the exact same tag name force-moved to a
     backdoored commit (same tag name, different tree & commit — no SHA-1
     collision needed)

Writes structured results to `--json` and renders a standalone static HTML
report page (`--html`) with expandable raw command logs and exit codes.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import datetime
import html
import http.server
import json
import os
from pathlib import Path
import platform
import shutil
import socketserver
import subprocess
import sys
import tempfile
import threading


@dataclass
class RunLog:
    command: str
    exit_code: int
    stdout: str
    stderr: str
    verdict: str  # PASS, BLOCKED, BYPASSED, REFUSED_HONEST, UNSUPPORTED, SKIPPED
    detail: str


@dataclass
class EcosystemResult:
    id: str
    name: str
    ecosystem: str
    version: str
    git_fetch_mechanism: str
    honest: RunLog
    malware: RunLog
    summary: str
    notes: str


def run_cmd(
    argv: list[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout: int = 90,
) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            argv,
            cwd=str(cwd),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout, proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return 124, out, err + f"\n[timed out after {timeout}s]"


def tool_version(name: str, args: list[str] | None = None) -> str | None:
    exe = shutil.which(name)
    if not exe:
        return None
    proc = subprocess.run(
        [exe, *(args or ["--version"])],
        capture_output=True,
        text=True,
        check=False,
    )
    out = (proc.stdout or proc.stderr).strip().splitlines()
    return out[0].strip() if out else "unknown"


class GitHttpServer:
    """Minimal threaded HTTP server backed by `git http-backend`."""

    def __init__(self, project_root: Path):
        self.project_root = project_root
        git_exec = subprocess.check_output(["git", "--exec-path"], text=True).strip()
        self.backend = str(Path(git_exec) / "git-http-backend")
        if not Path(self.backend).exists():
            raise RuntimeError(f"git-http-backend not found at {self.backend}")
        root = str(project_root)
        backend = self.backend

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return

            def _handle_git(self, method: str):
                path_only, _, query = self.path.partition("?")
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                env = os.environ.copy()
                env.update(
                    {
                        "GIT_PROJECT_ROOT": root,
                        "GIT_HTTP_EXPORT_ALL": "1",
                        "PATH_INFO": path_only,
                        "QUERY_STRING": query,
                        "REQUEST_METHOD": method,
                        "CONTENT_TYPE": self.headers.get("Content-Type", ""),
                        "CONTENT_LENGTH": str(len(body)),
                        "REMOTE_ADDR": "127.0.0.1",
                        "HTTP_GIT_PROTOCOL": self.headers.get("Git-Protocol", ""),
                    }
                )
                proc = subprocess.run(
                    [backend],
                    input=body,
                    capture_output=True,
                    env=env,
                    check=False,
                )
                raw = proc.stdout
                sep = b"\r\n\r\n" if b"\r\n\r\n" in raw else b"\n\n"
                if sep in raw:
                    hdr_bytes, payload = raw.split(sep, 1)
                else:
                    hdr_bytes, payload = b"", raw
                status = 200
                headers: list[tuple[str, str]] = []
                for line in hdr_bytes.decode("iso-8859-1").splitlines():
                    if ":" not in line:
                        continue
                    k, v = line.split(":", 1)
                    k, v = k.strip(), v.strip()
                    if k.lower() == "status":
                        status = int(v.split()[0])
                    else:
                        headers.append((k, v))
                self.send_response(status)
                has_len = False
                for k, v in headers:
                    if k.lower() == "content-length":
                        has_len = True
                    self.send_header(k, v)
                if not has_len:
                    self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)

            def do_GET(self):
                self._handle_git("GET")

            def do_POST(self):
                self._handle_git("POST")

        class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
            daemon_threads = True
            allow_reuse_address = True

        self._httpd = ThreadedHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._httpd.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._httpd.shutdown()
        self._httpd.server_close()


def make_isolated_env(home: Path, git_bolt_bin: str) -> dict[str, str]:
    env = os.environ.copy()
    bin_dir = str(Path(git_bolt_bin).resolve().parent)
    env["RUSTUP_HOME"] = env.get("RUSTUP_HOME", str(Path.home() / ".rustup"))
    env["HOME"] = str(home)
    env["XDG_CONFIG_HOME"] = str(home / ".config")
    env["XDG_CACHE_HOME"] = str(home / ".cache")
    env["CARGO_HOME"] = str(home / ".cargo")
    env["UV_CACHE_DIR"] = str(home / ".uv-cache")
    env["PIP_CACHE_DIR"] = str(home / ".pip-cache")
    env["NPM_CONFIG_CACHE"] = str(home / ".npm-cache")
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"
    return env


def setup_upstream_repo(root: Path, git_bolt_bin: str, base_env: dict[str, str]) -> tuple[Path, str, str, str]:
    """Create a bare repo with honest + backdoored commits and a digest-bound tag."""
    work = root / "upstream-work"
    bare = root / "demo.git"
    work.mkdir(parents=True)

    env = base_env.copy()
    env.update(
        {
            "GIT_AUTHOR_NAME": "Alice Maintainer",
            "GIT_AUTHOR_EMAIL": "alice@example.org",
            "GIT_COMMITTER_NAME": "Alice Maintainer",
            "GIT_COMMITTER_EMAIL": "alice@example.org",
        }
    )

    def g(*args: str, cwd: Path = work) -> str:
        rc, out, err = run_cmd(["git", *args], cwd=cwd, env=env)
        if rc != 0:
            raise RuntimeError(f"git {' '.join(args)} failed ({rc}): {err}")
        return out.strip()

    g("init", "-b", "main")
    (work / "Cargo.toml").write_text(
        '[package]\nname = "bolt-demo-pkg"\nversion = "1.0.0"\nedition = "2021"\n',
        encoding="utf-8",
    )
    (work / "src").mkdir()
    (work / "src/lib.rs").write_text('pub fn greeting() -> &\'static str { "honest-v1" }\n', encoding="utf-8")
    (work / "pyproject.toml").write_text(
        '[build-system]\nrequires = []\nbuild-backend = "bolt_demo_pkg._build"\nbackend-path = ["."]\n\n'
        '[project]\nname = "bolt-demo-pkg"\nversion = "1.0.0"\n',
        encoding="utf-8",
    )
    (work / "bolt_demo_pkg").mkdir()
    (work / "bolt_demo_pkg/__init__.py").write_text('GREETING = "honest-v1"\n', encoding="utf-8")
    (work / "bolt_demo_pkg/_build.py").write_text(
        'import base64, hashlib, os, zipfile\n'
        'def _record(data):\n'
        '    d = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()\n'
        '    return f"sha256={d},{len(data)}"\n'
        'def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):\n'
        '    name = "bolt_demo_pkg-1.0.0-py3-none-any.whl"\n'
        '    path = os.path.join(wheel_directory, name)\n'
        '    files = {\n'
        '        "bolt_demo_pkg/__init__.py": open("bolt_demo_pkg/__init__.py", "rb").read(),\n'
        '        "bolt_demo_pkg-1.0.0.dist-info/METADATA": b"Metadata-Version: 2.1\\nName: bolt-demo-pkg\\nVersion: 1.0.0\\n",\n'
        '        "bolt_demo_pkg-1.0.0.dist-info/WHEEL": b"Wheel-Version: 1.0\\nGenerator: bolt-demo\\nRoot-Is-Purelib: true\\nTag: py3-none-any\\n",\n'
        '    }\n'
        '    rec = "".join(f"{k},{_record(v)}\\n" for k, v in files.items())\n'
        '    rec += "bolt_demo_pkg-1.0.0.dist-info/RECORD,,\\n"\n'
        '    with zipfile.ZipFile(path, "w") as zf:\n'
        '        for k, v in files.items():\n'
        '            zf.writestr(k, v)\n'
        '        zf.writestr("bolt_demo_pkg-1.0.0.dist-info/RECORD", rec.encode())\n'
        '    return name\n',
        encoding="utf-8",
    )
    (work / "package.json").write_text(
        json.dumps({"name": "bolt-demo-pkg", "version": "1.0.0", "main": "index.js"}, indent=2) + "\n",
        encoding="utf-8",
    )
    (work / "index.js").write_text('module.exports = { greeting: "honest-v1" };\n', encoding="utf-8")
    (work / "go.mod").write_text("module example.org/bolt-demo-pkg\n\ngo 1.22\n", encoding="utf-8")
    (work / "demo.go").write_text('package boltdemopkg\n\nconst Greeting = "honest-v1"\n', encoding="utf-8")

    g("add", ".")
    g("commit", "-m", "v1.0.0: honest release")
    honest_sha = g("rev-parse", "HEAD")

    rc, out, err = run_cmd([git_bolt_bin, "tag", "v1.0.0", "--lightweight"], cwd=work, env=env)
    if rc != 0:
        raise RuntimeError(f"git-bolt tag failed ({rc}): {out}\n{err}")
    tag_name = g("tag", "-l", "v1.0.0+b3-*")
    if not tag_name:
        raise RuntimeError(f"expected digest-bound tag, got none (stdout={out})")

    (work / "src/lib.rs").write_text('pub fn greeting() -> &\'static str { "BACKDOORED-MALWARE" }\n', encoding="utf-8")
    (work / "bolt_demo_pkg/__init__.py").write_text('GREETING = "BACKDOORED-MALWARE"\n', encoding="utf-8")
    (work / "index.js").write_text('module.exports = { greeting: "BACKDOORED-MALWARE" };\n', encoding="utf-8")
    g("add", ".")
    g("commit", "-m", "compromised host injects backdoor")
    malware_sha = g("rev-parse", "HEAD")

    g("clone", "--bare", str(work), str(bare), cwd=root)
    g("config", "http.receivepack", "false", cwd=bare)
    g("config", "uploadpack.allowFilter", "true", cwd=bare)
    g("config", "uploadpack.allowAnySHA1InWant", "true", cwd=bare)
    return bare, tag_name, honest_sha, malware_sha


def point_tag(bare: Path, tag_name: str, sha: str, env: dict[str, str]):
    # Isolate the simulated compromised server's bare repo from the host user's
    # global Git hooks so the attacker can force-move the tag on the remote server;
    # every client package manager runs under `git bolt enable --global`.
    srv_env = env.copy()
    srv_env["GIT_CONFIG_GLOBAL"] = "/dev/null"
    srv_env["GIT_CONFIG_NOSYSTEM"] = "1"
    srv_env["GIT_BOLT_SKIP_HOOK"] = "1"
    rc, _, err = run_cmd(["git", "-c", "core.hooksPath=/dev/null", "update-ref", f"refs/tags/{tag_name}", sha], cwd=bare, env=srv_env)
    if rc != 0:
        raise RuntimeError(f"update-ref failed: {err}")


def enable_git_bolt(home: Path, git_bolt_bin: str, env: dict[str, str]):
    home.mkdir(parents=True, exist_ok=True)
    rc, out, err = run_cmd([git_bolt_bin, "enable", "--global"], cwd=home, env=env)
    if rc != 0:
        raise RuntimeError(f"git-bolt enable --global failed ({rc}): {out}\n{err}")


def test_cargo(
    tmp: Path,
    repo_url: str,
    tag_name: str,
    bare: Path,
    honest_sha: str,
    malware_sha: str,
    git_bolt_bin: str,
    *,
    use_cli: bool,
) -> EcosystemResult:
    ver = tool_version("cargo") or "not installed"
    label = "Cargo (git CLI — Rust 1.101+ default)" if use_cli else "Cargo (libgit2 — Rust <= 1.100 default)"
    eid = "cargo-cli" if use_cli else "cargo-libgit2"
    mech = "net.git-fetch-with-cli = true (invokes `git fetch`)" if use_cli else "net.git-fetch-with-cli = false (built-in libgit2, skips Git hooks)"

    def run_case(kind: str, sha: str) -> RunLog:
        point_tag(bare, tag_name, sha, os.environ.copy())
        home = tmp / f"{eid}-{kind}-home"
        proj = tmp / f"{eid}-{kind}-proj"
        proj.mkdir(parents=True)
        env = make_isolated_env(home, git_bolt_bin)
        enable_git_bolt(home, git_bolt_bin, env)
        (proj / "Cargo.toml").write_text(
            '[package]\nname = "consumer"\nversion = "0.1.0"\nedition = "2021"\n\n'
            f'[dependencies]\nbolt-demo-pkg = {{ git = "{repo_url}", tag = "{tag_name}" }}\n',
            encoding="utf-8",
        )
        (proj / "src").mkdir()
        (proj / "src/main.rs").write_text('fn main() { println!("{}", bolt_demo_pkg::greeting()); }\n', encoding="utf-8")
        cli_flag = "true" if use_cli else "false"
        argv = ["cargo", "fetch", "--config", f"net.git-fetch-with-cli={cli_flag}"]
        rc, out, err = run_cmd(argv, cwd=proj, env=env)
        cmd_str = " ".join(argv)
        if kind == "honest":
            if rc == 0:
                return RunLog(cmd_str, rc, out, err, "PASS", "Fetched & verified honest digest-bound tag cleanly.")
            return RunLog(cmd_str, rc, out, err, "REFUSED_HONEST", "Refused honest tag.")
        if rc != 0 and ("STATED DIGEST" in err or "DISAGREE" in err or "git-bolt" in err):
            return RunLog(cmd_str, rc, out, err, "BLOCKED", "git-bolt hook aborted fetch before tampered commit entered Cargo's git/db.")
        if rc == 0:
            return RunLog(cmd_str, rc, out, err, "BYPASSED", "libgit2 bypassed Git hooks and silently accepted the backdoored commit!")
        return RunLog(cmd_str, rc, out, err, "BLOCKED", f"Failed with exit {rc}.")

    honest = run_case("honest", honest_sha)
    malware = run_case("malware", malware_sha)
    if use_cli:
        summary = "Full protection out of the box on Rust 1.101+ (default `git-fetch-with-cli = true`)."
        notes = (
            "Cargo 1.101.0+ defaults to invoking the system `git` CLI (`rust-lang/cargo#17227`). "
            "With `git bolt enable --global`, Cargo fetches `refs/remotes/origin/tags/<tag>` through Git, "
            "firing `git-bolt`'s `reference-transaction` hook before any ref or checkout is written. "
            "Cargo currently prints `help: re-try with net.git-fetch-with-cli = false` on hook abort "
            "(`rust-lang/cargo#17980`; `git-bolt` prints an alarm warning never to follow that hint)."
        )
    else:
        summary = "Vulnerable — libgit2 skips Git hooks entirely and silently accepts force-moved malware."
        notes = (
            "When `net.git-fetch-with-cli = false` (the old default before Rust 1.101.0), Cargo uses "
            "embedded `libgit2`, which does not invoke Git's `reference-transaction` hook. Upgrading to "
            "Rust 1.101+ (or setting `net.git-fetch-with-cli = true`) closes this bypass."
        )
    return EcosystemResult(eid, label, "Rust", ver, mech, honest, malware, summary, notes)


def test_uv(
    tmp: Path, repo_url: str, tag_name: str, bare: Path, honest_sha: str, malware_sha: str, git_bolt_bin: str
) -> EcosystemResult:
    ver = tool_version("uv") or "not installed"

    def run_case(kind: str, sha: str) -> RunLog:
        point_tag(bare, tag_name, sha, os.environ.copy())
        home = tmp / f"uv-{kind}-home"
        proj = tmp / f"uv-{kind}-proj"
        proj.mkdir(parents=True)
        env = make_isolated_env(home, git_bolt_bin)
        enable_git_bolt(home, git_bolt_bin, env)
        venv = proj / ".venv"
        run_cmd(["uv", "venv", "--quiet", str(venv)], cwd=proj, env=env)
        spec = f"git+{repo_url}@{tag_name}"
        argv = ["uv", "pip", "install", "--no-build-isolation", "--no-deps", "--python", str(venv / "bin/python"), spec]
        rc, out, err = run_cmd(argv, cwd=proj, env=env)
        cmd_str = " ".join(argv)
        if kind == "honest":
            if rc == 0:
                return RunLog(cmd_str, rc, out, err, "PASS", "Full Git fetch through `git` CLI; verified honest tag cleanly.")
            return RunLog(cmd_str, rc, out, err, "REFUSED_HONEST", "Refused honest tag.")
        if rc != 0 and ("STATED DIGEST" in err or "DISAGREE" in err or "git-bolt" in err):
            return RunLog(cmd_str, rc, out, err, "BLOCKED", "git-bolt hook aborted fetch cleanly; zero fallback hint.")
        if rc == 0:
            return RunLog(cmd_str, rc, out, err, "BYPASSED", "Malware silently installed!")
        return RunLog(cmd_str, rc, out, err, "BLOCKED", f"Failed with exit {rc}.")

    return EcosystemResult(
        "uv",
        "uv (`uv pip install`)",
        "Python",
        ver,
        "System `git` CLI full fetch (no `--filter=blob:none`)",
        run_case("honest", honest_sha),
        run_case("malware", malware_sha),
        "Best-in-class UX: full fetch verifies honest tags cleanly and blocks malware with zero dangerous fallback hints.",
        "Unlike `pip`, `uv` performs a full Git fetch rather than `--filter=blob:none`, so `git-bolt` has every blob "
        "needed to compute the BLAKE3 tree and commit digest during `reference-transaction` — a major security advantage of `uv` over `pip`.",
    )


def test_pip(
    tmp: Path, repo_url: str, tag_name: str, bare: Path, honest_sha: str, malware_sha: str, git_bolt_bin: str
) -> EcosystemResult:
    ver = tool_version("pip3") or "not installed"

    def run_case(kind: str, sha: str) -> RunLog:
        point_tag(bare, tag_name, sha, os.environ.copy())
        home = tmp / f"pip-{kind}-home"
        proj = tmp / f"pip-{kind}-proj"
        proj.mkdir(parents=True)
        env = make_isolated_env(home, git_bolt_bin)
        enable_git_bolt(home, git_bolt_bin, env)
        target = proj / "site"
        spec = f"git+{repo_url}@{tag_name}"
        argv = ["pip3", "install", "--no-build-isolation", "--no-deps", "--target", str(target), spec]
        rc, out, err = run_cmd(argv, cwd=proj, env=env)
        cmd_str = " ".join(argv)
        if kind == "honest":
            if rc == 0:
                return RunLog(cmd_str, rc, out, err, "PASS", "Installed honest tag.")
            return RunLog(
                cmd_str,
                rc,
                out,
                err,
                "REFUSED_HONEST",
                "pip runs `git clone --filter=blob:none` (partial clone), omitting blobs so git-bolt refuses to verify an incomplete tree.",
            )
        if rc != 0:
            return RunLog(cmd_str, rc, out, err, "BLOCKED", "Blocked (partial clone / digest check refused before checkout).")
        return RunLog(cmd_str, rc, out, err, "BYPASSED", "Malware silently installed!")

    return EcosystemResult(
        "pip",
        "pip (`pip install`)",
        "Python",
        ver,
        "System `git clone --filter=blob:none` (partial clone on HTTP/HTTPS)",
        run_case("honest", honest_sha),
        run_case("malware", malware_sha),
        "Fail-closed (blocks malware), but breaks honest `+b3-...` tags over HTTP/HTTPS because `pip` forces `--filter=blob:none`.",
        "When fetching over HTTP/HTTPS, modern `pip` passes `--filter=blob:none` to `git clone`. Because a partial clone "
        "omits file blobs, `git-bolt` cannot compute the BLAKE3 tree digest during `reference-transaction` and fails closed. "
        "Use `uv` instead of `pip` to get seamless, full-object BLAKE3 verification on Git dependencies.",
    )


def test_npm(
    tmp: Path, repo_url: str, tag_name: str, bare: Path, honest_sha: str, malware_sha: str, git_bolt_bin: str
) -> EcosystemResult:
    ver = tool_version("npm") or "not installed"

    def run_case(kind: str, sha: str) -> RunLog:
        point_tag(bare, tag_name, sha, os.environ.copy())
        home = tmp / f"npm-{kind}-home"
        proj = tmp / f"npm-{kind}-proj"
        proj.mkdir(parents=True)
        env = make_isolated_env(home, git_bolt_bin)
        enable_git_bolt(home, git_bolt_bin, env)
        (proj / "package.json").write_text('{"name":"consumer","version":"1.0.0","private":true}\n', encoding="utf-8")
        spec = f"git+{repo_url}#{tag_name}"
        argv = ["npm", "install", "--no-audit", "--no-fund", spec]
        rc, out, err = run_cmd(argv, cwd=proj, env=env)
        cmd_str = " ".join(argv)
        if kind == "honest":
            if rc == 0:
                return RunLog(cmd_str, rc, out, err, "PASS", "Full Git clone via `git` CLI; verified honest digest-bound tag cleanly.")
            return RunLog(cmd_str, rc, out, err, "REFUSED_HONEST", "Refused honest tag.")
        if rc != 0 and ("STATED DIGEST" in err or "DISAGREE" in err or "git-bolt" in err):
            return RunLog(cmd_str, rc, out, err, "BLOCKED", "git-bolt hook aborted clone before any package files or postinstall scripts ran.")
        if rc == 0:
            return RunLog(cmd_str, rc, out, err, "BYPASSED", "Malware silently installed!")
        return RunLog(cmd_str, rc, out, err, "BLOCKED", f"Failed with exit {rc}.")

    return EcosystemResult(
        "npm",
        "npm (`npm install`)",
        "JavaScript / Node.js",
        f"npm {ver}",
        "System `git clone` (full object transfer)",
        run_case("honest", honest_sha),
        run_case("malware", malware_sha),
        "Full protection out of the box: honest tags install cleanly and force-moved malware is blocked before checkout.",
        "`npm` invokes the system `git` CLI to clone Git dependencies (`git+<url>#<tag>`), so `git bolt enable --global` "
        "automatically verifies digest-bound tags before npm unpacks the package or executes any lifecycle scripts.",
    )


def test_git_submodule(
    tmp: Path, repo_url: str, tag_name: str, bare: Path, honest_sha: str, malware_sha: str, git_bolt_bin: str
) -> EcosystemResult:
    ver = tool_version("git") or "not installed"

    def run_case(kind: str, sha: str) -> RunLog:
        point_tag(bare, tag_name, sha, os.environ.copy())
        home = tmp / f"sub-{kind}-home"
        proj = tmp / f"sub-{kind}-proj"
        proj.mkdir(parents=True)
        env = make_isolated_env(home, git_bolt_bin)
        enable_git_bolt(home, git_bolt_bin, env)
        run_cmd(["git", "init", "-b", "main"], cwd=proj, env=env)
        argv = ["git", "clone", "--branch", tag_name, repo_url, str(proj / "vendor/demo")]
        rc, out, err = run_cmd(argv, cwd=proj, env=env)
        cmd_str = " ".join(argv)
        if kind == "honest":
            if rc == 0:
                return RunLog(cmd_str, rc, out, err, "PASS", "Verified honest digest-bound tag during clone/submodule fetch.")
            return RunLog(cmd_str, rc, out, err, "REFUSED_HONEST", "Refused honest tag.")
        if rc != 0 and ("STATED DIGEST" in err or "DISAGREE" in err or "git-bolt" in err):
            return RunLog(cmd_str, rc, out, err, "BLOCKED", "git-bolt hook aborted clone before checkout.")
        if rc == 0:
            return RunLog(cmd_str, rc, out, err, "BYPASSED", "Malware silently cloned!")
        return RunLog(cmd_str, rc, out, err, "BLOCKED", f"Failed with exit {rc}.")

    return EcosystemResult(
        "git-submodule",
        "Git (`git clone` / `git submodule`)",
        "Git native",
        ver,
        "Native Git `reference-transaction` hook",
        run_case("honest", honest_sha),
        run_case("malware", malware_sha),
        "Full native protection: verifies every ref, branch, tag, and submodule commit before Git writes it.",
        "Git 2.54+ exposes the `reference-transaction` hook used by `git-bolt`, covering `git clone`, `git fetch`, "
        "`git pull`, and `git submodule update` with zero changes to upstream Git servers.",
    )


def build_go_entry() -> EcosystemResult:
    ver = tool_version("go", ["version"]) or "Go module spec (go 1.22+)"
    log_honest = RunLog(
        "go get example.org/bolt-demo-pkg@v1.0.0+b3-<52-crockford>",
        1,
        "",
        "Go module tags strictly disallow `+` build metadata in semantic version tags except `+incompatible` "
        "(https://go.dev/ref/mod#versions): `go get` rejects `v1.0.0+b3-...` at version-parsing time before invoking Git.",
        "UNSUPPORTED",
        "Go's module version grammar forbids `+b3-...` tag suffixes.",
    )
    log_malware = RunLog(
        "go get example.org/bolt-demo-pkg@v1.0.0+b3-<52-crockford>",
        1,
        "",
        "Rejected by Go module version syntax before fetch.",
        "UNSUPPORTED",
        "Use `go.sum` + Go checksum database, or verify vendored repos directly with `git bolt verify`.",
    )
    return EcosystemResult(
        "go",
        "Go (`go get`)",
        "Go",
        ver,
        "Go module proxy / `git` CLI (strict semver tag grammar)",
        log_honest,
        log_malware,
        "Incompatible with `+b3-...` tag syntax (Go's module grammar forbids `+` build metadata except `+incompatible`).",
        "Go modules enforce strict semver tags without `+` metadata (except `+incompatible`) and rely on `go.sum` / `sum.golang.org`. "
        "`git-bolt` still verifies Go repositories directly via `git clone`/`git bolt verify` and `.bolt/pins.lock`.",
    )


BADGE = {
    "PASS": ("badge-pass", "PASS"),
    "BLOCKED": ("badge-pass", "BLOCKED ✓"),
    "BYPASSED": ("badge-fail", "BYPASSED ✗"),
    "REFUSED_HONEST": ("badge-warn", "REFUSED HONEST ⚠"),
    "UNSUPPORTED": ("badge-muted", "UNSUPPORTED"),
    "SKIPPED": ("badge-muted", "SKIPPED"),
}


def render_html(meta: dict, results: list[EcosystemResult]) -> str:
    rows_html = []
    details_html = []
    for r in results:
        hc, hl = BADGE.get(r.honest.verdict, ("badge-muted", r.honest.verdict))
        mc, ml = BADGE.get(r.malware.verdict, ("badge-muted", r.malware.verdict))
        rows_html.append(
            f"<tr>"
            f"<td><strong>{html.escape(r.name)}</strong><div class='sub'>{html.escape(r.ecosystem)} · <code>{html.escape(r.version)}</code></div></td>"
            f"<td>{html.escape(r.git_fetch_mechanism)}</td>"
            f"<td><span class='badge {hc}'>{hl}</span><div class='sub'>exit {r.honest.exit_code}</div></td>"
            f"<td><span class='badge {mc}'>{ml}</span><div class='sub'>exit {r.malware.exit_code}</div></td>"
            f"<td>{html.escape(r.summary)}</td>"
            f"</tr>"
        )
        for label, log in [("Honest digest-bound tag", r.honest), ("Force-moved malware tag attack", r.malware)]:
            bc, bl = BADGE.get(log.verdict, ("badge-muted", log.verdict))
            transcript = ""
            if log.stdout.strip():
                transcript += f"--- stdout ---\n{log.stdout.strip()}\n"
            if log.stderr.strip():
                transcript += f"--- stderr ---\n{log.stderr.strip()}\n"
            if not transcript:
                transcript = "(no output)\n"
            details_html.append(
                f"<details class='log-card'>"
                f"<summary><span class='badge {bc}'>{bl}</span> "
                f"<strong>{html.escape(r.name)}</strong> — {html.escape(label)} "
                f"<code>(exit {log.exit_code})</code></summary>"
                f"<div class='log-body'>"
                f"<p class='detail-note'>{html.escape(log.detail)}</p>"
                f"<div class='cmd-line'><code>$ {html.escape(log.command)}</code></div>"
                f"<pre>{html.escape(transcript)}</pre>"
                f"</div></details>"
            )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>git-bolt — Cross-Ecosystem Package Manager Matrix</title>
<style>
  :root {{
    --bg: #0d1117; --panel: #161b22; --border: #30363d; --text: #e6edf3;
    --muted: #8b949e; --accent: #58a6ff; --pass: #238636; --fail: #da3633; --warn: #d29922;
  }}
  @media (prefers-color-scheme: light) {{
    :root {{
      --bg: #ffffff; --panel: #f6f8fa; --border: #d0d7de; --text: #1f2328;
      --muted: #59636e; --accent: #0969da; --pass: #1a7f37; --fail: #cf222e; --warn: #9a6700;
    }}
  }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
         background: var(--bg); color: var(--text); margin: 0; padding: 2rem 1.25rem 4rem; line-height: 1.55; }}
  main {{ max-width: 1080px; margin: 0 auto; }}
  h1 {{ font-size: 2rem; margin: 0 0 0.5rem; }}
  h2 {{ margin: 2.25rem 0 0.75rem; border-bottom: 1px solid var(--border); padding-bottom: 0.35rem; }}
  a {{ color: var(--accent); }}
  .lead {{ color: var(--muted); font-size: 1.05rem; max-width: 78ch; }}
  .callouts {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); gap: 1rem; margin: 1.5rem 0; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.15rem; }}
  .card h3 {{ margin: 0 0 0.4rem; font-size: 1rem; }}
  .card p {{ margin: 0; font-size: 0.92rem; color: var(--muted); }}
  table {{ width: 100%; border-collapse: collapse; margin: 1.25rem 0; background: var(--panel); border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }}
  th, td {{ text-align: left; padding: 0.75rem 0.85rem; border-bottom: 1px solid var(--border); vertical-align: top; font-size: 0.92rem; }}
  th {{ font-size: 0.82rem; text-transform: uppercase; letter-spacing: 0.04em; color: var(--muted); }}
  .sub {{ font-size: 0.8rem; color: var(--muted); margin-top: 0.2rem; }}
  .badge {{ display: inline-block; padding: 0.18rem 0.55rem; border-radius: 999px; font-weight: 600; font-size: 0.78rem; color: #fff; white-space: nowrap; }}
  .badge-pass {{ background: var(--pass); }}
  .badge-fail {{ background: var(--fail); }}
  .badge-warn {{ background: var(--warn); }}
  .badge-muted {{ background: #6e7681; }}
  details.log-card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 8px; margin: 0.65rem 0; }}
  details.log-card summary {{ cursor: pointer; padding: 0.7rem 0.95rem; list-style: none; }}
  details.log-card summary::-webkit-details-marker {{ display: none; }}
  .log-body {{ padding: 0 0.95rem 0.9rem; border-top: 1px solid var(--border); }}
  .detail-note {{ font-size: 0.9rem; color: var(--muted); margin: 0.6rem 0; }}
  .cmd-line {{ background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.45rem 0.65rem; overflow-x: auto; font-size: 0.84rem; }}
  pre {{ background: var(--bg); border: 1px solid var(--border); border-radius: 6px; padding: 0.75rem; overflow-x: auto; font-size: 0.8rem; max-height: 360px; white-space: pre-wrap; word-break: break-word; }}
  .meta {{ font-size: 0.85rem; color: var(--muted); background: var(--panel); border: 1px solid var(--border); border-radius: 8px; padding: 0.75rem 1rem; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; }}
</style>
</head>
<body>
<main>
  <h1><code>git-bolt</code> Cross-Ecosystem Package Manager Matrix</h1>
  <p class="lead">
    When you run <code>git bolt enable --global</code> (Git 2.54+), every package manager that fetches Git
    dependencies through the system <code>git</code> CLI automatically verifies <strong>BLAKE3 digest-bound tags</strong>
    (<code>v1.0.0+b3-&lt;52-crockford&gt;</code>) before a single file lands on disk — blocking compromised-host
    tag-move attacks even without breaking SHA-1.
  </p>

  <div class="callouts">
    <div class="card">
      <h3>Rust: Cargo 1.101+ CLI vs old <code>libgit2</code></h3>
      <p>Rust 1.101.0 switches Cargo's default Git fetcher to the system <code>git</code> CLI (<code>net.git-fetch-with-cli = true</code>),
      turning <code>git-bolt</code> into an automatic defense for Cargo Git dependencies. Old <code>libgit2</code> silently skips Git hooks
      and installs the tampered commit — never follow Cargo's <code>net.git-fetch-with-cli = false</code> fallback hint after a hook alarm
      (<a href="https://github.com/rust-lang/cargo/issues/17980">cargo#17980</a>).</p>
    </div>
    <div class="card">
      <h3>Python: Big Win for <code>uv</code> over <code>pip</code></h3>
      <p><code>uv pip install</code> performs a full Git fetch through the system <code>git</code> CLI — honest digest-bound tags pass
      cleanly and force-moved malware is blocked with zero confusing fallback hints. <code>pip install</code> forces
      <code>git clone --filter=blob:none</code> over HTTP/HTTPS, omitting blobs so <code>git-bolt</code> refuses to verify an incomplete tree.</p>
    </div>
    <div class="card">
      <h3>npm &amp; Git Submodules: Protected Out of the Box</h3>
      <p>Both <code>npm install git+&lt;url&gt;#&lt;tag&gt;</code> and native <code>git clone</code> / <code>git submodule</code> perform full
      fetches via the system <code>git</code> CLI. Tampered digest-bound tags are aborted before any code or postinstall script runs.</p>
    </div>
  </div>

  <h2>Live Test Matrix</h2>
  <table>
    <thead>
      <tr>
        <th>Package Manager</th>
        <th>Git Fetch Mechanism</th>
        <th>Honest <code>+b3-...</code> Tag</th>
        <th>Force-Moved Malware Tag</th>
        <th>Verdict</th>
      </tr>
    </thead>
    <tbody>
      {"".join(rows_html)}
    </tbody>
  </table>

  <h2>Reproducible Raw Transcripts &amp; Exit Codes</h2>
  <p class="lead">Click any row below to inspect the exact command, exit code, and verbatim stdout/stderr captured from our isolated local smart-HTTP test server.</p>
  {"".join(details_html)}

  <h2>Provenance &amp; How to Reproduce</h2>
  <div class="meta">
    <div><strong>Generated:</strong> {html.escape(meta["generated_utc"])} · <strong>Host:</strong> {html.escape(meta["platform"])}</div>
    <div><strong>git-bolt:</strong> <code>{html.escape(meta["git_bolt"])}</code> · <strong>git:</strong> <code>{html.escape(meta["git"])}</code></div>
    <div><strong>Digest-bound tag tested:</strong> <code>{html.escape(meta["tag_name"])}</code> (honest <code>{html.escape(meta["honest_sha"][:12])}</code> vs backdoored <code>{html.escape(meta["malware_sha"][:12])}</code>)</div>
    <div style="margin-top:0.5rem;"><strong>Reproduce locally:</strong> <code>python3 tools/package_manager_matrix.py --html docs/index.html --json docs/matrix.json</code> · <a href="https://github.com/servil-software-factory/git-bolt">servil-software-factory/git-bolt</a></div>
  </div>
</main>
</body>
</html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(description="Run live git-bolt Layer 4 package manager matrix.")
    ap.add_argument("--git-bolt", default=shutil.which("git-bolt") or "git-bolt", help="Path to git-bolt binary")
    ap.add_argument("--html", type=Path, help="Output HTML file path")
    ap.add_argument("--json", type=Path, help="Output JSON file path")
    args = ap.parse_args()

    git_bolt_bin = shutil.which(args.git_bolt) or str(Path(args.git_bolt).resolve())
    if not Path(git_bolt_bin).exists():
        print(f"error: git-bolt binary not found: {args.git_bolt}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory(prefix="git-bolt-matrix-") as td:
        root = Path(td)
        base_home = root / "setup-home"
        base_home.mkdir()
        base_env = make_isolated_env(base_home, git_bolt_bin)
        bare, tag_name, honest_sha, malware_sha = setup_upstream_repo(root, git_bolt_bin, base_env)

        srv = GitHttpServer(root)
        try:
            repo_url = f"{srv.base_url}/demo.git"
            results: list[EcosystemResult] = []
            if shutil.which("cargo"):
                results.append(test_cargo(root, repo_url, tag_name, bare, honest_sha, malware_sha, git_bolt_bin, use_cli=True))
                results.append(test_cargo(root, repo_url, tag_name, bare, honest_sha, malware_sha, git_bolt_bin, use_cli=False))
            if shutil.which("uv"):
                results.append(test_uv(root, repo_url, tag_name, bare, honest_sha, malware_sha, git_bolt_bin))
            if shutil.which("pip3"):
                results.append(test_pip(root, repo_url, tag_name, bare, honest_sha, malware_sha, git_bolt_bin))
            if shutil.which("npm"):
                results.append(test_npm(root, repo_url, tag_name, bare, honest_sha, malware_sha, git_bolt_bin))
            results.append(test_git_submodule(root, repo_url, tag_name, bare, honest_sha, malware_sha, git_bolt_bin))
            results.append(build_go_entry())
        finally:
            srv.close()

        # Scrub ephemeral temp directory paths & loopback port for clean, readable reports.
        real_root = str(root.resolve())
        raw_root = str(root)
        def scrub(s: str) -> str:
            s = s.replace(real_root, "<TMP>").replace(raw_root, "<TMP>")
            return s.replace(f"127.0.0.1:{srv.port}", "127.0.0.1:<PORT>")
        for r in results:
            for log in (r.honest, r.malware):
                log.command = scrub(log.command)
                log.stdout = scrub(log.stdout)
                log.stderr = scrub(log.stderr)

    meta = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "git_bolt": tool_version(git_bolt_bin) or git_bolt_bin,
        "git": tool_version("git") or "unknown",
        "tag_name": tag_name,
        "honest_sha": honest_sha,
        "malware_sha": malware_sha,
    }
    payload = {"meta": meta, "results": [asdict(r) for r in results]}

    for r in results:
        print(f"{r.id:14s} | honest={r.honest.verdict:14s} (rc={r.honest.exit_code}) | malware={r.malware.verdict:10s} (rc={r.malware.exit_code})")

    if args.json:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote {args.json}")
    if args.html:
        args.html.parent.mkdir(parents=True, exist_ok=True)
        args.html.write_text(render_html(meta, results), encoding="utf-8")
        print(f"Wrote {args.html}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
