#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]:-scripts/privacy-check.sh}")/.."
exec python3 - "$@" <<'PY'
import argparse
import ipaddress
import os
from pathlib import Path
import re
import stat
import subprocess
import sys

# All restricted terms are escaped so this audit script itself stays generic.
INTERNAL = (
    r"\u5b57\u8282|\u98de\u4e66|"
    r"\b\x6cark\b|\x6carkoffice|\x6cark-cli|\x6carkx|\x66eishu|"
    r"\x62yted|\x62ytedcli|\x63ode\.\x62yted\.org|"
    r"\x73uper[\s_-]?\x72elay|\x6clmbox|\b\x74rae\b|\x73eed[\s_-]?\x73sd|\b\x73sd\b|"
    r"\x6buka|\x63laudedev|\x73gproxy|"
    r"\x63odedev|\x61gentdev|\x63orplink|\x6deego|\x62its\.|\x68erdr|"
    r"\x63se-flow|\x64mit|\x74ongke|\x63li_[a-f0-9]{16}\b"
)

EMAIL = r"""[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@([A-Z0-9-]+(?:\.[A-Z0-9-]+)+)(?![A-Z0-9_-])"""
ALLOWED_EMAILS = {"users.noreply.github.com", "example.com", "internal.example.com"}
ALLOWED_EXACT_EMAILS = {"noreply@github.com"}

PATTERNS = {
    "internal identifier": (INTERNAL, None),
    "IPv4": (r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9]|\.[0-9])", "ipv4"),
    "IPv6": (r"(?<![\w:])(?:[a-f0-9]{0,4}:){2,7}[a-f0-9]{0,4}(?:%[\w.-]+)?(?![\w:])", "ipv6"),
    "email": (EMAIL, "email"),
    "UUID": (r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", None),
    "key material": (r"\bPRIVATE\s+KEY\b", None),
    "credential token": (
        r"\b(?:s[k]-[A-Z0-9_-]{8,}|g[h][pousr]_[A-Z0-9_]{8,}|github_pat_[A-Z0-9_]{8,}|"
        r"xox[baprs]-[A-Z0-9-]{8,}|(?:AKIA|ASIA)[A-Z0-9]{16}|ya29\.[A-Z0-9_.-]{12,}|"
        r"eyJ[A-Z0-9_-]{6,}\.[A-Z0-9_-]{6,}\.[A-Z0-9_-]{6,}|"
        r"(?:ssh-rsa|ssh-ed25519)\s+[A-Z0-9+/]{40,}={0,2})", None,
    ),
    "credential assignment": (
        r"""(?<![\w-])["']?(?:api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|"""
        r"""private[_-]?key|public[_-]?key|short[_-]?id|password|bearer)["']?\s*[:= ]\s*["']?"""
        r"""([A-Z0-9][A-Z0-9_./+=-]{7,})(?![\w-])""", "assignment"
    ),
}
COMPILED = [(label, re.compile(pattern, re.I), rule) for label, (pattern, rule) in PATTERNS.items()]
ALLOWED_IPV4 = [ipaddress.ip_network(block) for block in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "127.0.0.1/32", "0.0.0.0/32"
)]
ALLOWED_IPV6 = [ipaddress.ip_network(block) for block in (
    "::/128", "::1/128", "2001:db8::/32"
)]
SKIP_DIRS = {".git", "bin", "dist"}


def blocked(match, rule):
    if rule == "email":
        if match.group(0).lower() in ALLOWED_EXACT_EMAILS:
            return False
        return match.group(1).lower() not in ALLOWED_EMAILS
    if rule == "assignment":
        val = match.group(1).lower()
        return val not in {"required", "placeholder", "test-secret-ref", "asset_kernel_l2_api_key", "asset_kernel_l3_api_key"}
    if rule == "ipv4":
        octets = [int(part) for part in match.group().split(".")]
        if max(octets) > 255:
            return False
        address = ipaddress.ip_address(bytes(octets))
        return not any(address in network for network in ALLOWED_IPV4)
    if rule == "ipv6":
        try:
            address = ipaddress.IPv6Address(match.group().split("%")[0])
            return not any(address in network for network in ALLOWED_IPV6)
        except ValueError:
            return False
    return True


def redact(text):
    spans = sorted((match.start(), match.end())
                   for _, pattern, rule in COMPILED
                   for match in pattern.finditer(text) if blocked(match, rule))
    output = []
    cursor = 0
    for start, end in spans:
        if start >= cursor:
            output += [text[cursor:start], "<redacted>"]
        cursor = max(cursor, end)
    return ascii("".join(output) + text[cursor:])


def git(*args):
    result = subprocess.run(["git", "--no-replace-objects", *args],
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True)
    return result.stdout


class Audit:
    def __init__(self):
        self.hits = 0
        self.files = 0
        self.commits = 0
        self.blobs = {}

    def hit(self, path, rule, line=None):
        location = "{}:{}".format(redact(path), line) if line is not None else redact(path)
        print("{}: {}".format(location, rule), file=sys.stderr)
        self.hits += 1

    def matches(self, text):
        for label, pattern, rule in COMPILED:
            found = set(text.count("\n", 0, match.start()) + 1
                        for match in pattern.finditer(text) if blocked(match, rule))
            for number in sorted(found):
                yield label, number

    def scan(self, location, data):
        for label, number in self.content_matches(data):
            self.hit(location, label, number)

    def content_matches(self, data):
        encoding = "utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8"
        return list(self.matches(data.decode(encoding, errors="replace")))

    def name(self, location, path):
        for label, _ in self.matches(path):
            self.hit(location, label + " in name")

    def worktree(self, root):
        def onerror(error):
            self.hit(str(error.filename), "cannot read directory")

        for parent, dirs, files in os.walk(str(root), onerror=onerror):
            dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
            for name in sorted(dirs + files):
                if name in SKIP_DIRS:
                    continue
                path = Path(parent) / name
                relative = str(path.relative_to(root))
                self.name(relative, name)
                mode = path.lstat().st_mode
                if stat.S_ISDIR(mode):
                    continue
                self.files += 1
                if stat.S_ISLNK(mode):
                    self.scan(relative, os.fsencode(os.readlink(str(path))))
                    try:
                        path.resolve().relative_to(root)
                    except (OSError, RuntimeError, ValueError):
                        self.hit(relative, "link points outside the repository")
                elif stat.S_ISREG(mode):
                    self.scan(relative, path.read_bytes())
                else:
                    self.hit(relative, "unsupported file type")

    def object(self, source, path_bytes, oid):
        path = os.fsdecode(path_bytes)
        location = source + ":" + path
        self.name(location, path)
        if oid not in self.blobs:
            self.blobs[oid] = self.content_matches(git("cat-file", "blob", oid))
        for label, number in self.blobs[oid]:
            self.hit(location, label, number)

    def index(self):
        for entry in git("ls-files", "--stage", "-z").split(b"\0"):
            if entry:
                record, path = entry.split(b"\t", 1)
                mode, oid, _ = record.decode("ascii").split(" ")
                if mode == "160000":
                    self.hit("index:" + os.fsdecode(path), "unscanned submodule")
                else:
                    self.object("index", path, oid)

    def history(self, base, tip):
        trees = set()
        revisions = [tip, "--not", base] if base else [tip]
        commit_ids = git("rev-list", *revisions).decode("ascii").splitlines()
        for commit in commit_ids:
            self.commits += 1
            tree, author_name, author_email, committer_name, committer_email, message = git(
                "show", "-s", "--format=%T%x00%an%x00%ae%x00%cn%x00%ce%x00%B", commit
            ).split(b"\0", 5)
            self.scan(commit[:12] + ":author name", author_name)
            self.scan(commit[:12] + ":committer name", committer_name)
            for role, data in (("author email", author_email), ("committer email", committer_email)):
                location = commit[:12] + ":" + role
                if not re.fullmatch(EMAIL, data.decode("utf-8", errors="replace"), re.I):
                    self.hit(location, "invalid email")
                self.scan(location, data)
            self.scan(commit[:12] + ":message", message)
            if tree in trees:
                continue
            trees.add(tree)
            for entry in git("ls-tree", "-rz", commit).split(b"\0"):
                if entry:
                    record, path = entry.split(b"\t", 1)
                    _, kind, oid = record.decode("ascii").split(" ")
                    if kind == "blob":
                        self.object(commit[:12], path, oid)
                    else:
                        self.hit(commit[:12] + ":" + os.fsdecode(path), "unscanned submodule")


def main():
    parser = argparse.ArgumentParser(description="Audit the repository for internal terms and secrets.")
    base_options = parser.add_mutually_exclusive_group()
    base_options.add_argument("--base", help="Baseline commit (default: origin/main).")
    base_options.add_argument("--initial", action="store_true", help="Audit without a remote baseline.")
    parser.add_argument("--tip", default="HEAD")
    args = parser.parse_args()
    audit = Audit()
    try:
        audit.worktree(Path.cwd().resolve())
        audit.index()
        if args.initial and args.tip == "HEAD" and not git("rev-list", "--all", "--max-count=1"):
            git("symbolic-ref", "--quiet", "HEAD")
        else:
            base = None
            if not args.initial:
                base_ref = args.base or "refs/remotes/origin/main"
                base = git("rev-parse", "--verify", "--end-of-options", base_ref + "^{commit}").decode().strip()
            tip = git("rev-parse", "--verify", "--end-of-options", args.tip + "^{commit}").decode().strip()
            audit.history(base, tip)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print("Privacy check incomplete ({})".format(type(error).__name__), file=sys.stderr)
        return 2
    print("Privacy check: {} hits, {} worktree files, {} outgoing commits".format(
        audit.hits, audit.files, audit.commits))
    return int(bool(audit.hits))


if __name__ == "__main__":
    sys.exit(main())
PY
