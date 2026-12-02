#!/usr/bin/env python3
"""Owner-run signing tool for the signed intel release (release.json + release.json.sig).

RUNBOOK - run a trusted copy installed from origin/main, NEVER the copy on the PR branch
(a PR could alter the tool or release_index.py to hide changes or sign other bytes):

    D=~/.local/share/androdr-signing; mkdir -p $D
    git -C <repo> fetch origin
    git -C <repo> show origin/main:scripts/sign-release.py     > $D/sign-release.py
    git -C <repo> show origin/main:validation/release_index.py > $D/release_index.py
    python3 $D/sign-release.py --repo <repo> --expect-head <reviewed commit sha>

Both files must sit in the same directory; release_index is imported from there, never
from the repo. The tool refuses to run from inside the repo's work tree and prints a
loud WARNING if the PR changes either file vs origin/main.

It fetches origin, refuses unless HEAD is the reviewed commit named by --expect-head (full sha
or a prefix of at least 12 hex characters), refuses on a dirty tree or a branch behind origin/main, checks every rules.txt entry,
regenerates both manifests, shows ALL changes vs origin/main, asks for an explicit 'y',
signs with the (hardware) release key, self-verifies against validation/allowed_signers and checks the signature records
user presence + verification (fingerprint or PIN),
and stages (never commits) the result. Anything signed is shippable.
"""
import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import time

SELF = pathlib.Path(__file__).resolve()
sys.path.insert(0, str(SELF.parent))  # trusted release_index lives beside this file
import release_index  # noqa: E402

REPO = None  # set from --repo in main()
TOOL_FILES = ("scripts/sign-release.py", "validation/release_index.py")

NAMESPACE = "androdr-intel-release"
PRINCIPAL = "androdr-release"
DEFAULT_KEY = "~/.ssh/id_ed25519_sk_androdr_release"

# Exact commands from CLAUDE.md (run under `set -euo pipefail`).
RULES_MANIFEST_CMD = (
    'while read -r f; do printf \'%s  %s\\n\' "$(sha256sum "$f" | cut -d\' \' -f1)" "$f"; '
    "done < rules.txt > rules.sha256"
)
IOC_MANIFEST_CMD = (
    "for f in $(ls ioc-data/*.yml | sort); do "
    'printf \'%s  %s\\n\' "$(sha256sum "$f" | cut -d\' \' -f1)" "$f"; '
    "done > ioc-data.sha256"
)


def run(args, **kw):
    return subprocess.run(args, cwd=REPO, check=True, text=True, **kw)


def refuse_if_inside_repo(script: pathlib.Path, repo: pathlib.Path) -> None:
    """Exit if the running tool lives inside the repo it is about to sign."""
    script, repo = script.resolve(), repo.resolve()
    if script == repo or repo in script.parents:
        sys.exit(f"refusing: this tool ({script}) is inside the repo being signed ({repo}); "
                 "install a trusted copy from origin/main (see the runbook in the docstring)")


def tool_change_warning(repo: pathlib.Path) -> str:
    """Loud WARNING text if the PR changes the signing tool files vs origin/main, else ''."""
    changed = subprocess.run(["git", "--literal-pathspecs", "diff", "--name-only", "origin/main",
                              "--", *TOOL_FILES], cwd=repo, check=True, text=True,
                             capture_output=True).stdout.split()
    if not changed:
        return ""
    return ("!!! WARNING: this PR changes the signing tooling vs origin/main: "
            + ", ".join(changed) + " - review those changes before signing !!!")


_IOC_NAME = re.compile(r"^ioc-data/[A-Za-z0-9._-]+\.yml$")


def check_ioc_files(repo: pathlib.Path) -> list:
    """ioc-data/*.yml must be non-empty, plain-named regular files (no symlinks) inside the repo."""
    d = repo / "ioc-data"
    names = sorted(f"ioc-data/{p.name}" for p in d.iterdir()) if d.is_dir() else []
    names = [n for n in names if n.endswith(".yml") or (repo / n).is_symlink()]
    if not names:
        return ["ioc-data has no .yml files (an empty manifest must never be signed)"]
    problems = [f"ioc-data entry has a non-plain name: {n!r}" for n in names if not _IOC_NAME.fullmatch(n)]
    problems += check_entries_exist(repo, [n for n in names if _IOC_NAME.fullmatch(n)])
    return problems


def check_entries_exist(repo: pathlib.Path, entries) -> list:
    """Every rules.txt entry must be a regular file (not a symlink) inside the repo."""
    root = repo.resolve()
    problems = []
    for e in entries:
        p = repo / e
        if p.is_symlink() or not p.is_file() or root not in p.resolve().parents:
            problems.append(f"rules.txt entry is missing or not a regular file: {e!r}")
    return problems


def git_out(*args):
    return run(["git", *args], capture_output=True).stdout


def main_version() -> int:
    """Version of origin/main:release.json, or 0 if the file is absent there."""
    r = subprocess.run(["git", "show", "origin/main:release.json"], cwd=REPO,
                       capture_output=True)
    if r.returncode != 0:
        return 0
    return int(json.loads(r.stdout.decode("utf-8"))["version"])


def delivered_files():
    return [l for l in (REPO / "rules.txt").read_text().splitlines() if l.strip()]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--repo", required=True, help="rules checkout to sign")
    ap.add_argument("--expect-head", required=True, metavar="SHA",
                    help="the reviewed commit (full sha or >= 12-char prefix); refuses unless it is HEAD")
    ap.add_argument("--key", default=DEFAULT_KEY, help="signing key handle (default: %(default)s)")
    ap.add_argument("--allowed-signers", default=None,
                    help="allowed_signers file for self-verification "
                         "(default: <repo>/validation/allowed_signers; override for testing)")
    args = ap.parse_args()
    global REPO
    REPO = pathlib.Path(args.repo).resolve()
    refuse_if_inside_repo(SELF, REPO)
    allowed_signers = args.allowed_signers or str(REPO / "validation" / "allowed_signers")
    key = os.path.expanduser(args.key)

    # 0. Fresh origin/main, and HEAD is exactly the commit that was reviewed.
    fetched = subprocess.run(["git", "fetch", "origin"], cwd=REPO, capture_output=True, text=True)
    if fetched.returncode != 0:
        sys.exit(f"refusing: git fetch origin failed: {fetched.stderr.strip()}")
    head = git_out("rev-parse", "HEAD").strip()
    expect = args.expect_head.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{12,40}", expect):
        sys.exit("refusing: --expect-head must be at least 12 hex characters of the reviewed commit")
    if not head.startswith(expect):
        sys.exit(f"refusing: HEAD {head} does not match --expect-head {expect} "
                 "(sign only the commit that was reviewed)")

    # 1. Clean tree, up to date with origin/main.
    if git_out("status", "--porcelain").strip():
        sys.exit("refusing: working tree is not clean")
    if subprocess.run(["git", "merge-base", "--is-ancestor", "origin/main", "HEAD"],
                      cwd=REPO).returncode != 0:
        sys.exit("refusing: branch is not up to date with origin/main (fetch and rebase first)")

    # 1b. rules.txt entries must be plain relative paths (no pathspec magic, no options).
    bad = release_index.check_rules_entries(delivered_files())
    bad += check_entries_exist(REPO, delivered_files())
    bad += check_ioc_files(REPO)
    if bad:
        sys.exit("refusing: " + "; ".join(bad))

    # 2. Regenerate manifests.
    run(["bash", "-c", "set -euo pipefail; " + RULES_MANIFEST_CMD])
    run(["bash", "-c", "set -euo pipefail; " + IOC_MANIFEST_CMD])
    rules_manifest = (REPO / "rules.sha256").read_bytes()
    ioc_manifest = (REPO / "ioc-data.sha256").read_bytes()

    # 3. Build the index.
    index = release_index.build(main_version(), int(time.time()), rules_manifest, ioc_manifest)
    version = json.loads(index)["version"]

    # 4. Show what is being signed.
    warning = tool_change_warning(REPO)
    if warning:
        print(warning)
    print(f"HEAD: {head}")
    print(f"version: {version}")
    print("ALL changed files vs origin/main (added, deleted, path; then mode changes):")
    stat = git_out("--literal-pathspecs", "diff", "--numstat", "--summary", "--no-renames", "origin/main")
    print(stat.rstrip() or "  (none)")
    print(f"rules.sha256     sha256: {release_index.sha256(rules_manifest)}")
    print(f"ioc-data.sha256  sha256: {release_index.sha256(ioc_manifest)}")
    if input("Sign this release? Type y to continue: ").strip() != "y":
        sys.exit("aborted: nothing signed")

    # 5. Sign (owner touches the key and scans a fingerprint).
    release = REPO / "release.json"
    sig = REPO / "release.json.sig"
    release.write_bytes(index)
    if sig.exists():
        sig.unlink()
    run(["ssh-keygen", "-Y", "sign", "-f", key, "-n", NAMESPACE, "release.json"])

    # 6. Self-verify, then stage (do not commit).
    with release.open("rb") as f:
        run(["ssh-keygen", "-Y", "verify", "-f", allowed_signers, "-I", PRINCIPAL,
             "-n", NAMESPACE, "-s", "release.json.sig"], stdin=f)
    flag_problems = release_index.check_signature_flags(sig.read_text())
    if flag_problems:
        sys.exit("refusing: " + "; ".join(flag_problems))
    run(["git", "add", "rules.sha256", "ioc-data.sha256", "release.json", "release.json.sig"])
    print("signed, verified and staged. Review, then commit.")


if __name__ == "__main__":
    main()
