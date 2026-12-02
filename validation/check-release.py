#!/usr/bin/env python3
"""CI gate for the signed intel release (release.json + release.json.sig).

Checks, failing closed with ::error:: lines (exit 1):
  * release.json and release.json.sig exist and release.json is consistent with
    rules.sha256 / ioc-data.sha256 (validation/release_index.py) and rules.txt entries
    are plain relative .yml paths;
  * every trusted signer line carries verify-required;
  * the signature verifies against the TRUSTED signer list, and a one-byte-tampered copy
    of release.json does not (self-test of the verifier);
  * with --base-ref: if any delivered file changed vs the base, release.json's version
    must exceed the base's.

The trusted signer list is the BASE ref's validation/allowed_signers, never the PR's, so a
PR cannot add its own key and sign with it. Bootstrap exception: if the base has no such
file, the working tree's file is used and a ::notice:: is printed. Without --base-ref
(workflow_dispatch, push with no usable "before") the working tree's file is used and no
bump check runs.
"""
import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_index  # noqa: E402

NAMESPACE = "androdr-intel-release"
PRINCIPAL = "androdr-release"
SIGNERS = "validation/allowed_signers"
RELEASE = "release.json"
SIG = "release.json.sig"
DELIVERED_FIXED = {"rules.txt", "rules.sha256", "ioc-data.sha256", RELEASE}


def git(repo, *args, check=True):
    return subprocess.run(["git", "--literal-pathspecs", *args], cwd=repo, check=check,
                          capture_output=True)


def is_delivered(path: str) -> bool:
    return path in DELIVERED_FIXED or (path.startswith("ioc-data/") and path.endswith(".yml")
                                       and path.count("/") == 1)


def delivered_paths(repo: pathlib.Path):
    """Files named by rules.txt (working tree) count as delivered too."""
    f = repo / "rules.txt"
    return {l for l in f.read_text().splitlines() if l.strip()} if f.is_file() else set()


def trusted_signers(repo, base, tmp, errors):
    """Path of the trusted allowed_signers file (from base when it has one)."""
    if base is not None:
        r = git(repo, "cat-file", "-e", f"{base}:{SIGNERS}", check=False)
        if r.returncode == 0:
            p = pathlib.Path(tmp) / "allowed_signers"
            p.write_bytes(git(repo, "show", f"{base}:{SIGNERS}").stdout)
            return p
        print(f"::notice::{base} has no {SIGNERS}; bootstrap: trusting the file in this tree")
    p = repo / SIGNERS
    if not p.is_file():
        errors.append(f"{SIGNERS} is missing")
        return None
    return p


def check_signers_options(text: str) -> list:
    """Every signer line must carry the verify-required option (hardware-key touch + PIN)."""
    problems = []
    for n, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split(None, 2)
        # options may contain quoted commas (namespaces="a,b"); strip quoted values first
        bare = re.sub(r'"[^"]*"', '""', parts[1]) if len(parts) > 1 else ""
        if "verify-required" not in bare.split(","):
            problems.append(f"{SIGNERS} line {n} lacks verify-required")
    return problems


def verify(signers, index: bytes, sig: pathlib.Path) -> bool:
    return subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", PRINCIPAL,
                           "-n", NAMESPACE, "-s", str(sig)], input=index,
                          capture_output=True).returncode == 0


def check_bump(repo, base, index: bytes, errors):
    changed = git(repo, "diff", "--name-only", "-z", f"{base}...HEAD", "--").stdout.decode().split("\0")
    deliv = delivered_paths(repo)
    hit = sorted(p for p in changed if p and (is_delivered(p) or p in deliv))
    if not hit:
        return
    r = git(repo, "cat-file", "-e", f"{base}:{RELEASE}", check=False)
    if r.returncode != 0:
        return  # base has no release yet: nothing to exceed
    try:
        base_v = int(json.loads(git(repo, "show", f"{base}:{RELEASE}").stdout)["version"])
        new_v = int(json.loads(index)["version"])
    except (ValueError, KeyError, TypeError) as e:
        errors.append(f"cannot read release versions: {e}")
        return
    if new_v <= base_v:
        errors.append(f"release.json version must exceed base ({new_v} <= {base_v}) because "
                      f"delivered files changed: {', '.join(hit[:10])}")


def run(repo: pathlib.Path, base, enforce_signer_options=True):
    errors = []
    if base is not None and git(repo, "rev-parse", "--verify", "--quiet", f"{base}^{{commit}}",
                                check=False).returncode != 0:
        return [f"base ref {base} does not resolve (fetch-depth 0?)"]
    index_f, sig_f = repo / RELEASE, repo / SIG
    for f in (index_f, sig_f):
        if not f.is_file():
            errors.append(f"{f.name} is missing")
    rm, im = repo / release_index.RULES_MANIFEST, repo / release_index.IOC_MANIFEST
    for f in (rm, im):
        if not f.is_file():
            errors.append(f"{f.name} is missing")
    if errors:
        return errors
    index = index_f.read_bytes()
    errors += release_index.check(index, rm.read_bytes(), im.read_bytes())
    errors += release_index.check_rules_entries(
        [l for l in (repo / "rules.txt").read_text().splitlines() if l.strip()])
    with tempfile.TemporaryDirectory() as tmp:
        signers = trusted_signers(repo, base, tmp, errors)
        if signers is not None and enforce_signer_options:
            errors += check_signers_options(signers.read_text())
        if signers is not None:
            if not verify(signers, index, sig_f):
                errors.append(f"{SIG} does not verify against the trusted {SIGNERS} "
                              f"(principal {PRINCIPAL}, namespace {NAMESPACE})")
            elif verify(signers, index + b" ", sig_f):
                errors.append("verifier self-test failed: tampered release.json still verifies")
    if base is not None:
        check_bump(repo, base, index, errors)
    return errors


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--base-ref", default=None, help="base commit/ref for bump + trusted signers")
    ap.add_argument("--repo", default=".", help="rules checkout (default: cwd)")
    a = ap.parse_args()
    errors = run(pathlib.Path(a.repo).resolve(), a.base_ref)
    for e in errors:
        print(f"::error::{e}")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main()
