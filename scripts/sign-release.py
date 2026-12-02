#!/usr/bin/env python3
"""Owner-run signing tool for the signed intel release (release.json + release.json.sig).

Run on the PR branch as the LAST step before merge. It refuses on a dirty tree or a
branch behind origin/main, regenerates both manifests with the documented commands,
shows what is being signed, asks for an explicit 'y', signs with the (hardware) release
key, self-verifies against validation/allowed_signers, and stages (never commits) the
result. Anything signed is shippable.
"""
import argparse
import json
import os
import pathlib
import subprocess
import sys
import time

REPO = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "validation"))
import release_index  # noqa: E402

NAMESPACE = "androdr-intel-release"
PRINCIPAL = "androdr-release"
DEFAULT_KEY = "~/.ssh/id_ed25519_sk_androdr_release"

# Exact commands from CLAUDE.md.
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
    ap.add_argument("--key", default=DEFAULT_KEY, help="signing key handle (default: %(default)s)")
    ap.add_argument("--allowed-signers", default=str(REPO / "validation" / "allowed_signers"),
                    help="allowed_signers file for self-verification (override for testing)")
    args = ap.parse_args()
    key = os.path.expanduser(args.key)

    # 1. Clean tree, up to date with origin/main.
    if git_out("status", "--porcelain").strip():
        sys.exit("refusing: working tree is not clean")
    if subprocess.run(["git", "merge-base", "--is-ancestor", "origin/main", "HEAD"],
                      cwd=REPO).returncode != 0:
        sys.exit("refusing: branch is not up to date with origin/main (fetch and rebase first)")

    # 1b. rules.txt entries must be plain relative paths (no pathspec magic, no options).
    bad = release_index.check_rules_entries(delivered_files())
    if bad:
        sys.exit("refusing: " + "; ".join(bad))

    # 2. Regenerate manifests.
    run(["bash", "-c", RULES_MANIFEST_CMD])
    run(["bash", "-c", IOC_MANIFEST_CMD])
    rules_manifest = (REPO / "rules.sha256").read_bytes()
    ioc_manifest = (REPO / "ioc-data.sha256").read_bytes()

    # 3. Build the index.
    index = release_index.build(main_version(), int(time.time()), rules_manifest, ioc_manifest)
    version = json.loads(index)["version"]

    # 4. Show what is being signed.
    print(f"version: {version}")
    print("ALL changed files vs origin/main (unfiltered):")
    stat = git_out("--literal-pathspecs", "diff", "--stat", "origin/main")
    print(stat.rstrip() or "  (none)")
    print(f"rules.sha256     sha256: {release_index._sha256(rules_manifest)}")
    print(f"ioc-data.sha256  sha256: {release_index._sha256(ioc_manifest)}")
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
        run(["ssh-keygen", "-Y", "verify", "-f", args.allowed_signers, "-I", PRINCIPAL,
             "-n", NAMESPACE, "-s", "release.json.sig"], stdin=f)
    run(["git", "add", "rules.sha256", "ioc-data.sha256", "release.json", "release.json.sig"])
    print("signed, verified and staged. Review, then commit.")


if __name__ == "__main__":
    main()
