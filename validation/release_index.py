"""Signed release index (release.json): canonical build and consistency check.

Shared by scripts/sign-release.py (owner signing) and rules-repo CI.
"""
import hashlib
import json
import re

FORMAT = 1
RULES_MANIFEST = "rules.sha256"
IOC_MANIFEST = "ioc-data.sha256"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical(obj: dict) -> bytes:
    return (json.dumps(obj, indent=2, sort_keys=False) + "\n").encode("utf-8")


def build(main_version: int, now: int, rules_manifest: bytes, ioc_manifest: bytes) -> bytes:
    """Canonical release.json bytes; version = max(now, main_version + 1)."""
    obj = {
        "format": FORMAT,
        "version": max(now, main_version + 1),
        "manifests": {
            RULES_MANIFEST: _sha256(rules_manifest),
            IOC_MANIFEST: _sha256(ioc_manifest),
        },
    }
    return _canonical(obj)


def check(index_bytes: bytes, rules_manifest: bytes, ioc_manifest: bytes) -> list:
    """Return a list of problems with the index (empty = ok)."""
    try:
        obj = json.loads(index_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        return [f"release.json is not valid UTF-8 JSON: {e}"]
    if not isinstance(obj, dict):
        return ["release.json top level is not an object"]

    problems = []
    if set(obj) != {"format", "version", "manifests"}:
        problems.append(f"unexpected top-level keys: {sorted(obj)}")
    if obj.get("format") != FORMAT or isinstance(obj.get("format"), bool):
        problems.append(f"format must be {FORMAT}, got {obj.get('format')!r}")
    version = obj.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
        problems.append(f"version must be a positive integer, got {version!r}")
    manifests = obj.get("manifests")
    if not isinstance(manifests, dict):
        problems.append("manifests must be an object")
        return problems
    if set(manifests) != {RULES_MANIFEST, IOC_MANIFEST}:
        problems.append(f"unexpected manifests keys: {sorted(manifests)}")
    for name, data in ((RULES_MANIFEST, rules_manifest), (IOC_MANIFEST, ioc_manifest)):
        expected = _sha256(data)
        got = manifests.get(name)
        if got is None:
            problems.append(f"manifests is missing {name}")
        elif got != expected:
            problems.append(f"{name} hash mismatch: release.json has {got}, file is {expected}")
    if not problems and index_bytes != _canonical(obj):
        problems.append("release.json is not in canonical form (indent=2, key order, trailing newline)")
    return problems


_ENTRY = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.\-]*(/[A-Za-z0-9_][A-Za-z0-9_.\-]*)*\.yml$")


def check_rules_entries(entries) -> list:
    """Reject rules.txt entries that are not plain relative .yml paths.

    Blocks git pathspec magic (':(exclude)...'), option-like '-x', absolute paths
    and '..' segments, so a crafted entry cannot hide files from the owner's
    pre-signing view or be misread by the manifest shell loop.
    """
    problems = []
    for e in entries:
        if not _ENTRY.fullmatch(e) or ".." in e.split("/"):
            problems.append(f"rules.txt entry is not a plain relative .yml path: {e!r}")
    return problems
