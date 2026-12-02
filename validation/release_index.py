"""Signed release index (release.json): canonical build and consistency check.

Shared by scripts/sign-release.py (owner signing) and rules-repo CI.
"""
import hashlib
import json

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
    if obj.get("format") != FORMAT or isinstance(obj.get("format"), bool):
        problems.append(f"format must be {FORMAT}, got {obj.get('format')!r}")
    version = obj.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version <= 0:
        problems.append(f"version must be a positive integer, got {version!r}")
    manifests = obj.get("manifests")
    if not isinstance(manifests, dict):
        problems.append("manifests must be an object")
        return problems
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
