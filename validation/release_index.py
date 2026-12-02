"""Signed release index (release.json): canonical build and consistency check.

Shared by scripts/sign-release.py (owner signing) and rules-repo CI.
"""
import base64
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


SK_TYPE = "sk-ssh-ed25519@openssh.com"
SIG_NAMESPACE = "androdr-intel-release"
FLAG_UP, FLAG_UV = 0x01, 0x04  # user present, user verified (fingerprint or PIN)


class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise ValueError("truncated")
        b = self.d[self.i:self.i + n]
        self.i += n
        return b

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def string(self) -> bytes:
        return self.take(self.u32())


def check_signature_flags(sig_armored: str) -> list:
    """Problems with an armored SSHSIG: must be an sk-ed25519 signature over sha512 in the
    release namespace with user-presence AND user-verification flags (touch + fingerprint/PIN).

    allowed_signers has no option enforcing this (OpenSSH 9.6), so CI and the signing tool
    read the flags out of the signature itself. Never raises.
    """
    try:
        lines = [l.strip() for l in sig_armored.strip().splitlines()]
        if (len(lines) < 3 or lines[0] != "-----BEGIN SSH SIGNATURE-----"
                or lines[-1] != "-----END SSH SIGNATURE-----"):
            return ["release.json.sig is not an armored SSH signature"]
        blob = base64.b64decode("".join(lines[1:-1]), validate=True)
        r = _Reader(blob)
        if r.take(6) != b"SSHSIG":
            return ["release.json.sig has no SSHSIG magic"]
        r.u32()  # version
        pub = _Reader(r.string())
        pub_type = pub.string()
        namespace, _reserved, hash_alg, sig = r.string(), r.string(), r.string(), r.string()
        s = _Reader(sig)
        sig_type = s.string()
        s.string()  # ed25519 signature
        flags = s.take(1)[0]
        s.u32()  # counter
    except (ValueError, UnicodeError, IndexError) as e:
        return [f"release.json.sig is malformed: {e}"]
    problems = []
    if pub_type != SK_TYPE.encode():
        problems.append(f"signature key type must be {SK_TYPE}, got {pub_type!r}")
    if sig_type != SK_TYPE.encode():
        problems.append(f"signature type must be {SK_TYPE}, got {sig_type!r}")
    if namespace != SIG_NAMESPACE.encode():
        problems.append(f"signature namespace must be {SIG_NAMESPACE}, got {namespace!r}")
    if hash_alg != b"sha512":
        problems.append(f"signature hash must be sha512, got {hash_alg!r}")
    if flags & (FLAG_UP | FLAG_UV) != (FLAG_UP | FLAG_UV):
        problems.append(f"signature flags {flags:#04x} lack user presence and user verification (need 0x05)")
    return problems
