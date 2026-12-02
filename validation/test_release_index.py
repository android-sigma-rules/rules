"""Release index (release.json) build/check logic shared by sign-release.py and CI."""
import hashlib
import json
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).parent))
import release_index as ri  # noqa: E402


def _build(main_version=100, now=5000, rules=b"a", ioc=b"b"):
    return ri.build(main_version, now, rules, ioc)


def test_version_is_now_when_ahead():
    assert json.loads(_build(100, 5000))["version"] == 5000


def test_version_bumps_when_clock_behind():
    assert json.loads(_build(9000, 5000))["version"] == 9001


def test_hashes_are_sha256_of_bytes():
    m = json.loads(_build(rules=b"a", ioc=b"b"))["manifests"]
    assert m["rules.sha256"] == hashlib.sha256(b"a").hexdigest()
    assert m["ioc-data.sha256"] == hashlib.sha256(b"b").hexdigest()


def test_canonical_form_and_key_order():
    raw = _build()
    obj = json.loads(raw)
    assert list(obj) == ["format", "version", "manifests"]
    assert list(obj["manifests"]) == ["rules.sha256", "ioc-data.sha256"]
    assert obj["format"] == 1
    assert raw == (json.dumps(obj, indent=2, sort_keys=False) + "\n").encode("utf-8")


def test_check_ok_for_fresh_build():
    assert ri.check(_build(), b"a", b"b") == []


def test_check_flags_stale_manifest():
    problems = ri.check(_build(), b"a2", b"b")
    assert len(problems) == 1
    assert "rules.sha256" in problems[0]


def test_check_flags_stale_ioc_manifest():
    problems = ri.check(_build(), b"a", b"b2")
    assert len(problems) == 1
    assert "ioc-data.sha256" in problems[0]


def test_check_rejects_format_2():
    obj = json.loads(_build())
    obj["format"] = 2
    raw = (json.dumps(obj, indent=2) + "\n").encode()
    assert any("format" in p for p in ri.check(raw, b"a", b"b"))


def test_check_rejects_malformed_json():
    assert ri.check(b"not json", b"a", b"b")
    assert ri.check(b"[]", b"a", b"b")


def test_check_rejects_non_canonical_bytes():
    obj = json.loads(_build())
    raw = json.dumps(obj).encode()  # compact, no trailing newline
    assert any("canonical" in p for p in ri.check(raw, b"a", b"b"))


def test_check_rejects_bad_version_and_missing_manifest():
    obj = json.loads(_build())
    obj["version"] = "7"
    raw = (json.dumps(obj, indent=2) + "\n").encode()
    assert any("version" in p for p in ri.check(raw, b"a", b"b"))
    obj = json.loads(_build())
    del obj["manifests"]["ioc-data.sha256"]
    raw = (json.dumps(obj, indent=2) + "\n").encode()
    assert any("ioc-data.sha256" in p for p in ri.check(raw, b"a", b"b"))


def test_rules_entries_accept_real_rules_txt():
    entries = [l for l in (pathlib.Path(__file__).parent.parent / "rules.txt").read_text().splitlines() if l.strip()]
    assert ri.check_rules_entries(entries) == []


def test_rules_entries_reject_pathspec_exclude():
    assert ri.check_rules_entries([":(exclude)app_scanner/x.yml"])


def test_rules_entries_reject_bad_shapes():
    for bad in ["-rf.yml", "/etc/x.yml", "a/../b.yml", "../b.yml", "a/b.txt", "a/b.yml\n", "a//b.yml", "a b.yml", ""]:
        assert ri.check_rules_entries([bad]), bad
    assert ri.check_rules_entries(["a/b_c-1.yml"]) == []


def _raw(obj):
    return (json.dumps(obj, indent=2) + "\n").encode()


def test_check_rejects_unknown_top_level_key():
    obj = json.loads(_build())
    obj["extra"] = 1
    assert any("top-level" in p for p in ri.check(_raw(obj), b"a", b"b"))


def test_check_rejects_unknown_manifest_key():
    obj = json.loads(_build())
    obj["manifests"]["other.sha256"] = "0" * 64
    assert any("manifests keys" in p for p in ri.check(_raw(obj), b"a", b"b"))


# --- check_signature_flags: SSHSIG blobs packed by hand ---------------------------------
import base64  # noqa: E402
import struct  # noqa: E402

SK = b"sk-ssh-ed25519@openssh.com"


def _s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def _sig(pub_type=SK, sig_type=SK, ns=b"androdr-intel-release", hash_alg=b"sha512", flags=0x05):
    pub = _s(pub_type) + _s(b"\x01" * 32) + _s(b"application")
    inner = _s(sig_type) + _s(b"\x02" * 64) + bytes([flags]) + struct.pack(">I", 7)
    blob = b"SSHSIG" + struct.pack(">I", 1) + _s(pub) + _s(ns) + _s(b"") + _s(hash_alg) + _s(inner)
    return _armor(blob)


def _armor(blob: bytes) -> str:
    b = base64.b64encode(blob).decode()
    body = "\n".join(b[i:i + 70] for i in range(0, len(b), 70))
    return f"-----BEGIN SSH SIGNATURE-----\n{body}\n-----END SSH SIGNATURE-----\n"


def test_flags_accepts_real_format():
    assert ri.check_signature_flags(_sig()) == []


def test_flags_accepts_extra_flag_bits():
    assert ri.check_signature_flags(_sig(flags=0x0d)) == []


@pytest.mark.parametrize("flags", [0x00, 0x01, 0x04])
def test_flags_rejects_missing_presence_or_verification(flags):
    assert any("flags" in p for p in ri.check_signature_flags(_sig(flags=flags)))


def test_flags_rejects_plain_ed25519():
    p = ri.check_signature_flags(_sig(pub_type=b"ssh-ed25519", sig_type=b"ssh-ed25519"))
    assert len(p) >= 2


def test_flags_rejects_wrong_namespace():
    assert ri.check_signature_flags(_sig(ns=b"git"))


def test_flags_rejects_sha256():
    assert ri.check_signature_flags(_sig(hash_alg=b"sha256"))


def test_flags_rejects_truncated_at_every_length():
    good = _sig()
    raw = base64.b64decode("".join(good.splitlines()[1:-1]))
    for n in range(len(raw)):
        assert ri.check_signature_flags(_armor(raw[:n])), n


@pytest.mark.parametrize("junk", ["", "garbage", "-----BEGIN SSH SIGNATURE-----\n!!!\n-----END SSH SIGNATURE-----",
                                  "-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"])
def test_flags_garbage_never_raises(junk):
    assert ri.check_signature_flags(junk)
