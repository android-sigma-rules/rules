"""validation/check-release.py against throwaway git repos and throwaway ssh keys."""
import importlib.util
import pathlib
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE))
import release_index as ri  # noqa: E402

SCRIPT = HERE / "check-release.py"
_spec = importlib.util.spec_from_file_location("check_release", SCRIPT)
cr = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cr)
NS = "androdr-intel-release"


def sh(cwd, *a, **kw):
    return subprocess.run(a, cwd=cwd, check=True, capture_output=True, **kw)


def git(cwd, *a):
    sh(cwd, "git", "-c", "user.email=t@t", "-c", "user.name=t", *a)


def keygen(d, name):
    sh(d, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / name))
    return d / name


def signer_line(key):
    pub = pathlib.Path(str(key) + ".pub").read_text().split()
    return f'androdr-release namespaces="{NS}" {pub[0]} {pub[1]}\n'


def write_release(repo, key, version):
    rm = (repo / "rules.sha256").read_bytes()
    im = (repo / "ioc-data.sha256").read_bytes()
    idx = ri.build(version - 1, version, rm, im)
    (repo / "release.json").write_bytes(idx)
    (repo / "release.json.sig").unlink(missing_ok=True)
    sh(repo, "ssh-keygen", "-Y", "sign", "-f", str(key), "-n", NS, "release.json")


def manifests(repo):
    import hashlib
    h = hashlib.sha256((repo / "r/a.yml").read_bytes()).hexdigest()
    (repo / "rules.sha256").write_text(f"{h}  r/a.yml\n")
    h2 = hashlib.sha256((repo / "ioc-data/x.yml").read_bytes()).hexdigest()
    (repo / "ioc-data.sha256").write_text(f"{h2}  ioc-data/x.yml\n")


def check(repo, base="base"):
    """Run the gate with the signer-options check bypassed (plain test keys cannot carry
    sk flags); the CLI itself always enforces it, see test_cli_enforces_*."""
    args = [sys.executable, "-c",
            "import importlib.util,sys;"
            f"s=importlib.util.spec_from_file_location('cr',{str(SCRIPT)!r});"
            "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
            f"import pathlib;e=m.run(pathlib.Path({str(repo)!r}),{base!r},enforce_signature_flags=False);"
            "[print('::error::'+x) for x in e];"
            "sys.exit(1 if e else 0)"]
    return subprocess.run(args, capture_output=True, text=True)


@pytest.fixture
def env(tmp_path):
    keys = tmp_path / "keys"
    keys.mkdir()
    keyA, keyB = keygen(keys, "a"), keygen(keys, "b")
    repo = tmp_path / "repo"
    (repo / "validation").mkdir(parents=True)
    (repo / "r").mkdir()
    (repo / "ioc-data").mkdir()
    (repo / "r/a.yml").write_text("a\n")
    (repo / "ioc-data/x.yml").write_text("x\n")
    (repo / "rules.txt").write_text("r/a.yml\n")
    (repo / "README.md").write_text("hi\n")
    (repo / "validation/allowed_signers").write_text(signer_line(keyA))
    manifests(repo)
    sh(repo, "git", "init", "-q", "-b", "main")
    write_release(repo, keyA, 100)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "base")
    git(repo, "branch", "base")
    return repo, keyA, keyB


def commit(repo, msg="pr"):
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", msg)


def test_unchanged_delivery_needs_no_bump(env):
    repo, a, _ = env
    (repo / "README.md").write_text("changed\n")
    commit(repo)
    r = check(repo)
    assert r.returncode == 0, r.stdout


def test_rule_change_without_bump_fails(env):
    repo, a, _ = env
    (repo / "r/a.yml").write_text("changed\n")
    manifests(repo)
    write_release(repo, a, 100)  # same version, valid signature, fresh hashes
    commit(repo)
    r = check(repo)
    assert r.returncode == 1 and "version must exceed base" in r.stdout


def test_rule_change_with_bump_passes(env):
    repo, a, _ = env
    (repo / "r/a.yml").write_text("changed\n")
    manifests(repo)
    write_release(repo, a, 101)
    commit(repo)
    r = check(repo)
    assert r.returncode == 0, r.stdout


def test_equal_version_fails(env):
    repo, a, _ = env
    (repo / "ioc-data/x.yml").write_text("changed\n")
    manifests(repo)
    write_release(repo, a, 100)
    commit(repo)
    assert "version must exceed base" in check(repo).stdout


def test_stale_manifest_hash_fails(env):
    repo, a, _ = env
    (repo / "r/a.yml").write_text("changed\n")
    manifests(repo)
    write_release(repo, a, 101)
    (repo / "rules.sha256").write_text("0" * 64 + "  r/a.yml\n")  # drift after signing
    commit(repo)
    r = check(repo)
    assert r.returncode == 1 and "rules.sha256 hash mismatch" in r.stdout


def test_missing_release_json_fails(env):
    repo, a, _ = env
    git(repo, "rm", "-q", "release.json", "release.json.sig")
    commit(repo)
    r = check(repo)
    assert r.returncode == 1 and "release.json is missing" in r.stdout


def test_tampered_index_fails_signature(env):
    repo, a, _ = env
    idx = (repo / "release.json").read_bytes().replace(b'"version": 100', b'"version": 200')
    (repo / "release.json").write_bytes(idx)
    commit(repo)
    r = check(repo)
    assert r.returncode == 1 and "does not verify" in r.stdout


def test_pr_added_key_not_trusted(env):
    repo, a, b = env
    (repo / "validation/allowed_signers").write_text(signer_line(a) + signer_line(b))
    (repo / "r/a.yml").write_text("changed\n")
    manifests(repo)
    write_release(repo, b, 101)
    commit(repo)
    r = check(repo)
    assert r.returncode == 1 and "does not verify" in r.stdout


def test_pr_replaced_key_not_trusted(env):
    repo, a, b = env
    (repo / "validation/allowed_signers").write_text(signer_line(b))
    write_release(repo, b, 101)
    commit(repo)
    assert check(repo).returncode == 1


def test_bootstrap_when_base_has_no_signers(env):
    repo, a, _ = env
    git(repo, "checkout", "-q", "-b", "boot")
    git(repo, "rm", "-q", "validation/allowed_signers", "release.json", "release.json.sig")
    commit(repo, "base-without-signers")
    git(repo, "branch", "-f", "base")
    (repo / "validation").mkdir(exist_ok=True)
    (repo / "validation/allowed_signers").write_text(signer_line(a))
    write_release(repo, a, 100)
    commit(repo)
    r = check(repo)
    assert r.returncode == 0, r.stdout
    assert "::notice::" in r.stdout


def test_no_base_ref_uses_tree_signers_and_skips_bump(env):
    repo, a, _ = env
    r = check(repo, base=None)
    assert r.returncode == 0, r.stdout


def test_unresolvable_base_fails_closed(env):
    repo, a, _ = env
    r = check(repo, base="nope")
    assert r.returncode == 1 and "does not resolve" in r.stdout


def test_pathspec_magic_rules_entry_fails(env):
    repo, a, _ = env
    (repo / "rules.txt").write_text("r/a.yml\n:(exclude)r/a.yml\n")
    commit(repo)
    assert "plain relative" in check(repo).stdout


def test_cli_enforces_signature_flags(env):
    repo, a, _ = env  # plain ed25519 signature has no sk flags block
    r = subprocess.run([sys.executable, str(SCRIPT), "--repo", str(repo), "--base-ref", "base"],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "::error::release.json.sig is malformed" in r.stdout


def test_workflow_rejects_unsupported_events():
    wf = (HERE.parent / ".github/workflows/validate.yml").read_text()
    step = wf[wf.index('case "$EVENT" in'):wf.index("esac", wf.index('case "$EVENT" in'))]
    assert "workflow_dispatch)" in step and "*) echo \"::error::" in step


def test_rename_out_of_delivery_needs_bump(env):
    # With rename detection a moved ioc-data file shows only its new (undelivered) path.
    repo, a, _ = env
    (repo / "docs").mkdir()
    git(repo, "mv", "ioc-data/x.yml", "docs/x.yml")
    commit(repo)
    r = check(repo)
    assert r.returncode == 1 and "ioc-data/x.yml" in r.stdout


def test_error_text_cannot_inject_workflow_commands():
    assert cr.escape_command("a%b\r\nc") == "a%25b%0D%0Ac"


def test_cli_escapes_error_lines(env, monkeypatch, capsys):
    monkeypatch.setattr(cr, "run", lambda repo, base: ["evil\n::warning::x"])
    monkeypatch.setattr(sys, "argv", ["check-release.py"])
    with pytest.raises(SystemExit):
        cr.main()
    out = capsys.readouterr().out
    assert out == "::error::evil%0A::warning::x\n"


def test_signature_gate_tests_run_before_signature_step():
    wf = (HERE.parent / ".github/workflows/validate.yml").read_text()
    assert wf.index("pytest validation/test_check_release.py") < wf.index("python3 validation/check-release.py")
