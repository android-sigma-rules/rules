"""Safety checks of scripts/sign-release.py (never signs: all runs abort before ssh-keygen)."""
import importlib.util
import pathlib
import shutil
import subprocess
import sys

import pytest

HERE = pathlib.Path(__file__).parent
sys.path.insert(0, str(HERE))
spec = importlib.util.spec_from_file_location("sign_release", HERE.parent / "scripts" / "sign-release.py")
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)


def git(cwd, *a):
    subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t", *a], cwd=cwd, check=True,
                   capture_output=True)


@pytest.fixture
def repos(tmp_path):
    """A clone with origin/main holding a minimal valid layout."""
    seed = tmp_path / "seed"
    (seed / "scripts").mkdir(parents=True)
    (seed / "validation").mkdir()
    (seed / "ioc-data").mkdir()
    (seed / "r").mkdir()
    (seed / "r/a.yml").write_text("a\n")
    (seed / "ioc-data/i.yml").write_text("i\n")
    (seed / "rules.txt").write_text("r/a.yml\n")
    (seed / "scripts/sign-release.py").write_text("tool v1\n")
    (seed / "validation/release_index.py").write_text("idx v1\n")
    git(seed, "init", "-q", "-b", "main")
    git(seed, "add", "-A")
    git(seed, "commit", "-qm", "seed")
    bare = tmp_path / "origin.git"
    subprocess.run(["git", "clone", "-q", "--bare", str(seed), str(bare)], check=True)
    clone = tmp_path / "clone"
    subprocess.run(["git", "clone", "-q", str(bare), str(clone)], check=True)
    return clone


def trusted_tool(tmp_path):
    d = tmp_path / "trusted"
    d.mkdir()
    shutil.copy(HERE.parent / "scripts/sign-release.py", d)
    shutil.copy(HERE / "release_index.py", d)
    return d / "sign-release.py"


def test_refuses_when_tool_inside_repo(tmp_path):
    with pytest.raises(SystemExit) as e:
        sr.refuse_if_inside_repo(HERE.parent / "scripts" / "sign-release.py", HERE.parent)
    assert "inside the repo" in str(e.value)
    sr.refuse_if_inside_repo(tmp_path / "x" / "sign-release.py", HERE.parent)  # outside: ok


def test_cli_refuses_in_repo_copy(repos):
    shutil.copy(HERE.parent / "scripts/sign-release.py", repos / "scripts")
    shutil.copy(HERE / "release_index.py", repos / "scripts")
    r = subprocess.run([sys.executable, str(repos / "scripts/sign-release.py"), "--repo", str(repos)],
                       capture_output=True, text=True)
    assert r.returncode != 0 and "inside the repo" in r.stderr


def test_warning_when_tool_files_differ(repos):
    assert sr.tool_change_warning(repos) == ""
    (repos / "validation/release_index.py").write_text("idx EVIL\n")
    w = sr.tool_change_warning(repos)
    assert "WARNING" in w and "validation/release_index.py" in w
    (repos / "scripts/sign-release.py").write_text("tool EVIL\n")
    w = sr.tool_change_warning(repos)
    assert "scripts/sign-release.py" in w and "validation/release_index.py" in w


def test_missing_rules_entry_aborts_before_signing(repos, tmp_path):
    (repos / "rules.txt").write_text("r/a.yml\nr/missing.yml\n")
    git(repos, "commit", "-qam", "bad entry")
    r = subprocess.run([sys.executable, str(trusted_tool(tmp_path)), "--repo", str(repos),
                        "--key", str(tmp_path / "nokey")], input="y\n", capture_output=True, text=True)
    assert r.returncode != 0
    assert "r/missing.yml" in r.stderr
    assert not (repos / "release.json").exists()


def test_symlink_entry_rejected(repos):
    (repos / "r/link.yml").symlink_to("a.yml")
    assert sr.check_entries_exist(repos, ["r/link.yml"])
    assert sr.check_entries_exist(repos, ["r/a.yml"]) == []
    assert sr.check_entries_exist(repos, ["r/nope.yml"])
