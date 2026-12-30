import pytest

from vulnscan.repo import Repo


@pytest.fixture
def repo(tmp_path):
    outside = tmp_path / "outside.txt"
    outside.write_text("secret")
    root = tmp_path / "repo"
    (root / "node_modules").mkdir(parents=True)
    (root / "app.py").write_text("import os\nos.system(input())\n")
    (root / ".env").write_text("TOKEN=abc")
    (root / "blob.bin").write_bytes(b"\0\1")
    (root / "node_modules" / "x.js").write_text("1")
    (root / "escape.txt").symlink_to(outside)
    (root / "alias.txt").symlink_to(root / ".env")
    return Repo(root)


def test_index_excludes_secrets_binaries_vendored_and_links(repo):
    assert repo.files == ["app.py"]


@pytest.mark.parametrize("path", ["../outside.txt", "escape.txt", ".env", "alias.txt", "/etc/passwd"])
def test_read_refuses_anything_outside_the_index(repo, path):
    with pytest.raises(ValueError):
        repo.read_file(path, 1)


def test_read_and_search(repo):
    assert repo.read_file("app.py", 2) == "2\tos.system(input())"
    assert repo.search(r"os\.system", "*") == "app.py:2: os.system(input())"
