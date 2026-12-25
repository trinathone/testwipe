import shutil
import tempfile
from pathlib import Path


def test_temporary_directory():
    with tempfile.TemporaryDirectory() as d:
        Path(d, "scratch.txt").write_text("x")


def test_mkdtemp_cleanup():
    tmp = tempfile.mkdtemp()
    Path(tmp, "scratch.txt").write_text("x")
    shutil.rmtree(tmp)


def test_guarded_cleanup(base_dir, name):
    base = Path(base_dir).resolve()
    target = (base / name).resolve()
    if not name or not target.is_relative_to(base):
        raise ValueError("refusing to delete outside the base directory")
    shutil.rmtree(target)


def test_build_output():
    shutil.rmtree("build/test-output")
