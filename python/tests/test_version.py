"""`pykyber.__version__` is the version the extension was compiled as."""

import pathlib
import tomllib

import pykyber

PYPROJECT = pathlib.Path(__file__).resolve().parents[2] / "pyproject.toml"


def test_version_is_the_one_in_pyproject():
    # The extension gets its version from Cargo.toml, so this also fails when a
    # release changes the version in one of the two files and not the other.
    assert pykyber.__version__ == tomllib.loads(PYPROJECT.read_text())["project"]["version"]
