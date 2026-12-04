"""The hand-written stub `_pykyber.pyi` must describe the compiled module."""

import ast
import pathlib

import pykyber
from pykyber import _pykyber

STUB = pathlib.Path(pykyber.__file__).with_name("_pykyber.pyi")


def _stub_signatures():
    tree = ast.parse(STUB.read_text())
    return {
        node.name: [arg.arg for arg in node.args.args]
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }


def _module_signatures():
    out = {}
    for name in dir(_pykyber):
        if name.startswith("__"):
            continue
        # "(seed=None)" -> ["seed"], "()" -> []
        text = getattr(_pykyber, name).__text_signature__.strip("()")
        out[name] = [part.split("=")[0].strip() for part in text.split(",") if part.strip()]
    return out


def test_marker_and_stub_are_installed():
    assert STUB.is_file()
    assert STUB.with_name("py.typed").is_file()


def test_stub_matches_the_compiled_module():
    assert _stub_signatures() == _module_signatures()


def test_every_stub_function_is_fully_annotated():
    for node in ast.parse(STUB.read_text()).body:
        if isinstance(node, ast.FunctionDef):
            assert node.returns is not None, node.name
            assert all(arg.annotation is not None for arg in node.args.args), node.name
