"""What a type checker sees: the hand-written stub `_pykyber.pyi` must describe
the compiled module, and the package's own functions must say what they return."""

import ast
import pathlib

import pykyber
from pykyber import _pykyber

STUB = pathlib.Path(pykyber.__file__).with_name("_pykyber.pyi")
# A bare container tells a type checker nothing about what is inside it.
BARE_CONTAINERS = {"tuple", "list", "dict", "set", "Tuple", "List", "Dict", "Set"}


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


def test_every_function_of_the_package_says_what_it_returns():
    for source in sorted(STUB.parent.glob("*.py")):
        for node in ast.walk(ast.parse(source.read_text())):
            if isinstance(node, ast.FunctionDef):
                where = f"{source.name}:{node.lineno} {node.name}"
                assert node.returns is not None, where
                assert not (isinstance(node.returns, ast.Name) and node.returns.id in BARE_CONTAINERS), where


def test_the_key_pair_and_result_types_can_be_imported():
    families = [
        (pykyber.ML_KEM_768, pykyber.MlKemKeypair, pykyber.MlKemEncapsulationResult),
        (pykyber.ML_KEM_768_X25519, pykyber.HybridKeypair, pykyber.HybridEncapsulationResult),
        (pykyber.TLS_X25519_ML_KEM_768, pykyber.TlsKeypair, pykyber.TlsEncapsulationResult),
    ]
    for kem, keypair_type, result_type in families:
        keypair = kem()
        assert type(keypair) is keypair_type
        assert type(keypair.encapsulate()) is result_type
        assert {keypair_type.__name__, result_type.__name__} <= set(pykyber.__all__)
