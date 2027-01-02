"""``ML_KEM_768_P256`` warns once per process (CurveDeprecationWarning) when it
makes a new key or encrypts to one. Nothing else changes: what is needed to
read old data stays silent, and no other class warns. Most checks run in a
child process, because the flag is per process."""

import json
import os
import shutil
import subprocess
import sys
import textwrap

import pytest

import pykyber
from pykyber import _deprecation
from pykyber.hpke import AEAD, KDF, Suite

REPEATS = 3
CHILD_TIMEOUT_SECONDS = 120
SUITE = Suite(pykyber.ML_KEM_768_P256, KDF.HKDF_SHA256, AEAD.AES_128_GCM)

# Makes the objects that the calls below need, without a warning.
SETUP = """
import json, warnings
import pykyber
from pykyber.hpke import AEAD, KDF, Suite
kem = pykyber.ML_KEM_768_P256
suite = Suite(kem, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    kp = kem()
    result = kem.encapsulate(kp.public_key)
    enc, sealed = suite.seal(kp.public_key, b"message")
pykyber._deprecation._given.clear()
"""
NEW_USES = (
    "kem()",
    "kem.encapsulate(kp.public_key)",
    "suite.sender(kp.public_key)",
    "suite.seal(kp.public_key, b'message')",
)
OLD_DATA_USES = (
    "assert kem(seed=kp.secret_key).public_key == kp.public_key",
    "assert kem.from_keys(kp.public_key, kp.secret_key).public_key == kp.public_key",
    "assert kem.decapsulate(result.ciphertext, kp.secret_key) == result.shared_secret",
    "assert suite.recipient(enc, kp).open(sealed) == b'message'",
    "assert suite.open(enc, kp, sealed) == b'message'",
)


def run_python(code, *flags):
    env = {k: v for k, v in os.environ.items() if k != "PYTHONWARNINGS"}
    proc = subprocess.run(
        [sys.executable, *flags, "-c", code],
        capture_output=True,
        text=True,
        timeout=CHILD_TIMEOUT_SECONDS,
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    return proc


def warnings_of(body):
    """``[category, message]`` of every warning that ``body`` causes after SETUP."""
    code = (
        SETUP
        + 'with warnings.catch_warnings(record=True) as seen:\n    warnings.simplefilter("always")\n'
        + textwrap.indent(body, "    ")
        + "\nprint(json.dumps([[w.category.__name__, str(w.message)] for w in seen]))"
    )
    return json.loads(run_python(code).stdout)


def test_many_uses_warn_exactly_once():
    seen = warnings_of("\n".join(NEW_USES * REPEATS))
    assert [category for category, _ in seen] == ["CurveDeprecationWarning"]


@pytest.mark.parametrize("use", NEW_USES)
def test_every_new_use_warns(use):
    assert [category for category, _ in warnings_of(use)] == ["CurveDeprecationWarning"]


def test_reading_old_data_never_warns():
    assert warnings_of("\n".join(OLD_DATA_USES)) == []


def test_no_other_class_warns():
    body = """
for name in ("ML_KEM_512", "ML_KEM_768", "ML_KEM_1024", "ML_KEM_768_X25519", "ML_KEM_1024_P384",
             "TLS_X25519_ML_KEM_768", "TLS_P256_ML_KEM_768", "TLS_P384_ML_KEM_1024"):
    other = getattr(pykyber, name)
    pair = other()
    other.decapsulate(other.encapsulate(pair.public_key).ciphertext, pair.secret_key)
    if not name.startswith("TLS_"):
        Suite(other, KDF.HKDF_SHA256, AEAD.AES_128_GCM).seal(pair.public_key, b"message")
"""
    assert warnings_of(body) == []


def test_import_alone_warns_nothing():
    assert run_python("import pykyber, pykyber.hpke", "-W", "always").stderr == ""


def test_each_family_has_its_own_flag():
    """A Kyber warning must not hide this one, nor the other way round."""
    for body in ("pykyber.Kyber768(); kem()", "kem(); pykyber.Kyber768()"):
        assert sorted(category for category, _ in warnings_of(body)) == [
            "CurveDeprecationWarning",
            "KyberDeprecationWarning",
        ]


def test_every_new_use_raises_when_warnings_are_errors_and_old_data_stays_readable():
    body = 'warnings.simplefilter("error")\n'
    for use in NEW_USES * REPEATS:
        body += f"try: {use}\nexcept pykyber.CurveDeprecationWarning: print('raised')\n"
    body += "\n".join(OLD_DATA_USES) + "\nprint('read')"
    assert run_python(SETUP + body).stdout.split() == ["raised"] * len(NEW_USES) * REPEATS + ["read"]


def test_message_content():
    ((_, message),) = warnings_of("kem()")
    # Why, who said so and where to read it.
    assert "NSA" in message and "NIST" in message and "P-256" in message
    assert "https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography" in message
    assert "https://csrc.nist.gov/projects/crypto-transitions/timelines" in message
    # NIST did not withdraw this kind of hybrid, and the message must not say so.
    assert "except as one part of an approved hybrid, which this class is not" in message
    assert "ML-KEM-768 half is not affected" in message
    # What to do.
    assert "use ML_KEM_1024, or ML_KEM_1024_P384" in message
    assert "Both sides must switch" in message
    assert "Existing keys keep working" in message


def test_warning_is_exported_and_is_a_deprecation_warning():
    assert "CurveDeprecationWarning" in pykyber.__all__
    assert issubclass(pykyber.CurveDeprecationWarning, DeprecationWarning)
    assert not issubclass(pykyber.CurveDeprecationWarning, pykyber.KyberDeprecationWarning)


@pytest.mark.parametrize(
    "use",
    [
        lambda public_key: pykyber.ML_KEM_768_P256(),
        lambda public_key: pykyber.ML_KEM_768_P256.encapsulate(public_key),
        lambda public_key: SUITE.sender(public_key),
        lambda public_key: SUITE.seal(public_key, b"message"),
    ],
    ids=["new", "encapsulate", "sender", "seal"],
)
def test_warning_is_attributed_to_the_callers_file(use, monkeypatch):
    """Python shows a DeprecationWarning only for code in __main__, so a wrong
    frame would hide it. ``Suite.seal`` is one call deeper than the others."""
    monkeypatch.setattr(_deprecation, "_given", {pykyber.CurveDeprecationWarning: None})  # keep the setup quiet
    public_key = pykyber.ML_KEM_768_P256().public_key
    monkeypatch.setattr(_deprecation, "_given", {})
    with pytest.warns(pykyber.CurveDeprecationWarning) as record:
        use(public_key)
    assert [warning.filename for warning in record] == [__file__]


def test_a_closed_stderr_breaks_nothing():
    """Python then fails to print any warning. A daemon may have no stderr."""
    run_python(SETUP + "import sys\nsys.stderr.close()\n" + "\n".join(NEW_USES))


def test_warning_takes_no_lock():
    """A fork while another thread holds a lock leaves it locked in the child for good."""
    hold = """
import threading
for value in list(vars(pykyber._deprecation).values()):
    if hasattr(value, "acquire"):
        holder = threading.Thread(target=value.acquire)
        holder.start()
        holder.join()
"""
    run_python(SETUP + hold + "kem()")


def test_a_caller_without_a_module_name_breaks_nothing():
    """Code run by ``exec`` can have any globals. Python hides its warnings."""
    run_python(SETUP + "exec('kem()', {'kem': kem, '__name__': None})")


def test_a_vendored_copy_names_the_caller_too(tmp_path):
    shutil.copytree(os.path.dirname(pykyber.__file__), tmp_path / "vendor" / "pykyber")
    code = (
        f"import sys, warnings\nsys.path.insert(0, {str(tmp_path)!r})\n"
        "from vendor import pykyber\n"
        "with warnings.catch_warnings(record=True) as seen:\n"
        "    warnings.simplefilter('always')\n"
        "    pykyber.ML_KEM_768_P256()\n"
        "print(seen[0].filename)"
    )
    assert run_python(code).stdout.strip() == "<string>"
