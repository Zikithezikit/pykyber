"""Every function of the compiled module, called with arguments of the wrong
length, must raise an ordinary exception. A Rust panic reaches Python as
`PanicException`, which derives from `BaseException`, so this test catches
anything that is not an `Exception`."""

import inspect
import itertools
import warnings

import pykyber
from pykyber import _pykyber, hpke

# The sizes the public classes declare, read from the classes so new ones are covered.
SIZE_ATTRIBUTES = (
    "PUBLIC_KEY_SIZE",
    "SECRET_KEY_SIZE",
    "CIPHERTEXT_SIZE",
    "SHARED_SECRET_SIZE",
    "SEED_SIZE",
)


def _lengths():
    sizes = set()
    with warnings.catch_warnings():
        # Reading a constant of a legacy class is not what is tested here.
        warnings.simplefilter("ignore", pykyber.KyberDeprecationWarning)
        for name in pykyber.__all__:
            cls = getattr(pykyber, name)
            for attribute in SIZE_ATTRIBUTES:
                size = getattr(cls, attribute, None)
                if isinstance(size, int):
                    sizes.update((size - 1, size, size + 1))
    return sorted(length for length in sizes | {0, 1} if length >= 0)


LENGTHS = _lengths()
# The HPKE setup functions take identifiers, not byte strings: every one the
# module knows, and 0, which names no KEM, KDF or AEAD.
IDENTIFIERS = {
    "kem": [0, *(kem_id for _, kem_id in hpke._KEM_IDS)],
    "kdf": [0, *hpke.KDF],
    "aead": [0, *hpke.AEAD],
}


def _argument(length):
    # Not all zeros, so the bytes are not a special case such as the identity point.
    return bytes(i % 251 for i in range(length))


def _functions():
    for name in sorted(dir(_pykyber)):
        function = getattr(_pykyber, name)
        if name.startswith("_") and not name.startswith("__") and callable(function):
            yield name, function


def _candidates(parameter):
    if parameter in IDENTIFIERS:
        return IDENTIFIERS[parameter]
    if parameter == "info":
        return [b""]  # HPKE's info has no length to get wrong
    candidates = [_argument(length) for length in LENGTHS]
    if parameter == "seed":
        candidates.append(None)
    return candidates


def test_wrong_lengths_raise_an_exception_and_nothing_else():
    calls = 0
    for name, function in _functions():
        parameters = list(inspect.signature(function).parameters)
        for arguments in itertools.product(*(_candidates(p) for p in parameters)):
            calls += 1
            try:
                function(*arguments)
            except Exception:
                pass
            except BaseException as error:  # a panic, or anything else that is not an Exception
                lengths = [None if a is None else len(a) for a in arguments]
                raise AssertionError(f"{name}{tuple(lengths)} raised {error!r}") from error
    assert calls > 0
