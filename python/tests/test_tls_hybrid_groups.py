"""The TLS 1.3 hybrid groups of RFC 10024: X25519MLKEM768, SecP256r1MLKEM768
and SecP384r1MLKEM1024.

RFC 10024 has no test vectors. The layout is checked here in two ways:

- against the ``cryptography`` package, whose ML-KEM, X25519 and ECDH come
  from OpenSSL. The peer is built from those parts and this file puts them in
  the order of RFC 10024 sections 4.1 to 4.3. This runs everywhere.
- against OpenSSL's own implementation of the three groups (3.5 or later),
  the code its TLS stack uses, called through ``ctypes``. That needs no
  layout from this file. It runs only where such a library can be loaded and
  is skipped elsewhere.
"""

import ctypes
import os
import sys
from ctypes import POINTER, byref, c_char_p, c_int, c_size_t, c_void_p, create_string_buffer
from dataclasses import dataclass

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import pykyber
from pykyber import (
    ML_KEM_768_P256,
    ML_KEM_768_X25519,
    ML_KEM_1024_P384,
    TLS_P256_ML_KEM_768,
    TLS_P384_ML_KEM_1024,
    TLS_X25519_ML_KEM_768,
    AlgorithmMismatchError,
    DecapsulationError,
    InvalidDecapsulationKeyError,
    InvalidEncapsulationKeyError,
    InvalidInputError,
    KeyPairMismatchError,
)

ML_KEM_SECRET_BYTES = 32  # RFC 10024 section 4.3, in every group
EXCHANGES = 10  # key exchanges per group and direction with each other implementation
UNCOMPRESSED_TAG = 0x04
OTHER_TAGS = [0x00, 0x02, 0x03, 0x05, 0x06, 0x07]  # identity, compressed, compact, hybrid
# X25519 shares of small order: u = 0, u = 1 and the non-canonical encoding of
# u = 0 (p = 2^255 - 19). RFC 7748 section 6.1 says such inputs give an all-zero output.
LOW_ORDER_X25519 = [
    bytes(32),
    bytes([1]) + bytes(31),
    (2**255 - 19).to_bytes(32, "little"),
]


@dataclass(frozen=True)
class Case:
    """One group, with its numbers as RFC 10024 states them."""

    cls: type
    class_name: str  # what the class must be called in pykyber
    group: str  # the IANA name (RFC 10024 sections 7.1 to 7.3), which OpenSSL uses too
    kem: type  # the same group in the hybrid KEM family, which must stay apart
    code_point: int  # sections 7.1 to 7.3
    ml_kem_first: bool  # the order of the parts (sections 4.1 to 4.3)
    client_share: int  # section 4.1
    server_share: int  # section 4.2
    shared_secret: int  # section 4.3
    ek: int  # the ML-KEM part of the client share
    ct: int  # the ML-KEM part of the server share
    ecdhe_secret: int
    ml_kem_private: type  # the ML-KEM key class of ``cryptography``
    ml_kem_public: type
    curve: object  # None for X25519

    def split(self, joined, ml_kem_bytes):
        """``(ML-KEM part, ECDHE part)`` of a share or a shared secret."""
        if self.ml_kem_first:
            return joined[:ml_kem_bytes], joined[ml_kem_bytes:]
        return joined[-ml_kem_bytes:], joined[:-ml_kem_bytes]

    def join(self, ml_kem, ecdhe):
        return ml_kem + ecdhe if self.ml_kem_first else ecdhe + ml_kem

    def ecdhe_start(self, ml_kem_bytes):
        """Offset of the ECDHE part in a share."""
        return ml_kem_bytes if self.ml_kem_first else 0

    def ml_kem_start(self, ecdhe_bytes):
        """Offset of the ML-KEM part in a share."""
        return 0 if self.ml_kem_first else ecdhe_bytes

    # ECDHE with ``cryptography``.
    def ecdhe_generate(self):
        if self.curve is None:
            return x25519.X25519PrivateKey.generate()
        return ec.generate_private_key(self.curve)

    def ecdhe_share(self, private):
        if self.curve is None:
            return private.public_key().public_bytes_raw()
        return private.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)

    def ecdhe_agree(self, private, share):
        if self.curve is None:
            return private.exchange(x25519.X25519PublicKey.from_public_bytes(share))
        peer = ec.EllipticCurvePublicKey.from_encoded_point(self.curve, share)
        return private.exchange(ec.ECDH(), peer)


X25519_GROUP = Case(
    TLS_X25519_ML_KEM_768, "TLS_X25519_ML_KEM_768", "X25519MLKEM768",
    ML_KEM_768_X25519, 4588, True, 1216, 1120, 64, 1184, 1088, 32,
    mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, None,
)
P256_GROUP = Case(
    TLS_P256_ML_KEM_768, "TLS_P256_ML_KEM_768", "SecP256r1MLKEM768",
    ML_KEM_768_P256, 4587, False, 1249, 1153, 64, 1184, 1088, 32,
    mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, ec.SECP256R1(),
)
P384_GROUP = Case(
    TLS_P384_ML_KEM_1024, "TLS_P384_ML_KEM_1024", "SecP384r1MLKEM1024",
    ML_KEM_1024_P384, 4589, False, 1665, 1665, 80, 1568, 1568, 48,
    mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, ec.SECP384R1(),
)
CASES = [X25519_GROUP, P256_GROUP, P384_GROUP]
NIST_CASES = [P256_GROUP, P384_GROUP]


@pytest.fixture(params=CASES, ids=lambda case: case.group)
def case(request):
    return request.param


@pytest.fixture(params=NIST_CASES, ids=lambda case: case.group)
def nist_case(request):
    return request.param


def test_sizes_and_names(case):
    cls = case.cls
    assert cls.SPEC == "RFC 10024"
    assert cls.CODE_POINT == case.code_point
    assert cls.PUBLIC_KEY_SIZE == case.client_share == case.ek + cls.CIPHERTEXT_SIZE - case.ct
    assert cls.CIPHERTEXT_SIZE == case.server_share
    assert cls.SHARED_SECRET_SIZE == case.shared_secret == ML_KEM_SECRET_BYTES + case.ecdhe_secret
    assert cls.__name__ == case.class_name
    assert cls.ALGORITHM == case.group
    assert getattr(pykyber, case.class_name) is cls
    assert case.class_name in pykyber.__all__


def test_round_trip_and_object_shape(case):
    cls = case.cls
    client = cls()
    public_key, secret_key = client
    assert (len(public_key), len(secret_key)) == (cls.PUBLIC_KEY_SIZE, cls.SECRET_KEY_SIZE)
    assert client.seed is None
    server = cls.encapsulate(client)
    ciphertext, shared_secret = server
    assert (len(ciphertext), len(shared_secret)) == (cls.CIPHERTEXT_SIZE, cls.SHARED_SECRET_SIZE)
    assert client.decapsulate(server) == shared_secret
    assert cls.decapsulate(ciphertext, secret_key) == shared_secret
    assert cls.from_keys(public_key, secret_key).decapsulate(ciphertext) == shared_secret
    assert cls.ALGORITHM in repr(client) and cls.ALGORITHM in repr(server)
    assert secret_key.hex() not in repr(client) and shared_secret.hex() not in repr(server)


def test_key_shares_are_never_made_from_a_seed(case):
    with pytest.raises(TypeError):
        case.cls(seed=bytes(64))
    assert case.cls().public_key != case.cls().public_key


# The exchange with the parts of ``cryptography``, in the order of the RFC.


@pytest.mark.parametrize("_", range(EXCHANGES))
def test_pykyber_client_with_a_server_built_from_cryptography(case, _):
    client = case.cls()
    ek, client_ecdhe = case.split(client.public_key, case.ek)
    ml_kem_secret, ct = case.ml_kem_public.from_public_bytes(ek).encapsulate()
    private = case.ecdhe_generate()
    server_share = case.join(ct, case.ecdhe_share(private))
    expected = case.join(ml_kem_secret, case.ecdhe_agree(private, client_ecdhe))
    assert len(server_share) == case.server_share
    assert client.decapsulate(server_share) == expected


@pytest.mark.parametrize("_", range(EXCHANGES))
def test_pykyber_server_with_a_client_built_from_cryptography(case, _):
    ml_kem_key = case.ml_kem_private.generate()
    private = case.ecdhe_generate()
    client_share = case.join(ml_kem_key.public_key().public_bytes_raw(), case.ecdhe_share(private))
    assert len(client_share) == case.client_share
    server_share, shared_secret = case.cls.encapsulate(client_share)
    ct, server_ecdhe = case.split(server_share, case.ct)
    expected = case.join(ml_kem_key.decapsulate(ct), case.ecdhe_agree(private, server_ecdhe))
    assert shared_secret == expected


# The exchange with OpenSSL's own implementation of the groups.

ENCODED_PUBLIC_KEY = b"encoded-pub-key"  # OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY
OPENSSL_OK = 1
BUFFER_BYTES = 4096  # more than the largest share


def _libcrypto_candidates():
    """Libraries to try. Never the unversioned system library of macOS, which
    aborts the process when it is loaded."""
    import _ssl  # the OpenSSL this Python itself is linked with

    # Some builds (python-build-standalone) compile _ssl into the interpreter:
    # there is no file to load then, and the next candidates are tried.
    if getattr(_ssl, "__file__", None):
        yield _ssl.__file__
    if sys.platform.startswith("linux"):
        yield "libcrypto.so.3"
    elif sys.platform == "darwin":
        for prefix in ("/opt/homebrew", "/usr/local"):
            yield prefix + "/opt/openssl@3/lib/libcrypto.3.dylib"
    elif sys.platform == "win32":
        for name in ("libcrypto-3.dll", "libcrypto-3-x64.dll", "libcrypto-3-arm64.dll"):
            yield os.path.join(sys.base_prefix, "DLLs", name)


class OpenSsl:
    """The calls OpenSSL's TLS stack makes for a KEM group, through ``ctypes``."""

    def __init__(self, path):
        lib = ctypes.CDLL(path)

        def function(name, restype, *argtypes):
            f = getattr(lib, name)
            f.restype, f.argtypes = restype, list(argtypes)
            return f

        self.kem_fetch = function("EVP_KEM_fetch", c_void_p, c_void_p, c_char_p, c_char_p)
        self.kem_free = function("EVP_KEM_free", None, c_void_p)
        self.ctx_from_name = function("EVP_PKEY_CTX_new_from_name", c_void_p, c_void_p, c_char_p, c_char_p)
        self.ctx_from_key = function("EVP_PKEY_CTX_new_from_pkey", c_void_p, c_void_p, c_void_p, c_char_p)
        self.ctx_free = function("EVP_PKEY_CTX_free", None, c_void_p)
        self.keygen_init = function("EVP_PKEY_keygen_init", c_int, c_void_p)
        self.generate = function("EVP_PKEY_generate", c_int, c_void_p, POINTER(c_void_p))
        self.key_free = function("EVP_PKEY_free", None, c_void_p)
        self.octets = function(
            "EVP_PKEY_get_octet_string_param", c_int, c_void_p, c_char_p, c_char_p, c_size_t, POINTER(c_size_t)
        )
        self.public_key = function(
            "EVP_PKEY_new_raw_public_key_ex", c_void_p, c_void_p, c_char_p, c_char_p, c_char_p, c_size_t
        )
        self.encapsulate_init = function("EVP_PKEY_encapsulate_init", c_int, c_void_p, c_void_p)
        self.encapsulate = function(
            "EVP_PKEY_encapsulate", c_int, c_void_p, c_char_p, POINTER(c_size_t), c_char_p, POINTER(c_size_t)
        )
        self.decapsulate_init = function("EVP_PKEY_decapsulate_init", c_int, c_void_p, c_void_p)
        self.decapsulate = function(
            "EVP_PKEY_decapsulate", c_int, c_void_p, c_char_p, POINTER(c_size_t), c_char_p, c_size_t
        )
        for case in CASES:
            kem = self.kem_fetch(None, case.group.encode(), None)
            if not kem:
                raise OSError("%s has no %s" % (path, case.group))
            self.kem_free(kem)

    def client(self, group):
        """A new key: ``(key, client share)``."""
        ctx = self.ctx_from_name(None, group, None)
        key = c_void_p()
        assert self.keygen_init(ctx) == OPENSSL_OK
        assert self.generate(ctx, byref(key)) == OPENSSL_OK
        self.ctx_free(ctx)
        share, size = create_string_buffer(BUFFER_BYTES), c_size_t()
        assert self.octets(key, ENCODED_PUBLIC_KEY, share, BUFFER_BYTES, byref(size)) == OPENSSL_OK
        return key, share.raw[: size.value]

    def client_finish(self, key, server_share):
        """The shared secret for a server share; frees the key."""
        ctx = self.ctx_from_key(None, key, None)
        secret, size = create_string_buffer(BUFFER_BYTES), c_size_t(BUFFER_BYTES)
        assert self.decapsulate_init(ctx, None) == OPENSSL_OK
        assert self.decapsulate(ctx, secret, byref(size), server_share, len(server_share)) == OPENSSL_OK
        self.ctx_free(ctx)
        self.key_free(key)
        return secret.raw[: size.value]

    def server(self, group, client_share):
        """``(server share, shared secret)`` for a client share."""
        key = self.public_key(None, group, None, client_share, len(client_share))
        assert key
        ctx = self.ctx_from_key(None, key, None)
        share, share_size = create_string_buffer(BUFFER_BYTES), c_size_t(BUFFER_BYTES)
        secret, secret_size = create_string_buffer(BUFFER_BYTES), c_size_t(BUFFER_BYTES)
        assert self.encapsulate_init(ctx, None) == OPENSSL_OK
        assert self.encapsulate(ctx, share, byref(share_size), secret, byref(secret_size)) == OPENSSL_OK
        self.ctx_free(ctx)
        self.key_free(key)
        return share.raw[: share_size.value], secret.raw[: secret_size.value]


@pytest.fixture(scope="module")
def openssl():
    failures = []
    for path in _libcrypto_candidates():
        try:
            return OpenSsl(path)
        except (OSError, AttributeError) as error:
            failures.append("%s: %s" % (path, error))
    pytest.skip("no OpenSSL with the RFC 10024 groups could be loaded (%s)" % "; ".join(failures))


@pytest.mark.parametrize("_", range(EXCHANGES))
def test_openssl_client_with_pykyber_server(openssl, case, _):
    key, client_share = openssl.client(case.group.encode())
    assert len(client_share) == case.client_share
    server_share, shared_secret = case.cls.encapsulate(client_share)
    assert openssl.client_finish(key, server_share) == shared_secret


@pytest.mark.parametrize("_", range(EXCHANGES))
def test_pykyber_client_with_openssl_server(openssl, case, _):
    client = case.cls()
    server_share, shared_secret = openssl.server(case.group.encode(), client.public_key)
    assert len(server_share) == case.server_share
    assert client.decapsulate(server_share) == shared_secret


# Inputs the RFC says to refuse.


def test_a_changed_ml_kem_part_gives_another_secret(case):
    client = case.cls()
    server_share, shared_secret = case.cls.encapsulate(client.public_key)
    changed = bytearray(server_share)
    changed[case.ml_kem_start(case.server_share - case.ct)] ^= 1
    other = client.decapsulate(bytes(changed))
    ml_kem, ecdhe = case.split(shared_secret, ML_KEM_SECRET_BYTES)
    other_ml_kem, other_ecdhe = case.split(other, ML_KEM_SECRET_BYTES)
    assert other_ml_kem != ml_kem and other_ecdhe == ecdhe


def test_an_ml_kem_part_that_fails_the_modulus_check(case):
    share = bytearray(case.cls().public_key)
    start = case.ml_kem_start(case.client_share - case.ek)
    share[start : start + 2] = b"\xff\xff"  # the first coefficient is 4095, not below q
    with pytest.raises(InvalidEncapsulationKeyError):
        case.cls.encapsulate(bytes(share))


def _bad_points(share):
    """``share``, whose curve part comes first, with that part off the curve
    or in another encoding."""
    off_curve = bytearray(share)
    off_curve[1] ^= 1
    yield bytes(off_curve)
    assert share[0] == UNCOMPRESSED_TAG
    for tag in OTHER_TAGS:
        yield bytes([tag]) + share[1:]


def test_a_client_share_whose_point_is_not_on_the_curve_is_refused(nist_case):
    for share in _bad_points(nist_case.cls().public_key):
        with pytest.raises(InvalidEncapsulationKeyError, match="not a point on the curve"):
            nist_case.cls.encapsulate(share)


def test_a_server_share_whose_point_is_not_on_the_curve_is_refused(nist_case):
    client = nist_case.cls()
    for share in _bad_points(nist_case.cls.encapsulate(client.public_key).ciphertext):
        with pytest.raises(DecapsulationError, match="not a point on the curve"):
            client.decapsulate(share)


@pytest.mark.parametrize("low_order", LOW_ORDER_X25519, ids=lambda share: share.hex()[:8])
def test_an_all_zero_x25519_secret_is_refused(low_order):
    case = X25519_GROUP
    client = case.cls()
    with pytest.raises(InvalidEncapsulationKeyError, match="all zero"):
        case.cls.encapsulate(client.public_key[: case.ek] + low_order)
    server_share = case.cls.encapsulate(client.public_key).ciphertext
    with pytest.raises(DecapsulationError, match="all zero"):
        client.decapsulate(server_share[: case.ct] + low_order)


@pytest.mark.parametrize("delta", [-1, 1])
def test_wrong_sizes(case, delta):
    cls = case.cls
    client = cls()
    server_share = cls.encapsulate(client.public_key).ciphertext
    with pytest.raises(InvalidInputError):
        cls.encapsulate(bytes(cls.PUBLIC_KEY_SIZE + delta))
    with pytest.raises(InvalidInputError):
        client.decapsulate(bytes(cls.CIPHERTEXT_SIZE + delta))
    with pytest.raises(InvalidInputError):
        cls.decapsulate(server_share, bytes(cls.SECRET_KEY_SIZE + delta))
    with pytest.raises(InvalidInputError):
        cls.from_keys(client.public_key, bytes(cls.SECRET_KEY_SIZE + delta))


def test_from_keys_rejects_keys_that_do_not_belong_together(case):
    cls = case.cls
    one, other = cls(), cls()
    with pytest.raises(KeyPairMismatchError):
        cls.from_keys(one.public_key, other.secret_key)
    # The right ML-KEM key with the ECDHE share of another key.
    ek, _ = case.split(one.public_key, case.ek)
    _, other_ecdhe = case.split(other.public_key, case.ek)
    with pytest.raises(KeyPairMismatchError):
        cls.from_keys(case.join(ek, other_ecdhe), one.secret_key)


def test_a_secret_key_whose_scalar_is_out_of_range_is_refused(nist_case):
    cls = nist_case.cls
    client = cls()
    server_share = cls.encapsulate(client.public_key).ciphertext
    zero_scalar = bytes(nist_case.ecdhe_secret) + client.secret_key[nist_case.ecdhe_secret :]
    with pytest.raises(InvalidDecapsulationKeyError):
        cls.decapsulate(server_share, zero_scalar)


def test_objects_of_the_hybrid_kems_are_refused_both_ways(case):
    """The X25519 group and X-Wing have key shares of the same size, so only
    the object type can keep them apart."""
    tls, kem = case.cls(), case.kem()
    for method, value in ((case.cls.encapsulate, kem), (case.kem.encapsulate, tls)):
        with pytest.raises(AlgorithmMismatchError):
            method(value)
    with pytest.raises(AlgorithmMismatchError):
        case.cls.decapsulate(case.kem.encapsulate(kem), tls)
    with pytest.raises(AlgorithmMismatchError):
        case.kem.decapsulate(case.cls.encapsulate(tls), kem)
