"""Optional AEAD Encryption Envelope (`MLPK1`) for Shareable Mories Lite Knowledge Packs.

Design invariants:
  - Strictly opt-in (`pip install 'mories-lite[crypto]'`); core Mories Lite remains pure stdlib.
  - Protects Knowledge Packs in transit and on untrusted/semi-trusted hosting (public GitHub,
    Google Drive, Slack, email) against parties without the access key.
  - Supports two key modes:
      1. `raw256` (recommended for public hosting): 256-bit random keyfile (`mories-lite pack keygen`).
      2. `scrypt`: passphrase-derived 256-bit key (`hashlib.scrypt`, explicit `maxmem`, min 8 chars).
  - Binds envelope header + canonical manifest metadata (`schema_version`, `pack_name`, `version`,
    `access_mode`, `inner_format`) in AES-256-GCM AAD to prevent transit tampering/downgrade.
  - Never accepts keys on CLI argv; non-TTY calls without `--key-file` or `MORIES_LITE_PACK_KEY`
    fail fast (`pack_key_required`) so AI agent shell tools never hang or leak secrets into chat.
"""
from __future__ import annotations

import base64
import getpass
import hashlib
import json
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
from typing import Any, Dict, Optional, Tuple

from .store import _OS_SYSTEM_ROOT_SYMLINKS

PACK_CRYPTO_MAGIC: bytes = b"MLPK1\x00"
PACK_CRYPTO_VERSION: int = 1
KDF_SCRYPT: int = 1
KDF_RAW256: int = 2
SCRYPT_N_LOG2: int = 15  # N = 32,768
SCRYPT_R: int = 8
SCRYPT_P: int = 1
SCRYPT_MAXMEM: int = 64 * 1024 * 1024  # 64 MiB (stdlib default 32 MiB fails at N=32768, r=8)
_HEADER_FMT = "!6sBBBBBB16s12s"
_HEADER_SIZE = struct.calcsize(_HEADER_FMT)  # 40 bytes
KEYFILE_PREFIX: str = "mories-pack-key-v1:"
MIN_PASSPHRASE_LEN: int = 8
MAX_KEYFILE_BYTES: int = 4096


class PackCryptoError(ValueError):
    """Fail-closed cryptographic or key-handling error for encrypted knowledge packs."""


def _import_aesgcm() -> Any:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise PackCryptoError(
            "Encrypted knowledge packs require the optional crypto extra: pip install 'mories-lite[crypto]'"
        ) from None
    return AESGCM


def require_pack_crypto_available() -> None:
    """Fail closed immediately if optional `cryptography` extra is not installed."""
    _import_aesgcm()


def _validate_key_path_no_symlinks(raw_path: str | Path, *, label: str = "key_file") -> Path:
    s = str(raw_path or "")
    if not s.strip() or "\x00" in s:
        raise PackCryptoError(f"Invalid {label} path")
    if s.startswith("\\\\") or s.startswith("//"):
        raise PackCryptoError(f"Refusing UNC/network {label} path")
    raw = Path(s)
    if ".." in raw.parts:
        raise PackCryptoError(f"Path traversal '..' is forbidden in {label}")
    exp = raw.expanduser()
    if ".." in exp.parts:
        raise PackCryptoError(f"Path traversal '..' is forbidden in {label}")
    cand = exp if exp.is_absolute() else (Path.cwd() / exp)
    if cand.is_symlink():
        raise PackCryptoError(f"Refusing symlinked {label}: {cand.name}")
    for anc in (cand.parent, *cand.parent.parents):
        if str(anc) in _OS_SYSTEM_ROOT_SYMLINKS:
            continue
        if anc.is_symlink():
            raise PackCryptoError(f"Refusing symlinked ancestor in {label}: {anc.name}")
    return cand


def assert_keyfile_outside_dir(key_file: str | Path, out_dir: str | Path) -> None:
    """Fail closed if `--key-file` resides inside the pack `--out` directory (prevents committing keys)."""
    kf = _validate_key_path_no_symlinks(key_file, label="key_file").resolve()
    od = _validate_key_path_no_symlinks(out_dir, label="out_dir").resolve()
    try:
        kf.relative_to(od)
    except ValueError:
        return
    raise PackCryptoError(
        "Refusing to place --key-file inside the pack output directory (--out); "
        "store the access key outside the shareable pack folder."
    )


def generate_pack_keyfile(out_path: str | Path, *, overwrite: bool = False) -> Dict[str, Any]:
    """Generate a high-entropy 256-bit random pack access keyfile (`0o600` atomic write)."""
    cand = _validate_key_path_no_symlinks(out_path, label="key_file")
    if cand.exists():
        if cand.is_dir():
            raise PackCryptoError(f"key_file path is a directory: {cand}")
        if not overwrite:
            raise PackCryptoError(f"Refusing to overwrite existing key_file {cand.name}; pass --overwrite to replace")
    parent = cand.parent
    if not parent.exists():
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    raw_key = os.urandom(32)
    encoded = KEYFILE_PREFIX + base64.urlsafe_b64encode(raw_key).decode("ascii") + "\n"
    tmp_name = ""
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".mories_pk_", suffix=".tmp", dir=str(parent))
        if hasattr(os, "fchmod"):
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, cand)
        tmp_name = ""
    finally:
        if tmp_name:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
    return {
        "ok": True,
        "key_file": str(cand),
        "key_format": "raw256",
        "key_bits": 256,
    }


def _parse_key_secret(raw_secret: str, *, for_encrypt: bool = False) -> Tuple[str, bytes]:
    clean = str(raw_secret or "").strip()
    if not clean:
        raise PackCryptoError("Empty access key / passphrase")
    if clean.startswith(KEYFILE_PREFIX):
        b64_part = clean[len(KEYFILE_PREFIX) :].strip()
        try:
            key_bytes = base64.urlsafe_b64decode(b64_part.encode("ascii"))
        except Exception:
            raise PackCryptoError("Malformed mories-pack-key-v1 keyfile") from None
        if len(key_bytes) != 32:
            raise PackCryptoError(f"Invalid raw256 pack key length ({len(key_bytes)} bytes; expected 32)")
        return "raw256", key_bytes
    if for_encrypt and len(clean) < MIN_PASSPHRASE_LEN:
        raise PackCryptoError(
            f"Passphrase too short (min {MIN_PASSPHRASE_LEN} characters; "
            "for public GitHub hosting, prefer a random 256-bit keyfile via `mories-lite pack keygen`)"
        )
    return "scrypt", clean.encode("utf-8")


def _read_keyfile_bounded(path: Path) -> str:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError as exc:
        raise PackCryptoError(f"Cannot safely open key_file {path.name}: {exc.strerror or type(exc).__name__}") from None
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PackCryptoError(f"key_file must be a regular file: {path.name}")
        if st.st_size == 0 or st.st_size > MAX_KEYFILE_BYTES:
            raise PackCryptoError(f"key_file size invalid (must be 1..{MAX_KEYFILE_BYTES} bytes): {path.name}")
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(MAX_KEYFILE_BYTES + 1)
        if len(raw) > MAX_KEYFILE_BYTES:
            raise PackCryptoError(f"key_file exceeds {MAX_KEYFILE_BYTES} bytes")
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PackCryptoError("key_file must be UTF-8 text (`mories-pack-key-v1:...` or passphrase)") from None
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def load_pack_key_material(
    *,
    key_file: Optional[str | Path] = None,
    key_material: Optional[str] = None,
    env_var: str = "MORIES_LITE_PACK_KEY",
    allow_prompt: bool = False,
    confirm_prompt: bool = False,
    for_encrypt: bool = False,
) -> Tuple[str, bytes]:
    """Resolve pack access key securely (never from CLI argv; fails fast in non-TTY agent shells)."""
    if key_material is not None and str(key_material).strip():
        return _parse_key_secret(str(key_material), for_encrypt=for_encrypt)
    if key_file is not None and str(key_file).strip():
        cand = _validate_key_path_no_symlinks(key_file, label="key_file")
        if not cand.is_file():
            raise PackCryptoError(f"key_file not found: {cand.name}")
        return _parse_key_secret(_read_keyfile_bounded(cand), for_encrypt=for_encrypt)
    env_val = os.environ.get(env_var, "").strip()
    if env_val:
        return _parse_key_secret(env_val, for_encrypt=for_encrypt)
    if allow_prompt and sys.stdin is not None and hasattr(sys.stdin, "isatty") and sys.stdin.isatty():
        prompt_msg = "Enter encryption passphrase for knowledge pack: " if for_encrypt else "Enter access key / passphrase for encrypted knowledge pack: "
        pw1 = getpass.getpass(prompt_msg)
        if confirm_prompt:
            pw2 = getpass.getpass("Confirm passphrase: ")
            if pw1 != pw2:
                raise PackCryptoError("Passphrases did not match")
        return _parse_key_secret(pw1, for_encrypt=for_encrypt)
    raise PackCryptoError(
        "pack_key_required: Encrypted knowledge pack requires --key-file <path>, "
        f"{env_var} env var, or an interactive terminal. "
        "Never paste passphrases into AI agent chat."
    )


def build_pack_aad(
    *,
    schema_version: str,
    pack_name: str,
    version: str,
    namespace: str,
    access_mode: str,
    inner_format: str,
) -> bytes:
    """Canonical AEAD associated data binding manifest integrity, namespace, and transit access_mode."""
    obj = {
        "schema_version": str(schema_version),
        "pack_name": str(pack_name),
        "version": str(version),
        "namespace": str(namespace),
        "access_mode": str(access_mode),
        "inner_format": str(inner_format),
    }
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def encrypt_pack_bytes(
    plaintext: bytes,
    *,
    key_kind: str,
    key_bytes: bytes,
    aad: bytes,
) -> Tuple[bytes, str]:
    """Encrypt pack artifact bytes into a versioned `MLPK1` AES-256-GCM envelope."""
    AESGCM = _import_aesgcm()
    salt = os.urandom(16)
    nonce = os.urandom(12)
    if key_kind == "raw256":
        if len(key_bytes) != 32:
            raise PackCryptoError("raw256 key must be 32 bytes")
        kdf_id = KDF_RAW256
        n_log2, r, p = 0, 0, 0
        dek = key_bytes
    elif key_kind == "scrypt":
        kdf_id = KDF_SCRYPT
        n_log2, r, p = SCRYPT_N_LOG2, SCRYPT_R, SCRYPT_P
        dek = hashlib.scrypt(
            key_bytes,
            salt=salt,
            n=1 << n_log2,
            r=r,
            p=p,
            maxmem=SCRYPT_MAXMEM,
            dklen=32,
        )
    else:
        raise PackCryptoError(f"Unsupported key_kind: {key_kind!r}")

    header = struct.pack(_HEADER_FMT, PACK_CRYPTO_MAGIC, PACK_CRYPTO_VERSION, kdf_id, n_log2, r, p, 0, salt, nonce)
    full_aad = header + aad
    ciphertext = AESGCM(dek).encrypt(nonce, plaintext, full_aad)
    return header + ciphertext, key_kind


def decrypt_pack_bytes(
    envelope: bytes,
    *,
    key_kind: str,
    key_bytes: bytes,
    aad: bytes,
) -> bytes:
    """Authenticate and decrypt a versioned `MLPK1` AES-256-GCM knowledge pack envelope."""
    AESGCM = _import_aesgcm()
    if len(envelope) < _HEADER_SIZE + 16:
        raise PackCryptoError("Encrypted pack artifact is truncated or malformed")
    magic, ver, kdf_id, n_log2, r, p, res_byte, salt, nonce = struct.unpack(_HEADER_FMT, envelope[:_HEADER_SIZE])
    if magic != PACK_CRYPTO_MAGIC or ver != PACK_CRYPTO_VERSION or res_byte != 0:
        raise PackCryptoError("Unsupported or corrupt encrypted pack envelope header")
    if kdf_id == KDF_RAW256:
        if key_kind != "raw256" or len(key_bytes) != 32:
            raise PackCryptoError("Encrypted pack requires a 256-bit `mories-pack-key-v1:` keyfile")
        dek = key_bytes
    elif kdf_id == KDF_SCRYPT:
        if key_kind != "scrypt":
            raise PackCryptoError("Encrypted pack requires a scrypt passphrase (not a raw256 keyfile)")
        if not (14 <= n_log2 <= 18 and 1 <= r <= 16 and 1 <= p <= 4):
            raise PackCryptoError("Unsafe scrypt KDF parameters in encrypted pack header")
        need_mem = max(SCRYPT_MAXMEM, (128 * r * (1 << n_log2)) + (16 * 1024 * 1024))
        if need_mem > 512 * 1024 * 1024:
            raise PackCryptoError("Encrypted pack scrypt memory requirement exceeds 512 MiB cap")
        dek = hashlib.scrypt(
            key_bytes,
            salt=salt,
            n=1 << n_log2,
            r=r,
            p=p,
            maxmem=need_mem,
            dklen=32,
        )
    else:
        raise PackCryptoError(f"Unsupported KDF id in encrypted pack header: {kdf_id}")

    header = envelope[:_HEADER_SIZE]
    ciphertext = envelope[_HEADER_SIZE:]
    full_aad = header + aad
    try:
        return AESGCM(dek).decrypt(nonce, ciphertext, full_aad)
    except Exception:
        raise PackCryptoError(
            "Pack decryption failed: wrong access key/passphrase or tampered pack/manifest"
        ) from None


__all__ = [
    "KEYFILE_PREFIX",
    "MIN_PASSPHRASE_LEN",
    "PACK_CRYPTO_MAGIC",
    "PACK_CRYPTO_VERSION",
    "PackCryptoError",
    "assert_keyfile_outside_dir",
    "build_pack_aad",
    "decrypt_pack_bytes",
    "encrypt_pack_bytes",
    "generate_pack_keyfile",
    "load_pack_key_material",
    "require_pack_crypto_available",
]
