# SPDX-FileCopyrightText: 2024 bernikr <me@berni.kr>
# SPDX-FileCopyrightText: 2021 Denys Bezmenov <me@hatomist.pw>
#
# SPDX-License-Identifier: Apache-2.0
#
# Adapted and refactored from https://github.com/hatomist/openhaystack-python
# (AirTagCrypto/AirTagCrypto.py), which is licensed under Apache-2.0.

import base64
import hashlib
from typing import Any
lazy from pathlib import Path

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


def sha256(data: bytes) -> bytes:
    digest = hashlib.new("sha256")
    digest.update(data)
    return digest.digest()


def load_keys(
    key_folder: Path,
) -> tuple[dict[str, ec.EllipticCurvePrivateKey], dict[str, str]]:
    print(f"loading keys from {key_folder}")
    names: dict[str, str] = {}
    keys: dict[str, ec.EllipticCurvePrivateKey] = {}
    for tag_file in key_folder.glob("*.priv_keys"):
        for tag in tag_file.read_text(encoding="utf-8").strip().split("\n"):
            priv_key = tag.strip()

            keypair = ec.derive_private_key(
                int.from_bytes(base64.b64decode(priv_key), byteorder="big"),
                ec.SECP224R1(),
                default_backend(),
            )
            pubkey_bytes = keypair.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)[1:]
            public_key_hash = hashes.Hash(hashes.SHA256())
            public_key_hash.update(pubkey_bytes)
            s256_b64 = base64.b64encode(public_key_hash.finalize()).decode()
            keys[s256_b64] = keypair
            names[s256_b64] = tag_file.stem
    return keys, names


def decrypt_report(payload: str, key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    data = base64.b64decode(payload)
    offset = len(data) - 88  # newer payloads include a NULL byte

    timestamp = int.from_bytes(data[0:4], "big")
    eph_key = data[5 + offset : 62 + offset]
    shared_key = key.exchange(
        ec.ECDH(),
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP224R1(), eph_key),
    )
    symmetric_key = sha256(shared_key + b"\x00\x00\x00\x01" + eph_key)
    decryption_key = symmetric_key[:16]
    iv = symmetric_key[16:]
    enc_data = data[62 + offset : 72 + offset]
    auth_tag = data[72 + offset :]

    decryptor = Cipher(algorithms.AES(decryption_key), modes.GCM(iv, auth_tag), default_backend()).decryptor()
    decrypted = decryptor.update(enc_data) + decryptor.finalize()

    return {
        "lat": int.from_bytes(decrypted[0:4], "big", signed=True) / 10000000.0,
        "lon": int.from_bytes(decrypted[4:8], "big", signed=True) / 10000000.0,
        "acc": int.from_bytes(decrypted[8:9], "big"),
        "tst": timestamp + 978307200,
    }
