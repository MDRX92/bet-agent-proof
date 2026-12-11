"""Versleutelen: AES-256-GCM voor de inhoud, timelock (drand quicknet) voor de sleutel.

- Elke run krijgt een eigen sleutel K (32 bytes).
- De picks worden met K versleuteld en direct gepubliceerd (picks.enc).
- K zelf wordt met timelock versleuteld tot de publicatieronde (key.tlock): na dat tijdstip kan iedereen K
  afleiden met de openbare drand-handtekening van die ronde, zonder dat de maker iets hoeft te doen.
- Abonnees (fase 2) krijgen K eerder.

Formaat picks.enc: hex(nonce 12 bytes + ciphertext + tag 16 bytes), AAD = "bet-agent-proof|v1|run|<run_nr>".
"""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
from pathlib import Path

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

JS_DIR = Path(__file__).resolve().parent / "js"
TLOCK = JS_DIR / "tlock.mjs"


def aad(run_nr: int) -> bytes:
    return f"bet-agent-proof|v1|run|{run_nr}".encode()


def new_key() -> bytes:
    return secrets.token_bytes(32)


def encrypt(key: bytes, plaintext: bytes, run_nr: int) -> str:
    nonce = secrets.token_bytes(12)
    return (nonce + AESGCM(key).encrypt(nonce, plaintext, aad(run_nr))).hex()


def decrypt(key: bytes, blob_hex: str, run_nr: int) -> bytes:
    b = bytes.fromhex(blob_hex.strip())
    return AESGCM(key).decrypt(b[:12], b[12:], aad(run_nr))


def _node(args: list[str], stdin: str = "", timeout: int = 60) -> str:
    node = shutil.which("node")
    if not node:
        raise RuntimeError("node niet gevonden (nodig voor timelock)")
    if not (JS_DIR / "node_modules" / "tlock-js").exists():
        raise RuntimeError(f"tlock-js niet geïnstalleerd: npm ci --prefix {JS_DIR}")
    r = subprocess.run([node, str(TLOCK), *args], input=stdin, capture_output=True, text=True,
                       timeout=timeout, env=os.environ.copy())
    if r.returncode:
        raise RuntimeError(f"tlock {args[0]} mislukt: {r.stderr.strip()[:300]}")
    return r.stdout


def round_at(unix_sec: int) -> int:
    """Eerste drand-ronde op of na dit tijdstip."""
    return int(_node(["round", str(int(unix_sec))]))


def round_time(rnd: int) -> int:
    """Tijdstip (unix) van een quicknet-ronde: genesis 1692803367, periode 3 s."""
    return 1692803367 + (rnd - 1) * 3


def tlock_encrypt(data: bytes, rnd: int) -> str:
    return _node(["encrypt", str(rnd)], stdin=data.hex())


def tlock_decrypt(armored: str) -> bytes:
    return bytes.fromhex(_node(["decrypt"], stdin=armored).strip())
