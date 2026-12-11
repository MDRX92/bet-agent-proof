"""Kern van het bewijs: canoniek formaat, salts, Merkle-boom en run-hash.

Deze module heeft geen afhankelijkheden buiten de standaardbibliotheek en is gelijk aan de logica
in de openbare verifier (src/proof/verify.py). Wijzig de regels hier dus nooit zonder versienummer.

Regels (FORMAT_VERSION 1):
- canoniek JSON  = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False), UTF-8
- blad per pick  = sha256(b"\\x00" + salt(32 bytes) + canoniek(pick zonder salt))
- knoop          = sha256(b"\\x01" + links + rechts); oneven aantal: laatste knoop wordt gepromoveerd
- picks_root     = root van de bladeren in volgorde van pick-nummer (1..n); bij 0 picks: sha256(b"\\x02leeg")
- run-hash       = sha256(canoniek(kern)), kern = manifest zonder het veld "anchor"
- anchor-sleutel = sha256("<agent>|run|<run_nr>")
"""
from __future__ import annotations

import hashlib
import json
import secrets

FORMAT_VERSION = 1

# Velden die per pick openbaar worden (na de vertraging). Bewust géén strategie, EV, eerlijke prijs of kansen:
# die verraden de methode.
PICK_FIELDS = ("nr", "pick_id", "wedstrijd_key", "competitie", "thuis", "uit", "aftrap_utc",
               "markt", "selectie", "lijn", "odd", "bookmaker", "inzet_eur")


def canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def new_salt() -> str:
    return secrets.token_hex(32)


def leaf(pick: dict) -> bytes:
    """Blad voor één pick. `pick` bevat het veld "salt" (hex); de rest is de inhoud."""
    body = {k: v for k, v in pick.items() if k != "salt"}
    return sha(b"\x00" + bytes.fromhex(pick["salt"]) + canon(body))


def merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        return sha(b"\x02leeg")
    level = list(leaves)
    while len(level) > 1:
        nxt = [sha(b"\x01" + level[i] + level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def merkle_proof(leaves: list[bytes], index: int) -> list[tuple[str, str]]:
    """Bewijs voor één blad: lijst van (kant, hex). Kant 'L' = broer staat links."""
    proof, level, i = [], list(leaves), index
    while len(level) > 1:
        sib = i ^ 1
        if sib < len(level):
            proof.append(("L" if sib < i else "R", level[sib].hex()))
        nxt = [sha(b"\x01" + level[j] + level[j + 1]) for j in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level, i = nxt, i // 2
    return proof


def verify_proof(leaf_hash: bytes, proof: list, root: bytes) -> bool:
    h = leaf_hash
    for side, sib in proof:
        s = bytes.fromhex(sib)
        h = sha(b"\x01" + s + h) if side == "L" else sha(b"\x01" + h + s)
    return h == root


def run_core(manifest: dict) -> dict:
    return {k: v for k, v in manifest.items() if k != "anchor"}


def run_hash(manifest: dict) -> bytes:
    return sha(canon(run_core(manifest)))


def anchor_key(agent: str, run_nr: int) -> bytes:
    return sha(f"{agent}|run|{run_nr}".encode())
