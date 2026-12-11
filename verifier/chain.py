"""Vastleggen op Base: (sleutel, waarde) = (anchor_key, run-hash), elk 32 bytes.

Backends (omgevingsvariabele PROOF_BACKEND):
- "dry"      : niets on-chain (test / DRY_RUN). Standaard als er geen sleutel is.
- "calldata" : transactie van het publisher-adres naar zichzelf, 0 ETH, data = MAGIC + sleutel + waarde.
               Geen contract nodig; alleen gas (fracties van een cent op Base).
- "eqty"     : EQTY Anchor-contract: anchor([(sleutel, waarde)]) → event Anchored(key, value, sender, timestamp).
               Zolang het contract niet op Base mainnet staat: alleen te gebruiken op Base Sepolia.
               Bij een EQTY-fee > 0 moet het publisher-adres vooraf een EQTY-allowance aan het contract geven.

Overige variabelen: PROOF_PRIVATE_KEY (secret, publisher-wallet), PROOF_RPC_URL, PROOF_CHAIN_ID (8453 = Base,
84532 = Base Sepolia), PROOF_ANCHOR_ADDRESS (alleen eqty).
"""
from __future__ import annotations

import json
import os
import time
import urllib.request

MAGIC = b"BETPROOF1"
ANCHOR_SELECTOR = bytes.fromhex("")  # wordt hieronder berekend
ANCHORED_TOPIC = ""                  # idem
DEFAULT_RPC = {8453: "https://mainnet.base.org", 84532: "https://sepolia.base.org"}
EXPLORER = {8453: "https://basescan.org", 84532: "https://sepolia.basescan.org"}
EQTY_ANCHOR = {84532: "0xe518BB784B8cB17e6F16e445A9275A16d61700b5"}   # mainnet: nog niet uitgerold (nov 2026)


def _keccak(b: bytes) -> bytes:
    from eth_utils import keccak
    return keccak(b)


def _init_abi():
    global ANCHOR_SELECTOR, ANCHORED_TOPIC
    ANCHOR_SELECTOR = _keccak(b"anchor((bytes32,bytes32)[])")[:4]
    ANCHORED_TOPIC = "0x" + _keccak(b"Anchored(bytes32,bytes32,address,uint64)").hex()


def calldata(key: bytes, value: bytes) -> bytes:
    return MAGIC + key + value


def eqty_calldata(key: bytes, value: bytes) -> bytes:
    from eth_abi import encode
    _init_abi()
    return ANCHOR_SELECTOR + encode(["(bytes32,bytes32)[]"], [[(key, value)]])


# Eigen User-Agent: de publieke Base-RPC (achter Cloudflare) weigert de standaard "Python-urllib/x" met HTTP 403.
USER_AGENT = "bet-agent-proof/1.0 (+https://github.com/MDRX92/bet-agent-proof)"


class RPC:
    def __init__(self, url: str):
        self.url = url

    def request(self, method: str, params: list) -> urllib.request.Request:
        return urllib.request.Request(self.url, data=json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
            headers={"content-type": "application/json", "accept": "application/json", "user-agent": USER_AGENT})

    def call(self, method: str, params: list):
        with urllib.request.urlopen(self.request(method, params), timeout=30) as r:
            out = json.loads(r.read())
        if "error" in out:
            raise RuntimeError(f"RPC {method}: {out['error']}")
        return out["result"]


def config() -> dict:
    chain_id = int(os.environ.get("PROOF_CHAIN_ID", "8453"))
    pk = os.environ.get("PROOF_PRIVATE_KEY", "").strip()
    backend = os.environ.get("PROOF_BACKEND", "calldata" if pk else "dry")
    if os.environ.get("DRY_RUN", "0") == "1":
        backend = "dry"
    return {"backend": backend, "chain_id": chain_id, "private_key": pk,
            "rpc": os.environ.get("PROOF_RPC_URL") or DEFAULT_RPC.get(chain_id, ""),
            "anchor_address": os.environ.get("PROOF_ANCHOR_ADDRESS") or EQTY_ANCHOR.get(chain_id, "")}


def publisher_address(cfg: dict | None = None) -> str:
    cfg = cfg or config()
    if not cfg["private_key"]:
        return ""
    from eth_account import Account
    return Account.from_key(cfg["private_key"]).address


def anchor(key: bytes, value: bytes, cfg: dict | None = None, wait_s: int = 120) -> dict:
    """Zet (key, value) on-chain en wacht op bevestiging. Geeft het anchor-record voor het manifest terug."""
    cfg = cfg or config()
    if cfg["backend"] == "dry":
        return {"backend": "dry", "opmerking": "niet on-chain (test)"}
    from eth_account import Account
    acct = Account.from_key(cfg["private_key"])
    rpc = RPC(cfg["rpc"])
    if cfg["backend"] == "calldata":
        to, data = acct.address, calldata(key, value)
    elif cfg["backend"] == "eqty":
        if not cfg["anchor_address"]:
            raise RuntimeError("PROOF_ANCHOR_ADDRESS ontbreekt (EQTY Anchor staat nog niet op Base mainnet)")
        to, data = cfg["anchor_address"], eqty_calldata(key, value)
    else:
        raise RuntimeError(f"onbekende PROOF_BACKEND: {cfg['backend']}")

    nonce = int(rpc.call("eth_getTransactionCount", [acct.address, "pending"]), 16)
    tx_est = {"from": acct.address, "to": to, "data": "0x" + data.hex(), "value": "0x0"}
    gas = int(int(rpc.call("eth_estimateGas", [tx_est]), 16) * 1.3) + 5000
    base = int(rpc.call("eth_getBlockByNumber", ["latest", False])["baseFeePerGas"], 16)
    try:
        tip = int(rpc.call("eth_maxPriorityFeePerGas", []), 16)
    except Exception:  # noqa: BLE001
        tip = 1_000_000
    tx = {"type": 2, "chainId": cfg["chain_id"], "nonce": nonce, "to": to, "value": 0, "data": data,
          "gas": gas, "maxPriorityFeePerGas": tip, "maxFeePerGas": base * 2 + tip}
    signed = acct.sign_transaction(tx)
    raw = getattr(signed, "raw_transaction", None) or signed.rawTransaction
    tx_hash = rpc.call("eth_sendRawTransaction", ["0x" + raw.hex().removeprefix("0x")])

    receipt, t0 = None, time.time()
    while time.time() - t0 < wait_s:
        receipt = rpc.call("eth_getTransactionReceipt", [tx_hash])
        if receipt:
            break
        time.sleep(3)
    if not receipt:
        raise RuntimeError(f"geen bevestiging binnen {wait_s}s voor {tx_hash}")
    if int(receipt["status"], 16) != 1:
        raise RuntimeError(f"transactie mislukt: {tx_hash}")
    block = rpc.call("eth_getBlockByNumber", [receipt["blockNumber"], False])
    return {"backend": cfg["backend"], "chain_id": cfg["chain_id"], "tx": tx_hash, "nonce": nonce,
            "blok": int(receipt["blockNumber"], 16), "blok_tijd": int(block["timestamp"], 16),
            "publisher": acct.address, "contract": to if cfg["backend"] == "eqty" else None,
            "link": f"{EXPLORER.get(cfg['chain_id'], '')}/tx/{tx_hash}"}


def tx_count(publisher: str, chain_id: int, rpc_url: str | None = None) -> int:
    """Aantal transacties ooit verstuurd door het publisher-adres (nonce). Elk daarvan moet een bekende run
    (of een gemelde beheer-transactie) zijn; anders is er stiekem iets extra vastgelegd."""
    return int(RPC(rpc_url or DEFAULT_RPC.get(chain_id, "")).call("eth_getTransactionCount", [publisher, "latest"]), 16)


def check(rec: dict, key: bytes, value: bytes, publisher: str, rpc_url: str | None = None) -> tuple[bool, str, int]:
    """Controleer een anchor-record tegen de chain. Geeft (ok, uitleg, bloktijd)."""
    if rec.get("backend") == "dry":
        return False, "niet on-chain vastgelegd (test)", 0
    rpc = RPC(rpc_url or DEFAULT_RPC.get(rec["chain_id"], ""))
    tx = rpc.call("eth_getTransactionByHash", [rec["tx"]])
    if not tx or not tx.get("blockNumber"):
        return False, "transactie niet gevonden of niet bevestigd", 0
    if tx["from"].lower() != publisher.lower():
        return False, f"verstuurd door {tx['from']}, niet door publisher {publisher}", 0
    if "nonce" in rec and int(tx["nonce"], 16) != rec["nonce"]:
        return False, "nonce wijkt af van het manifest", 0
    receipt = rpc.call("eth_getTransactionReceipt", [rec["tx"]])
    if int(receipt["status"], 16) != 1:
        return False, "transactie mislukt", 0
    if rec["backend"] == "calldata":
        if tx["to"].lower() != publisher.lower() or bytes.fromhex(tx["input"][2:]) != calldata(key, value):
            return False, "data in de transactie komt niet overeen", 0
    elif rec["backend"] == "eqty":
        _init_abi()
        hit = [lg for lg in receipt["logs"] if lg["topics"][0] == ANCHORED_TOPIC
               and lg["topics"][1] == "0x" + key.hex()
               and lg["data"][2:66] == value.hex()
               and lg["topics"][2][-40:].lower() == publisher.lower()[-40:]]
        if not hit:
            return False, "geen Anchored-event met deze sleutel, waarde en afzender", 0
    else:
        return False, f"onbekende backend {rec['backend']}", 0
    block = rpc.call("eth_getBlockByNumber", [tx["blockNumber"], False])
    return True, "ok", int(block["timestamp"], 16)
