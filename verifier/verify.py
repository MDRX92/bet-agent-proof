"""Openbare verifier voor het track record van de bet-agent.

Controleert voor elke run:
  1. runnummers lopen zonder gaten op, één run per week;
  2. elke run verwijst naar de hash van de vorige (hashketen);
  3. de run-hash staat on-chain, verstuurd door het publisher-adres (sleutel = sha256("bet-agent|run|<nr>"));
  4. het publisher-adres heeft niets anders verstuurd dan deze runs (+ gemelde beheer-transacties);
  5. picks.enc en key.tlock zijn precies de bestanden waarnaar het manifest verwijst;
  6. na de publicatietijd: ontsleutelen (sleutel uit results/ of via drand-timelock), en de Merkle-root van
     de picks moet gelijk zijn aan picks_root;
  7. elke pick had zijn aftrap ná het blok waarin de run is vastgelegd (anders telt hij niet mee);
  8. de winst per pick klopt met odd, inzet en status. De uitslagen zelf controleer je bij een openbare bron.

Gebruik:
  pip install cryptography eth-abi eth-utils && npm ci --prefix js
  python verify.py [pad naar de map met publisher.json] [--offline] [--rpc URL]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

try:                                   # in de privé-repo
    from src.proof import chain, core, seal
except ImportError:                    # in de openbare map verifier/
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import chain  # type: ignore  # noqa: E402
    import core   # type: ignore  # noqa: E402
    import seal   # type: ignore  # noqa: E402


def _ts(iso: str) -> int:
    return int(datetime.fromisoformat(iso.replace("Z", "+00:00")).timestamp())


def status_uit_uitslag(p: dict, uitslag) -> str | None:
    """Gewonnen of verloren, afgeleid uit de uitslag ("2-1") en de pick; None als dat niet kan."""
    import re
    m = re.fullmatch(r"\s*(\d+)\s*-\s*(\d+)\s*", str(uitslag or ""))
    if not m:
        return None
    h, a = int(m[1]), int(m[2])
    sel = str(p.get("selectie", "")).lower()
    won = None
    if p.get("markt") == "h2h":
        won = {"home": h > a, "away": a > h, "draw": h == a}.get(sel)
    elif p.get("markt") == "totals" and p.get("lijn") is not None:
        if h + a == float(p["lijn"]):
            return None
        won = {"over": h + a > float(p["lijn"]), "under": h + a < float(p["lijn"])}.get(sel)
    return None if won is None else ("gewonnen" if won else "verloren")


def verify(base: Path, offline: bool = False, rpc: str | None = None, now: int | None = None) -> dict:
    now = now or int(datetime.now(timezone.utc).timestamp())
    pub = json.loads((base / "publisher.json").read_text())
    agent, publisher = pub["agent"], pub["publisher"]
    errors, warnings, lines = [], [], []
    runs = sorted((json.loads(p.read_text()) | {"_dir": p.parent}
                   for p in (base / "runs").glob("*/manifest.json")), key=lambda r: r["run_nr"])
    prev_hash, weeks, nonces = None, set(), []
    totals = {"picks": 0, "geteld": 0, "inzet": 0.0, "winst": 0.0, "te_laat": 0, "nog_versleuteld": 0}
    methods = {m["versie"]: m["hash"] for m in pub.get("methodes", [])}

    for i, r in enumerate(runs, start=1):
        man = {k: v for k, v in r.items() if k != "_dir"}
        tag = f"run {r['run_nr']} ({r['week']})"
        if r["run_nr"] != i:
            errors.append(f"{tag}: verwacht runnummer {i} (gat of dubbel)")
        if r["week"] in weeks:
            errors.append(f"{tag}: tweede run voor dezelfde week")
        weeks.add(r["week"])
        if r.get("vorige_run_hash") != prev_hash:
            errors.append(f"{tag}: vorige_run_hash klopt niet (hashketen verbroken)")
        if methods.get(r["methode_versie"]) != r["methode_hash"]:
            errors.append(f"{tag}: methodeversie {r['methode_versie']} staat niet zo in publisher.json")
        rh = core.run_hash(man)
        prev_hash = rh.hex()

        ct = (r["_dir"] / "picks.enc").read_text().strip()
        kt = (r["_dir"] / "key.tlock").read_text()
        if hashlib.sha256(ct.encode()).hexdigest() != r["ciphertext_sha256"]:
            errors.append(f"{tag}: picks.enc komt niet overeen met het manifest")
        if hashlib.sha256(kt.encode()).hexdigest() != r["key_tlock_sha256"]:
            errors.append(f"{tag}: key.tlock komt niet overeen met het manifest")

        block_time = None
        if offline:
            warnings.append(f"{tag}: chain niet gecontroleerd (--offline)")
        else:
            ok, why, block_time = chain.check(r["anchor"], core.anchor_key(agent, r["run_nr"]), rh, publisher, rpc)
            if not ok:
                errors.append(f"{tag}: on-chain controle mislukt: {why}")
                block_time = None
            else:
                nonces.append(r["anchor"].get("nonce"))

        # ontsleutelen na de publicatietijd
        res_file = base / "results" / f"{r['week']}.json"
        res = json.loads(res_file.read_text()) if res_file.exists() else None
        key = None
        if res and res.get("sleutel_hex"):
            key = bytes.fromhex(res["sleutel_hex"])
        elif now >= _ts(r["publicatie_utc"]) and not offline:
            try:
                key = seal.tlock_decrypt(kt)
            except Exception as e:  # noqa: BLE001
                warnings.append(f"{tag}: timelock nog niet te openen ({e})")
        if key is None:
            totals["nog_versleuteld"] += 1
            lines.append(f"{tag}: vastgelegd, picks nog versleuteld tot {r['publicatie_utc']}")
            continue
        try:
            payload = json.loads(seal.decrypt(key, ct, r["run_nr"]))
        except Exception:  # noqa: BLE001
            errors.append(f"{tag}: ontsleutelen mislukt (verkeerde sleutel of gewijzigde inhoud)")
            continue
        items = payload["picks"]
        if payload.get("run_nr") != r["run_nr"] or payload.get("week") != r["week"]:
            errors.append(f"{tag}: inhoud hoort bij een andere run")
        if core.merkle_root([core.leaf(p) for p in items]).hex() != r["picks_root"] or len(items) != r["aantal_picks"]:
            errors.append(f"{tag}: picks komen niet overeen met picks_root")
            continue
        totals["picks"] += len(items)
        rows = {x["pick_id"]: x for x in (res or {}).get("picks", [])}
        wk_w, wk_i = 0.0, 0.0
        for p in items:
            late = block_time is not None and _ts(p["aftrap_utc"]) <= block_time
            if late:
                totals["te_laat"] += 1
                warnings.append(f"{tag}: pick {p['nr']} vastgelegd ná de aftrap, telt niet mee")
                continue
            x = rows.get(p["pick_id"])
            if not x:
                continue
            if x["odd"] != p["odd"]:
                errors.append(f"{tag}: pick {p['nr']}: odd in resultaten wijkt af van de vastgelegde odd")
            expect = round(p["inzet_eur"] * (p["odd"] - 1), 2) if x["status"] == "gewonnen" else \
                (-p["inzet_eur"] if x["status"] == "verloren" else 0.0)
            if abs(expect - x["winst_eur"]) > 0.005:
                errors.append(f"{tag}: pick {p['nr']}: winst {x['winst_eur']} klopt niet (verwacht {expect})")
            afgeleid = status_uit_uitslag(p, x.get("uitslag"))
            if afgeleid and x["status"] in ("gewonnen", "verloren") and afgeleid != x["status"]:
                errors.append(f"{tag}: pick {p['nr']}: '{x['status']}' past niet bij uitslag {x.get('uitslag')}")
            if x["status"] in ("gewonnen", "verloren"):
                totals["geteld"] += 1
                wk_i += p["inzet_eur"]
                wk_w += expect
        totals["inzet"] += wk_i
        totals["winst"] += wk_w
        roi = f"{wk_w / wk_i:+.1%}" if wk_i else "n.v.t."
        lines.append(f"{tag}: {len(items)} picks geverifieerd; " +
                     (f"winst € {wk_w:+.2f} op € {wk_i:.0f} ({roi})" if res else "resultaten nog niet gepubliceerd"))

    ws = sorted(weeks)
    for a, b in zip(ws, ws[1:]):
        gap = (datetime.fromisoformat(b) - datetime.fromisoformat(a)).days
        if gap > 7:
            warnings.append(f"geen run tussen {a} en {b}: {gap // 7 - 1} week/weken niet vastgelegd")
    if not offline and runs:
        try:
            count = chain.tx_count(publisher, pub["chain_id"], rpc)
            expected = len(nonces) + len(pub.get("beheer_nonces", []))
            if count != expected:
                errors.append(f"publisher heeft {count} transacties verstuurd, verwacht {expected}: "
                              "er is iets vastgelegd dat niet in dit track record staat")
        except Exception as e:  # noqa: BLE001
            warnings.append(f"aantal transacties van de publisher niet op te vragen ({e})")

    totals["rendement"] = totals["winst"] / totals["inzet"] if totals["inzet"] else None
    return {"ok": not errors, "errors": errors, "warnings": warnings, "lines": lines, "totals": totals,
            "runs": len(runs), "publisher": publisher}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    here = Path(__file__).resolve().parent
    ap.add_argument("pad", nargs="?", default=str(here.parent if (here.parent / "publisher.json").exists()
                                                  else Path("proof/public")))
    ap.add_argument("--offline", action="store_true", help="chain en drand niet raadplegen")
    ap.add_argument("--rpc", default=None, help="eigen RPC-URL voor Base")
    a = ap.parse_args(argv)
    out = verify(Path(a.pad), a.offline, a.rpc)
    print(f"Publisher {out['publisher']}, {out['runs']} runs\n")
    for line in out["lines"]:
        print("  " + line)
    t = out["totals"]
    roi = f"{t['rendement']:+.1%}" if t["rendement"] is not None else "n.v.t."
    print(f"\nTotaal: {t['geteld']} afgerekende picks, inzet € {t['inzet']:.0f}, winst € {t['winst']:+.2f} ({roi}); "
          f"{t['nog_versleuteld']} run(s) nog versleuteld, {t['te_laat']} pick(s) te laat vastgelegd")
    for w in out["warnings"]:
        print("  ⚠️ " + w)
    for e in out["errors"]:
        print("  ❌ " + e)
    print("\nRESULTAAT: " + ("ALLES KLOPT" if out["ok"] else "FOUTEN GEVONDEN"))
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
