// Controle van het track record, in de browser van de bezoeker.
// Doet hetzelfde als verifier/verify.py (format 1): bestanden ophalen, hashes narekenen, de transacties op Base
// opvragen, de picks ontsleutelen met de gepubliceerde sleutel en de Merkle-root en winst controleren.
// Geen afhankelijkheden: alleen fetch en WebCrypto (ook bruikbaar in Node 20+).

// ---------------------------------------------------------------- JSON met exacte getallen
// Python schrijft 10.0 als "10.0"; JavaScript zou daar "10" van maken en dan klopt de hash niet. Daarom bewaren
// we elk getal precies zoals het in het bestand staat.
export class Num {
  constructor(raw) { this.raw = raw; }
  valueOf() { return Number(this.raw); }
  toString() { return this.raw; }
  toJSON() { return Number(this.raw); }
}

export function parseRaw(text) {
  let i = 0;
  const ws = () => { while (i < text.length && " \t\n\r".includes(text[i])) i++; };
  const value = () => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++; const o = {}; ws();
      if (text[i] === "}") { i++; return o; }
      for (;;) {
        ws(); const k = str(); ws(); if (text[i++] !== ":") throw new Error("JSON: ':' verwacht");
        o[k] = value(); ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i++] === "}") return o;
        throw new Error("JSON: ',' of '}' verwacht");
      }
    }
    if (c === "[") {
      i++; const a = []; ws();
      if (text[i] === "]") { i++; return a; }
      for (;;) {
        a.push(value()); ws();
        if (text[i] === ",") { i++; continue; }
        if (text[i++] === "]") return a;
        throw new Error("JSON: ',' of ']' verwacht");
      }
    }
    if (c === '"') return str();
    if (text.startsWith("true", i)) { i += 4; return true; }
    if (text.startsWith("false", i)) { i += 5; return false; }
    if (text.startsWith("null", i)) { i += 4; return null; }
    const m = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i, i + 64));
    if (!m) throw new Error("JSON: onverwacht teken op positie " + i);
    i += m[0].length;
    return new Num(m[0]);
  };
  const str = () => {
    const start = i; i++;
    while (text[i] !== '"') { if (text[i] === "\\") i++; i++; }
    i++;
    return JSON.parse(text.slice(start, i));
  };
  const v = value(); ws();
  if (i !== text.length) throw new Error("JSON: tekst na het einde");
  return v;
}

// canoniek = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
export function canon(v) {
  if (v === null) return "null";
  if (v instanceof Num) return v.raw;
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") {
    if (!Number.isInteger(v)) throw new Error("canon: kale komma-getallen niet toegestaan, gebruik Num");
    return String(v);
  }
  if (typeof v === "string") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  const keys = Object.keys(v).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(v[k])).join(",") + "}";
}

// ---------------------------------------------------------------- bytes en hashes
const enc = new TextEncoder();
export const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
export const unhex = (h) => new Uint8Array(h.replace(/^0x/, "").match(/../g).map((x) => parseInt(x, 16)));
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
export const sha = async (bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));

export async function leaf(pick) {
  const body = {}; for (const k of Object.keys(pick)) if (k !== "salt") body[k] = pick[k];
  return sha(cat(new Uint8Array([0]), unhex(pick.salt), enc.encode(canon(body))));
}

export async function merkleRoot(leaves) {
  if (!leaves.length) return sha(enc.encode("\x02leeg"));
  let level = leaves;
  while (level.length > 1) {
    const nxt = [];
    for (let i = 0; i + 1 < level.length; i += 2) nxt.push(await sha(cat(new Uint8Array([1]), level[i], level[i + 1])));
    if (level.length % 2) nxt.push(level[level.length - 1]);
    level = nxt;
  }
  return level[0];
}

export async function runHash(manifest) {
  const core = {}; for (const k of Object.keys(manifest)) if (k !== "anchor") core[k] = manifest[k];
  return sha(enc.encode(canon(core)));
}

export const anchorKey = (agent, runNr) => sha(enc.encode(`${agent}|run|${runNr}`));
const MAGIC = enc.encode("BETPROOF1");

export async function decrypt(keyHex, blobHex, runNr) {
  const b = unhex(blobHex.trim());
  const key = await crypto.subtle.importKey("raw", unhex(keyHex), "AES-GCM", false, ["decrypt"]);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b.slice(0, 12), additionalData: enc.encode(`bet-agent-proof|v1|run|${runNr}`) },
    key, b.slice(12));
  return new TextDecoder().decode(pt);
}

// ---------------------------------------------------------------- blockchain (Base)
// Meerdere openbare toegangspunten; de eerste die antwoordt telt. Geen ervan is van de maker.
export const RPCS = {
  8453: ["https://mainnet.base.org", "https://base-rpc.publicnode.com",
         "https://1rpc.io/base"],
};
export const EXPLORER = { 8453: "https://basescan.org" };

export function makeRpc(chainId, fetchFn = fetch) {
  const urls = RPCS[chainId] || [];
  // Een leeg antwoord (null) kan ook een haperend toegangspunt zijn: dan vragen we het de volgende.
  // Pas als geen enkel toegangspunt iets vindt, is het antwoord echt "niet gevonden" (null).
  return async function call(method, params) {
    let last, answered = false;
    for (const url of urls) {
      try {
        const r = await fetchFn(url, {
          method: "POST", headers: { "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
        });
        const j = await r.json();
        if (j.error) throw new Error(j.error.message || "RPC-fout");
        answered = true;
        if (j.result !== null && j.result !== undefined) return j.result;
      } catch (e) { last = e; }
    }
    if (answered) return null;
    throw last || new Error("geen RPC beschikbaar");
  };
}

// Vingerafdruk (run-hash) van een aangepaste lijst selecties, met verder hetzelfde manifest. Voor de knoei-demo:
// alleen de echte lijst geeft de vingerafdruk die op de blockchain staat.
export async function vingerafdrukVan(manifest, picks) {
  const genummerd = picks.map((p, i) => ({ ...p, nr: new Num(String(i + 1)) }));
  const root = hex(await merkleRoot(await Promise.all(genummerd.map(leaf))));
  return hex(await runHash({ ...manifest, picks_root: root, aantal_picks: new Num(String(genummerd.length)) }));
}

// Een getal zoals Python het schrijft (3.4, 2.0), zodat een teruggezette odd weer exact klopt.
export const pyGetal = (n) => new Num(Number.isInteger(n) ? n.toFixed(1) : String(n));

// ---------------------------------------------------------------- de controle
const ts = (iso) => Date.parse(iso);

/**
 * Controleer alles onder `base` (een URL die eindigt op "/").
 * Geeft {publisher, chainId, runs:[...], totaal, chain:{ok, ...}} terug; elke run heeft een lijst checks
 * met {id, ok: true|false|null, tekst}. ok=null betekent: niet te controleren (bijv. blockchain onbereikbaar).
 */
export async function controleer(base, { fetchFn = fetch, rpc = null, now = Date.now() } = {}) {
  const get = async (p) => {
    const r = await fetchFn(base + p, { cache: "no-store" });
    if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`);
    return r.text();
  };
  const pub = parseRaw(await get("publisher.json"));
  const index = parseRaw(await get("index.json"));
  const chainId = Number(pub.chain_id);
  const call = rpc || makeRpc(chainId, fetchFn);
  const methods = Object.fromEntries((pub.methodes || []).map((m) => [Number(m.versie), m.hash]));
  const out = { publisher: pub.publisher, chainId, explorer: EXPLORER[chainId], runs: [], methodes: pub.methodes,
                totaal: { picks: 0, gewonnen: 0, verloren: 0, inzet: 0, winst: 0 }, chain: { ok: null } };
  let prevHash = null, chainReachable = true;
  const nonces = [];

  for (const [i, entry] of [...index.runs].sort((a, b) => Number(a.run_nr) - Number(b.run_nr)).entries()) {
    const run = { run_nr: Number(entry.run_nr), week: entry.week, checks: [], picks: null, results: null };
    const add = (id, ok, tekst) => run.checks.push({ id, ok, tekst });
    out.runs.push(run);
    let man, ctText, ktText;
    try {
      [man, ctText, ktText] = await Promise.all([
        get(`${entry.map}/manifest.json`).then(parseRaw), get(`${entry.map}/picks.enc`), get(`${entry.map}/key.tlock`)]);
    } catch (e) { add("bestanden", false, `Bestanden ontbreken: ${e.message}`); continue; }
    run.manifest = man;
    run.publicatie_utc = man.publicatie_utc;
    run.eerste_aftrap_utc = man.eerste_aftrap_utc;
    run.methode_versie = Number(man.methode_versie);
    run.tx = man.anchor?.tx;
    run.link = man.anchor?.link;

    // 1. volgorde en keten
    const rh = hex(await runHash(man));
    const ketenOk = Number(man.run_nr) === i + 1 && (man.vorige_run_hash ?? null) === prevHash;
    add("keten", ketenOk, ketenOk
      ? (i === 0 ? "Eerste week in de reeks" : `Sluit aan op de week van ${new Date(out.runs[i - 1].week + "T12:00:00Z").toLocaleDateString("nl-NL", { day: "numeric", month: "long" })}: er zit niets tussen`)
      : "De reeks klopt niet: er is een week weggelaten, dubbel of achteraf aangepast");
    prevHash = rh;
    run.vingerafdruk = rh;
    if (methods[Number(man.methode_versie)] !== man.methode_hash) add("methode", false, "Onbekende methodeversie");

    // 2. bestanden horen bij het manifest
    const ctOk = hex(await sha(enc.encode(ctText.trim()))) === man.ciphertext_sha256 &&
                 hex(await sha(enc.encode(ktText))) === man.key_tlock_sha256;
    add("bestanden", ctOk, ctOk ? "Verzegelde bestanden zijn compleet en onveranderd"
                                : "Verzegelde bestanden wijken af van wat is vastgelegd");

    // 3. blockchain
    let blockTime = null;
    if (chainReachable && man.anchor?.backend === "calldata") {
      try {
        const tx = await call("eth_getTransactionByHash", [man.anchor.tx]);
        const rc = tx && await call("eth_getTransactionReceipt", [man.anchor.tx]);
        const want = "0x" + hex(cat(MAGIC, await anchorKey(pub.agent, Number(man.run_nr)), unhex(rh)));
        const okTx = tx && tx.blockNumber && rc && parseInt(rc.status, 16) === 1 &&
          tx.from.toLowerCase() === pub.publisher.toLowerCase() &&
          (tx.to || "").toLowerCase() === pub.publisher.toLowerCase() &&
          tx.input.toLowerCase() === want.toLowerCase() &&
          parseInt(tx.nonce, 16) === Number(man.anchor.nonce);
        if (okTx) {
          const blk = await call("eth_getBlockByNumber", [tx.blockNumber, false]);
          blockTime = parseInt(blk.timestamp, 16) * 1000;
          nonces.push(Number(man.anchor.nonce));
        }
        run.blockTime = blockTime;
        add("chain", !!okTx, okTx ? "Zegel gevonden op de blockchain (Base), verstuurd door het vaste adres"
                                 : "Zegel niet gevonden of klopt niet met de bestanden");
      } catch (e) {
        chainReachable = false;
        out.chain.fout = e.message;
      }
    }
    if (!chainReachable) {
      add("chain", null, "De blockchain was vanuit je browser niet bereikbaar. Bekijk het zegel zelf via de link");
    }
    const tijd = blockTime ?? ts(man.anchor?.blok_tijd ? new Date(Number(man.anchor.blok_tijd) * 1000).toISOString()
                                                      : man.aangemaakt_utc);
    run.vastgelegd = tijd;

    // 4. picks, zodra de sleutel openbaar is
    let res = null;
    if (entry.resultaten) {
      try { res = parseRaw(await get(`results/${entry.week}.json`)); } catch { res = null; }
    }
    if (!res?.sleutel_hex) {
      run.verzegeld = true;
      const eerste = man.eerste_aftrap_utc ? ts(man.eerste_aftrap_utc) : null;
      if (eerste) add("op_tijd", eerste > tijd, `Vastgelegd ${uren(eerste - tijd)} vóór de eerste wedstrijd`);
      continue;
    }
    let payload;
    try { payload = parseRaw(await decrypt(res.sleutel_hex, ctText, Number(man.run_nr))); }
    catch { add("ongewijzigd", false, "Ontsleutelen mislukt: de sleutel of de inhoud klopt niet"); continue; }
    const items = payload.picks;
    const root = hex(await merkleRoot(await Promise.all(items.map(leaf))));
    const rootOk = root === man.picks_root && items.length === Number(man.aantal_picks) &&
                   Number(payload.run_nr) === Number(man.run_nr) && payload.week === man.week;
    add("ongewijzigd", rootOk, rootOk ? `Alle ${items.length} selecties zijn precies zoals vastgelegd`
                                      : "De selecties wijken af van wat is vastgelegd");
    if (!rootOk) continue;
    run.raw = items;                                 // voor de knoei-demo op de pagina

    const eerste = Math.min(...items.map((p) => ts(p.aftrap_utc)));
    const teLaat = items.filter((p) => ts(p.aftrap_utc) <= tijd);
    add("op_tijd", teLaat.length === 0, teLaat.length === 0
      ? `Vastgelegd ${uren(eerste - tijd)} vóór de eerste wedstrijd`
      : `${teLaat.length} selectie(s) vastgelegd ná de aftrap: die tellen niet mee`);

    const rows = Object.fromEntries(res.picks.map((x) => [x.pick_id, x]));
    let winstOk = true, uitslagStrijdig = 0, w = { picks: 0, gewonnen: 0, verloren: 0, inzet: 0, winst: 0 };
    run.picks = items.map((p) => {
      const x = rows[p.pick_id] || {};
      const odd = Number(p.odd), inzet = Number(p.inzet_eur);
      const verwacht = x.status === "gewonnen" ? Math.round(inzet * (odd - 1) * 100) / 100
        : x.status === "verloren" ? -inzet : 0;
      if (x.odd !== undefined && Number(x.odd) !== odd) winstOk = false;
      const afgeleid = statusUitUitslag(p, x.uitslag);
      const strijdig = afgeleid !== null && (x.status === "gewonnen" || x.status === "verloren") && afgeleid !== x.status;
      if (strijdig) uitslagStrijdig++;
      if (x.winst_eur !== undefined && Math.abs(Number(x.winst_eur) - verwacht) > 0.005) winstOk = false;
      const telt = ts(p.aftrap_utc) > tijd && (x.status === "gewonnen" || x.status === "verloren");
      if (telt) {
        w.picks++; w.inzet += inzet; w.winst += verwacht;
        if (x.status === "gewonnen") w.gewonnen++; else w.verloren++;
      }
      return { nr: Number(p.nr), competitie: p.competitie, competitie_naam: x.competitie_naam || p.competitie,
               thuis: p.thuis, uit: p.uit, aftrap_utc: p.aftrap_utc, markt: p.markt, selectie: p.selectie,
               lijn: p.lijn === null ? null : Number(p.lijn), odd, bookmaker: p.bookmaker, inzet,
               status: x.status || "onbekend", uitslag: x.uitslag ?? null, winst: verwacht, telt, strijdig };
    });
    add("uitslag", uitslagStrijdig === 0, uitslagStrijdig === 0
      ? "Gewonnen/verloren past bij de uitslag van elke wedstrijd"
      : `Bij ${uitslagStrijdig} selectie(s) past gewonnen/verloren niet bij de uitslag`);
    add("winst", winstOk, winstOk ? "Het resultaat per selectie klopt met de odd" : "Winst of odd in de resultaten klopt niet");
    run.results = w;
    for (const k of Object.keys(w)) out.totaal[k] += w[k];
  }

  // 5. heeft het adres iets anders verstuurd?
  if (chainReachable && out.runs.length) {
    try {
      const n = parseInt(await call("eth_getTransactionCount", [pub.publisher, "latest"]), 16);
      const verwacht = nonces.length + (pub.beheer_nonces || []).length;
      out.chain = { ok: n === verwacht, aantal: n, verwacht };
    } catch (e) { chainReachable = false; out.chain = { ok: null, fout: e.message }; }
  }
  out.chain.bereikbaar = chainReachable;

  // gaten tussen weken
  out.gaten = [];
  for (let i = 1; i < out.runs.length; i++) {
    const d = (Date.parse(out.runs[i].week) - Date.parse(out.runs[i - 1].week)) / 864e5;
    if (d > 7) out.gaten.push({ van: out.runs[i - 1].week, tot: out.runs[i].week, weken: Math.floor(d / 7) - 1 });
  }
  out.ok = out.runs.every((r) => r.checks.every((c) => c.ok !== false)) && out.chain.ok !== false;
  return out;
}

// Gewonnen of verloren, afgeleid uit de uitslag ("2-1") en de pick. null = niet af te leiden.
export function statusUitUitslag(p, uitslag) {
  const m = /^\s*(\d+)\s*-\s*(\d+)\s*$/.exec(uitslag || "");
  if (!m) return null;
  const [h, a] = [Number(m[1]), Number(m[2])];
  const sel = String(p.selectie).toLowerCase();
  let won = null;
  if (p.markt === "h2h") won = sel === "home" ? h > a : sel === "away" ? a > h : sel === "draw" ? h === a : null;
  else if (p.markt === "totals" && p.lijn !== null && p.lijn !== undefined) {
    const lijn = Number(p.lijn);
    if (h + a === lijn) return null;                        // push: geen gewonnen of verloren
    won = sel === "over" ? h + a > lijn : sel === "under" ? h + a < lijn : null;
  }
  return won === null ? null : won ? "gewonnen" : "verloren";
}

function uren(ms) {
  const h = ms / 36e5;
  if (h < 0) return "0 uur";
  if (h < 48) return `${Math.round(h)} uur`;
  return `${Math.round(h / 24)} dagen`;
}
