// Loads the published track record for the dashboard: index.json, the manifests and results/<week>.json.
// No blockchain calls and no decryption here, so the dashboard stays fast; verify.html does the full check
// on exactly the same files, and the dashboard links to it.

export const LEAGUES = { CL: "Champions League", EL: "Europa League", ECL: "Conference League", E0: "Premier League",
  SP1: "La Liga", I1: "Serie A", D1: "Bundesliga", F1: "Ligue 1", N1: "Eredivisie", I2: "Serie B",
  AUT: "Austrian Bundesliga", SWZ: "Swiss Super League", SC0: "Scottish Premiership", E2: "League One", E3: "League Two" };

export function selectionType(p) {
  const s = String(p.selectie).toLowerCase();
  if (p.markt === "h2h") return s === "home" ? "Home win" : s === "away" ? "Away win" : "Draw";
  if (p.markt === "totals") return s === "over" ? "Over" : "Under";
  return String(p.markt);
}

export function selectionText(p) {
  const s = String(p.selectie).toLowerCase();
  if (p.markt === "h2h") return s === "home" ? `${p.thuis} to win` : s === "away" ? `${p.uit} to win` : "Draw";
  if (p.markt === "totals") return `${s === "over" ? "Over" : "Under"} ${Number(p.lijn).toLocaleString("en-GB")} goals`;
  return `${p.markt}: ${p.selectie}`;
}

export function oddsBand(o) {
  return o < 2 ? "under 2.00" : o < 3 ? "2.00–2.99" : "3.00–5.00";
}

/** Everything the dashboard needs, in chronological order. */
export async function loadHistory(base = "./", fetchFn = fetch) {
  const get = async (p) => {
    const r = await fetchFn(base + p, { cache: "no-store" });
    if (!r.ok) throw new Error(`${p}: HTTP ${r.status}`);
    return r.json();
  };
  const [pub, index] = await Promise.all([get("publisher.json"), get("index.json")]);
  const runs = [...index.runs].sort((a, b) => a.run_nr - b.run_nr);
  const weeks = await Promise.all(runs.map(async (e) => {
    const [man, res] = await Promise.all([
      get(`${e.map}/manifest.json`),
      e.resultaten ? get(`results/${e.week}.json`).catch(() => null) : null]);
    const sealedAt = man.anchor?.blok_tijd ? man.anchor.blok_tijd * 1000 : Date.parse(man.aangemaakt_utc);
    const picks = (res?.picks || []).map((p) => ({
      ...p, week: e.week, run_nr: e.run_nr, kickoff: Date.parse(p.aftrap_utc),
      league: LEAGUES[p.competitie] || p.competitie_naam || p.competitie,
      type: selectionType(p), text: selectionText(p), band: oddsBand(p.odd),
      settled: p.status === "gewonnen" || p.status === "verloren",
      won: p.status === "gewonnen",
    }));
    return { run_nr: e.run_nr, week: e.week, sealed: !res, sealedAt, opensAt: Date.parse(man.publicatie_utc),
             firstKickoff: man.eerste_aftrap_utc ? Date.parse(man.eerste_aftrap_utc) : null,
             link: man.anchor?.link, count: man.aantal_picks, methodVersion: man.methode_versie, picks };
  }));
  return { publisher: pub.publisher, methods: pub.methodes || [], weeks };
}

/** Totals for any list of selections (only settled ones count). */
export function summarize(picks) {
  const s = picks.filter((p) => p.settled);
  const won = s.filter((p) => p.won).length;
  const stake = s.reduce((a, p) => a + p.inzet_eur, 0);
  const result = Math.round(s.reduce((a, p) => a + p.winst_eur, 0) * 100) / 100;
  const breakEven = s.reduce((a, p) => a + 1 / p.odd, 0);   // wins needed at these odds for a result of 0
  // Closing line: only selections with a known closing price count here.
  const c = s.filter((p) => p.clv_eerlijk !== null && p.clv_eerlijk !== undefined);
  const expWins = c.reduce((a, p) => a + (1 + p.clv_eerlijk) / p.odd, 0);   // wins the fair closing price expected
  return { n: s.length, won, lost: s.length - won, stake, result, ret: stake ? result / stake : null,
           hitRate: s.length ? won / s.length : null, breakEven,
           nClv: c.length, clv: c.length ? c.reduce((a, p) => a + p.clv_eerlijk, 0) / c.length : null,
           expWins: c.length ? expWins : null, wonClv: c.filter((p) => p.won).length };
}

/**
 * Cumulative result per settled selection in kick-off order, with the range chance alone would give.
 * "Chance alone" = every selection wins exactly as often as its odds imply (break-even, no edge).
 * Then the result per selection has mean 0 and variance stake² × (odds − 1); the band is ± 2 standard deviations.
 */
export function cumulative(picks) {
  const s = picks.filter((p) => p.settled).sort((a, b) => a.kickoff - b.kickoff || a.nr - b.nr);
  let cum = 0, varSum = 0, peak = 0, maxDd = 0;
  const pts = [{ i: 0, cum: 0, band: 0, p: null }];
  s.forEach((p, k) => {
    cum = Math.round((cum + p.winst_eur) * 100) / 100;
    varSum += p.inzet_eur ** 2 * (p.odd - 1);
    peak = Math.max(peak, cum);
    maxDd = Math.max(maxDd, peak - cum);
    pts.push({ i: k + 1, cum, band: 2 * Math.sqrt(varSum), p });
  });
  let streak = 0, kind = null;
  for (let k = s.length - 1; k >= 0; k--) {
    if (kind === null) kind = s[k].won;
    if (s[k].won !== kind) break;
    streak++;
  }
  return { pts, maxDrawdown: Math.round(maxDd * 100) / 100, streak: s.length ? { n: streak, won: kind } : null };
}

/**
 * Per week, the way someone who stakes all 10 selections on Friday experiences it: the balance at the end of
 * each settled week. The largest drop is measured from a week-end high to a later week-end low (starting at €0).
 */
export function weekly(weeks) {
  let cum = 0, peak = 0, maxDd = 0, worst = null;
  for (const w of weeks.filter((w) => !w.sealed)) {
    const s = summarize(w.picks);
    if (!s.n) continue;
    cum = Math.round((cum + s.result) * 100) / 100;
    peak = Math.max(peak, cum);
    maxDd = Math.max(maxDd, peak - cum);
    if (!worst || s.result < worst.result) worst = { week: w.week, result: s.result };
  }
  return { maxDrawdown: Math.round(maxDd * 100) / 100, worst };
}

