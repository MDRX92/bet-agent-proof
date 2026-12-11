// Timelock (drand quicknet) via tlock-js.
//   node tlock.mjs encrypt <round>   stdin = data (hex)  -> stdout = age-armored ciphertext
//   node tlock.mjs decrypt           stdin = ciphertext  -> stdout = data (hex); faalt vóór de ronde
//   node tlock.mjs round <unix_sec>  -> stdout = eerste ronde op of na dat tijdstip
// Versleutelen gebeurt offline met de vaste quicknet-gegevens uit tlock-js; ontsleutelen haalt de
// handtekening van de ronde op bij drand (api.drand.sh), en kan pas als die ronde geweest is.
import { timelockEncrypt, timelockDecrypt, mainnetClient, defaultChainInfo, roundAt, Buffer } from "tlock-js";

const offlineClient = {
  options: {},
  chain: () => ({ baseUrl: "", info: async () => defaultChainInfo }),
  latest: async () => { throw new Error("offline"); },
  get: async () => { throw new Error("offline"); },
};

async function stdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8").trim();
}

const [cmd, arg] = process.argv.slice(2);
if (cmd === "encrypt") {
  const data = Buffer.from(await stdin(), "hex");
  process.stdout.write(await timelockEncrypt(Number(arg), data, offlineClient));
} else if (cmd === "decrypt") {
  const out = await timelockDecrypt(await stdin(), mainnetClient());
  process.stdout.write(Buffer.from(out).toString("hex"));
} else if (cmd === "round") {
  // roundAt(ms, info) geeft de ronde die op dat moment loopt; +1 zodat de ronde niet vóór het tijdstip valt
  process.stdout.write(String(roundAt(Number(arg) * 1000, defaultChainInfo) + 1));
} else if (cmd === "selftest") {
  // versleutel naar een ronde van 1 minuut geleden en ontsleutel meteen via drand (heeft internet nodig)
  const round = roundAt(Date.now() - 60000, defaultChainInfo);
  const ct = await timelockEncrypt(round, Buffer.from("bet-agent selftest"), offlineClient);
  const out = Buffer.from(await timelockDecrypt(ct, mainnetClient())).toString("utf8");
  if (out !== "bet-agent selftest") { console.error("selftest mislukt"); process.exit(1); }
  process.stdout.write("tlock selftest OK (ronde " + round + ")");
} else if (cmd === "chain") {
  process.stdout.write(JSON.stringify(defaultChainInfo));
} else {
  console.error("gebruik: tlock.mjs encrypt <ronde> | decrypt | round <unix_sec> | chain");
  process.exit(2);
}
