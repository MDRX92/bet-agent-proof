# Bet agent: verifiable track record

Every Friday a statistical model produces **exactly 10 selections for football matches** (best odds at a
Dutch-licensed bookmaker). This repository proves that the selections were recorded **before kick-off**, that
**all** selections count (including the bad weeks), and which **method version** produced them, without making
the method itself public.

## Website: [mdrx92.github.io/bet-agent-proof](https://mdrx92.github.io/bet-agent-proof/)

- **[Dashboard](https://mdrx92.github.io/bet-agent-proof/)**: the full history, trends and every selection, with filters and a CSV download.
- **[Verify](https://mdrx92.github.io/bet-agent-proof/verify.html)**: your own browser checks everything below: whether the
  selections were sealed before the matches, whether anything was changed and whether every week counts. No
  technical knowledge needed.
- **[Method](https://mdrx92.github.io/bet-agent-proof/method.html)**: how the selections are made, conceptually.

## Publisher address

All seals come from this single address on **Base** (chain id 8453):

**`0x60627fDD6a796B5ab93158c0c83eA182756962Df`**
([view on Basescan](https://basescan.org/address/0x60627fDD6a796B5ab93158c0c83eA182756962Df))

The address was announced on 6 December 2026, before the first seal (Friday 11 December 2026). It is not used for
anything else: every outgoing transaction is the seal of one run. The address is also in `publisher.json`, and the
verifier checks that every seal was sent from it.

## How it works

1. **Sealing (Friday, before the first kick-off).** The 10 selections are encrypted (`runs/<nr>_<week>/picks.enc`).
   A hash of the manifest goes into a transaction on **Base**, sent from the publisher address in
   `publisher.json`. Each run contains the hash of the previous run, so no week can be left out or added later.
2. **Public automatically after 1 week.** The key is in `key.tlock`, encrypted with
   [drand timelock](https://drand.love/docs/timelock-encryption/). After the `publicatie_utc` time anyone can open
   it with the public drand signature. The publisher therefore cannot hold back a bad week.
3. **Results.** Once all matches of a week have been played and settled (usually the following Friday),
   `results/<week>.json` contains the key and, per selection, the score and the result for **a notional €10 per
   selection**. `track_record.json` adds everything up. You can look up the scores at any public source.

## Verify locally

```bash
cd verifier
pip install cryptography eth-abi eth-utils
npm ci --prefix js          # timelock (tlock-js 0.9.0)
python verify.py ..         # or: python verify.py .. --rpc <your own Base RPC>
```

The verifier checks the hash chain, the transactions on Base (sender, content, time), that the publisher address
sent nothing else, that every selection started after it was sealed, whether the result per selection is correct
and whether won/lost matches the final score.

## What this does and does not prove

- ✅ The selections existed in this form before the match and were not changed afterwards.
- ✅ No weeks or selections were left out, and the publisher did not seal any extra versions.
- ✅ When the method changed (a new `methode_hash` in `publisher.json`).
- ❌ How the method works (deliberately private), and that there is no second, unpublished agent on another address.
- ❌ That the stated odds were available at the bookmaker at that moment. Those odds are, however, fixed before kick-off.

Not advice and not a prediction: this is a paper track record; past results say nothing about the future.
Betting involves risk; 18+ only. Gamble responsibly.
