# Bet-agent: verifieerbaar track record

Elke vrijdag berekent een statistisch model **precies 10 selecties voor voetbalwedstrijden** (beste odd bij een Nederlandse
vergunninghouder). Deze repo bewijst dat de selecties **vóór de aftrap** zijn vastgelegd, dat **alle** selecties meetellen
(ook de slechte weken), en welke **methodeversie** ze maakte, zonder dat de methode zelf openbaar is.

## Controleer het zelf: [mdrx92.github.io/bet-agent-proof](https://mdrx92.github.io/bet-agent-proof/)

Op die pagina controleert je eigen browser alles hieronder: of de selecties vóór de wedstrijden zijn verzegeld, of er
niets is veranderd en of alle weken meetellen. Daarbij een tabel per week met alle selecties, gewonnen en verloren.
Geen technische kennis nodig.

## Publisher-adres

Alle vastleggingen komen van dit ene adres op **Base** (chain-id 8453):

**`0x60627fDD6a796B5ab93158c0c83eA182756962Df`**
([bekijk op Basescan](https://basescan.org/address/0x60627fDD6a796B5ab93158c0c83eA182756962Df))

Het adres is aangekondigd op 6 december 2026, vóór de eerste vastlegging (vrijdag 11 december 2026). Het wordt
nergens anders voor gebruikt: elke uitgaande transactie is een vastlegging van een run. Het adres staat ook in
`publisher.json`, en de verifier controleert dat elke vastlegging door dit adres is verstuurd.

## Hoe het werkt

1. **Vastleggen (vrijdag, vóór de eerste aftrap).** De 10 selecties worden versleuteld (`runs/<nr>_<week>/picks.enc`).
   Een hash van het manifest gaat in een transactie op **Base**, verstuurd door het publisher-adres in
   `publisher.json`. Elke run bevat de hash van de vorige run, dus er kan geen week tussenuit of achteraf bij.
2. **Automatisch openbaar na 1 week.** De sleutel staat in `key.tlock`, versleuteld met
   [drand timelock](https://drand.love/docs/timelock-encryption/). Na het `publicatie_utc`-tijdstip kan iedereen
   hem openen met de openbare drand-handtekening. De maker kan een slechte week dus niet achterhouden.
3. **Resultaten.** Zodra alle wedstrijden van een week gespeeld en afgerekend zijn (meestal de vrijdag erna), staat in
   `results/<week>.json` de sleutel, per selectie de uitslag en de winst bij **een fictief bedrag van € 10 per selectie**. `track_record.json` telt alles op. De uitslagen kun je zelf naslaan bij elke openbare bron.

## Zelf controleren

```bash
cd verifier
pip install cryptography eth-abi eth-utils
npm ci --prefix js          # timelock (tlock-js 0.9.0)
python verify.py ..         # of: python verify.py .. --rpc <eigen Base-RPC>
```

De verifier controleert de hashketen, de transacties op Base (afzender, inhoud, tijdstip), dat het publisher-adres
niets anders heeft verstuurd, dat elke selectie ná het vastleggen begon, of de winst per selectie klopt en of
gewonnen/verloren past bij de uitslag.

## Wat dit wel en niet bewijst

- ✅ De selecties bestonden in deze vorm vóór de wedstrijd en zijn achteraf niet aangepast.
- ✅ Er zijn geen weken of selecties weggelaten, en de publisher heeft geen extra versies vastgelegd.
- ✅ Wanneer de methode veranderde (een nieuwe `methode_hash` in `publisher.json`).
- ❌ Hoe de methode werkt (bewust privé), en dat er geen tweede, ongepubliceerde agent met een ander adres draait.
- ❌ Dat de genoemde odd op dat moment bij de bookmaker beschikbaar was. Die odd staat wel vóór de aftrap vast.

Geen advies en geen voorspelling: dit is een papieren track record; resultaten uit het verleden zeggen niets over de toekomst. Wedden brengt risico's mee; speel bewust (18+).
