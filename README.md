<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
[![Codacy Badge](https://app.codacy.com/project/badge/Grade/43a0995859d24aaf96f0397be4069dc4)](https://app.codacy.com/gh/Mr-cool08/JK-utbildnings-intyg/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_grade)
[![Codacy Badge](https://app.codacy.com/project/badge/Coverage/43a0995859d24aaf96f0397be4069dc4)](https://app.codacy.com/gh/Mr-cool08/JK-utbildnings-intyg/dashboard?utm_source=gh&utm_medium=referral&utm_content=&utm_campaign=Badge_coverage)
![Uptime Robot ratio (30 days)](https://img.shields.io/uptimerobot/ratio/m802374649-19fecede0f8e395e27276d11?label=Utbildningsintyg.se%20uptime)
![Website](https://img.shields.io/website?url=https%3A%2F%2Futbildningsintyg.se&label=utbildningsintyg.se)
![GitHub top language](https://img.shields.io/github/languages/top/Mr-cool08/JK-utbildnings-intyg)

# Utbildningsintyg.se

Utbildningsintyg.se är en Flask-baserad tjänst för att hantera utbildningsintyg som PDF för både standardkonton och företagskonton.

## Aktuella huvudfunktioner

- Publika sidor för startsida, ansökan, pris och organisationssökning.
- Ansökningsflöden för både `standardkonto` och `företagskonto`.
- Adminpanel för ansökningar, konton, intyg, företagskopplingar, fakturering och avancerad tabelladministration.
- Användardashboard där användare kan se, dela och ladda upp intyg samt hantera kopplingar till företagskonton.
- Företagskonton med egen inloggning, kopplingsförfrågningar och delning av användares PDF:er.
- PDF-uppladdningsskanning med Quicksand, säkerhetsloggning och Docker-baserad drift.

## Snabbstart lokalt

1. Skapa en virtuell miljö med Python 3.11 eller senare (Pillow 13 kräver minst 3.11).

```bash
python -m venv .venv
```

2. Aktivera miljön:

```powershell
.\.venv\Scripts\Activate.ps1
```

```bash
source .venv/bin/activate
```

3. Installera beroenden:

```bash
pip install -r requirements.txt
```

4. Skriv följande i en lokal `.env`. Det räcker för debugläget.

```env
DEV_MODE=true
```

5. Kör `python app.py` och öppna [localhost:8000](http://localhost:8000). Om du har kopierat `.example.env` används i stället [localhost:8080](http://localhost:8080) eftersom `PORT=8080`.

### Debugläge

Öppna **Debugläge → Testkonton** på inloggningssidan. Panelen har länkar för privatpersoner, företag och administratörer. Börja gärna med Nora Ek för att se giltiga och utgångna intyg. Alla konton och exempel finns i [utvecklingsguiden](docs/UTVECKLING.md#testkonton).

Varje ny debugdatabas får ett eget startlösenord som visas i panelen. Lösenordet gäller för alla aktiva testkonton i databasen och ändras inte vid omstart. Äldre debugdatabaser behåller sina inloggningsuppgifter utan att panelen visar ett nytt lösenord.

- `DEV_MODE=true` skapar en egen lokal SQLite-databas, sparar normalt utgående mejl lokalt och använder alltid loggnivån `DEBUG`. Ändringar finns kvar efter omstart.
- `EMAILS_ADMIN_ONLY=true` skickar via SMTP enbart till adresserna i `ADMIN_EMAIL`, även i debugläge. Övriga mejl stoppas helt. `DISABLE_EMAILS=true` stoppar även adminmejl. Se [e-post och loggar](docs/UTVECKLING.md#e-post-och-loggar).
- `DEV_MODE=false` är standard. Då används den ordinarie databasen och `LOG_LEVEL` styr loggningen (standard `INFO`). Du kan sätta `LOG_LEVEL=DEBUG` utan att aktivera testmiljön.
- Använd endast debugläget i en avskild testmiljö. Använd aldrig riktiga personuppgifter där.

## Docker

För lokal utveckling med `DEV_MODE=true` i `.env`, kör följande och öppna [localhost](http://localhost).

```bash
docker compose -f docker-compose.debug.yml up --build
```

Debugmiljön har en egen datavolym och ett eget nät. [Utvecklingsguiden](docs/UTVECKLING.md#docker-utveckling) beskriver hur du även startar VS Code.

I produktion konfigurerar du `.env` enligt [driftguiden](docs/DEPLOYMENT.md), behåller `DEV_MODE=false` och kör `docker compose up --build`.

Publik HTTPS och domänrouting hanteras via **Cloudflare Tunnel** i det [gemensamma infrastrukturprojektet](https://github.com/Mr-cool08/infrastruktur_JK). Appen ansluts till `jk_tunnel_net` med aliaset `utbildningsintyg`. Tunneln når `http://utbildningsintyg:80`. PostgreSQL är endast tillgängligt via det interna nätet `db_net`.

### Backup

`postgres_backup` skapar lokala `.sql.gz`-backuper enligt aktuell Compose-konfiguration.

Tidigare dokumentation för separat molnsynk är legacy och gäller inte längre för nuvarande `docker-compose.yml`.
Om molnsynk behövs måste den sättas upp utanför den här Compose-konfigurationen.

## Kvalitetskontroller

Kör helst tester parallellt:

```bash
pytest -n auto
```

Fallback:

```bash
pytest
```

För båda kommandona behöver du Docker för den tillfälliga PostgreSQL 16-servern
eller en [egen lokal testserver](docs/DEPLOYMENT.md#tester-vid-uppdatering)
angiven i `TEST_ADMIN_POSTGRES_URL`. Med `pytest --collect-only` kan du lista
testerna utan att starta någon container.

Typkontroll:

```bash
mypy app.py functions services
```

Säkerhetsskanning:

```bash
bandit -r . -f json -o bandit.json --exit-zero
```

## Drift och underhåll

Lokal appstart:

```bash
python app.py
```

Vanligt hjälpskript:

```bash
python scripts/manage_compose.py --action <stop|pull|up|cycle|git-pull|pytest|prune-volumes|system-df>
```

## Viktiga dokument

- Dokumentationsindex: [docs/INDEX.md](docs/INDEX.md)
- Utveckling: [docs/UTVECKLING.md](docs/UTVECKLING.md)
- Drift: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)
- Cloudflare: [docs/PUBLIC_DEPLOYMENT_CLOUDFLARE.md](docs/PUBLIC_DEPLOYMENT_CLOUDFLARE.md)
- Adminguide i appen: [admin.md](admin.md)
- Adminpanel för utvecklare: [docs/ADMIN_PANEL.md](docs/ADMIN_PANEL.md)
- Säkerhet: [docs/SECURITY.md](docs/SECURITY.md)
- Testinventering: [tests.md](tests.md)

## Kort systemflöde

1. En användare ansöker om standardkonto eller företagskonto.
2. Admin granskar ansökan och skickar aktiveringslänk.
3. Konto skapas och användaren eller företagskontot loggar in.
4. PDF-intyg laddas upp, visas, delas och kopplas vid behov till företag.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
