<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
# Utveckling

Snabbguide för lokal utveckling mot nuvarande projektstruktur.

## Lokal Python-körning

1. Skapa virtuell miljö:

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

4. Skapa en lokal `.env` med en enda rad.

```env
DEV_MODE=true
```

5. Starta med `python app.py` och öppna [localhost:8000](http://localhost:8000). Om du använder `.example.env` anger `PORT` i stället [localhost:8080](http://localhost:8080). Starta om efter ändringar i miljön. En redan satt miljövariabel har företräde framför `.env`.

## Testkonton

Öppna **Debugläge → Testkonton** för att välja inloggningssida. Varje ny lokal debugdatabas får ett eget startlösenord som visas i panelen. Alla aktiva testkonton i just den databasen delar startlösenordet. Det ändras inte när du startar om appen.

Använd kopieringsknappen bredvid en inloggningsuppgift eller sökvägen till testmejlen. När värdet finns i urklipp visas **Kopierat!**. Om webbläsaren blockerar kopiering kan du kopiera det markerade värdet manuellt.

Om du använder en äldre debugdatabas behåller kontona sina tidigare inloggningsuppgifter. Panelen visar då inget nytt lösenord. Håll testmiljön avskild från internet.

| Inloggning | Namn | Användarnamn eller nummer | Prova |
| --- | --- | --- | --- |
| Privatperson | Nora Ek | `199001010017` | Giltigt, snart utgående och utgånget intyg samt ett intyg utan slutdatum |
| Privatperson | Johan Vik | `198503050026` | Importerat intyg kopplat till Sjövik |
| Privatperson | Maja Holm | `199406190034` | Väntar på Älvstrands svar |
| Privatperson | Elias Florin | `199207120040` | Ta ställning till företagets inbjudan |
| Privatperson | Linn Sjö | `197810100052` | Tomt konto utan företagskoppling |
| Företag | Älvstrand Bygg AB | `5599900015` | Se Noras intyg och hantera Majas förfrågan |
| Företag | Sjövik Montage AB | `5599900023` | Kontrollera att företaget endast ser sina egna kopplingar |
| Administratör | Alva Lind | `debugadmin` | Handlägg ansökningar, utskick, intyg, anteckningar och fakturaunderlag |

Använd `/login` för privatpersoner, `/foretagskonto/login` för företag och `/login_admin` för administratörer. Administratören `vilande` är avstängd. Iris Ny och Tallbacken El AB väntar på aktivering. Noel Asp och Åsby Måleri AB har öppna ansökningar och Utsjö VVS AB har fått avslag. I adminpanelen finns även besöksstatistik, ett tidigare misslyckat utskick och en anteckning om Sjöviks fakturareferens.

Amin Dahl har ett importerat intyg och väntar på ett nytt aktiveringsmejl. Prova att skicka om det från adminpanelen. Debugläget behandlar aktiveringskön efter lyckade formulärinlämningar och sparar normalt mejlet lokalt. Det behövs ingen separat mejlprocess eller nyckelfil. I historiken för påminnelser finns också en avbruten körning att följa upp.

[Se testkonton på dator och mobil](../.github/screenshots/debuglage.md).

### Lagring, omstart och återställning

Använd lokala kataloger utan symboliska länkar för `instance`, `instance/debug` och `instance/debug/post`. Debugdatabasen och dess journalfiler får inte vara länkade till andra filer.

Debugläget väljer alltid `instance/debug/utbildningsintyg.sqlite3`, även om `DATABASE_URL` eller PostgreSQL-inställningar finns i miljön. En separat sessionsnyckel och cookie används. Vid första starten skapas konton och testdata tillsammans i en transaktion. Efterföljande starter återanvänder databasen och bevarar ändringar, även borttagna intyg. Giltighetstiderna utgår från första startdagen.

För att börja om lokalt, stäng av appen och byt namn på **endast** katalogen `instance/debug`. Nästa start skapar en ny testmiljö. Den gamla katalogen innehåller din tidigare testdata och eventuella testmejl. Miljöbyten raderar inga uppgifter i den ordinarie databasen.

### E-post och loggar

Som standard sparar debugläget utgående mejl med länkar och bilagor som `.eml` i `instance/debug/post`. Öppna dem i en e-postklient för att prova exempelvis lösenordsåterställning. Externa analysverktyg i sidmallen är avstängda.

Använd gemenerna `true` och `false` utan extra blanksteg i miljöfilen när du kör Docker Compose direkt. Uppdaterings- och underhållsskripten normaliserar versaler och blanksteg och avbryter vid ogiltiga värden.

Sätt `EMAILS_ADMIN_ONLY=true` i `.env` för att skicka riktiga mejl enbart till adresserna i `ADMIN_EMAIL`, även med `DEV_MODE=true`. Ange flera adresser med komma mellan dem och fyll i SMTP-inställningarna. Även felaviseringar med loggbilagor kan då skickas. Övriga mejl stoppas utan att vidarebefordras eller sparas lokalt. Om adminadresser saknas stoppas alla mejl.

Starta om appen efter ändringen. Med Docker kör du startkommandot nedan igen. Debugappen får då SMTP-inställningar och utgående nätåtkomst när flaggan är på. Sätt `EMAILS_ADMIN_ONLY=false` för att återgå till standardläget. `DISABLE_EMAILS=true` har alltid högst prioritet och stoppar både SMTP och lokala kopior.

| Inställningar | Effektiv loggnivå | Standardfil |
| --- | --- | --- |
| `DEV_MODE=true`, valfri `LOG_LEVEL` | `DEBUG` | `logs/debug.log` |
| `DEV_MODE=false` eller saknas | `LOG_LEVEL`, annars `INFO` | `logs/app.log` |

Välj `DEBUG`, `INFO`, `WARNING`, `ERROR` eller `CRITICAL` med `LOG_LEVEL`. Tomt eller okänt värde ger `INFO` vid normal drift. `LOG_DIR` väljer loggkatalog och `LOG_FILE` kan ange en specifik fil. Loggnivån i sig aktiverar inga testkonton. Den interaktiva Flask-debuggern används bara vid lokal start på loopback via `python app.py`.

## Docker-utveckling

Sätt `DEV_MODE=true` i `.env` och använd den separata Compose-filen.

```bash
docker compose -f docker-compose.debug.yml up --build
```

Öppna [localhost](http://localhost). Projektet har ett eget nät och volymen `debug_data` monteras på `/app/instance/debug`. Produktionsdatabasen och Cloudflare-tunneln används inte. Efter första utskicket kan du hämta testmejlen till den lokala katalogen `instance`.

```bash
mkdir -p instance
docker compose -f docker-compose.debug.yml cp app:/app/instance/debug/post ./instance/
```

För valfri VS Code i webbläsaren anger du ett starkt `VSCODE_PASSWORD` i `.env` och kör `docker compose -f docker-compose.debug.yml --profile vscode up --build`. Öppna [localhost:8087](http://localhost:8087).

## Vanliga kvalitetskommandon

Kör tester:

```bash
pytest -n auto
```

Fallback:

```bash
pytest
```

Typkontroll:

```bash
mypy app.py functions services
```

Säkerhetsskanning:

```bash
bandit -r . -f json -o bandit.json --exit-zero
```

## Driftstöd i repo

Interaktiv eller styrd Compose-hantering:

```bash
python scripts/manage_compose.py --action <stop|pull|up|cycle|git-pull|pytest|prune-volumes|system-df>
```

Uppdateringsskript:

```bash
python scripts/update_app.py
```

Skripten väljer Compose-fil utifrån `DEV_MODE`. Schemaläggning av påminnelser hör till produktionsdriften. Se [driftguiden](DEPLOYMENT.md) för detaljer.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
