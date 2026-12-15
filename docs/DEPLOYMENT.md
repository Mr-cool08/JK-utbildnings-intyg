<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
# Driftsättning

Använd `docker-compose.yml` för produktion och [den separata debugmiljön](#debugläge-med-docker)
för lokal testning. De använder samma Dockerimage. Debugmiljön har ett eget nät,
en egen datavolym och ett eget projektnamn.

## Förberedelser för produktion

1. Vid nyinstallation, kopiera `.example.env` till `.env`. Vid migrering, behåll serverns befintliga `.env`.
2. Behåll `DEV_MODE=false`. Fyll i minst databas-, admin- och SMTP-inställningar.
3. Kontrollera att det externa Docker-nätverket `jk_tunnel_net` finns på värden där gemensam `cloudflared` körs. Skapa det vid behov en gång med `docker network create jk_tunnel_net`. Se migreringsordningen nedan.

`LOG_LEVEL=INFO` är standard. Ange `DEBUG`, `INFO`, `WARNING`, `ERROR` eller
`CRITICAL` för att ändra loggnivå. Enbart `LOG_LEVEL=DEBUG` ändrar varken
databas, konton eller e-postflöden. Vid `DEV_MODE=true` vägrar den publika
webbcontainern att starta.

Viktiga variabler att gå igenom:

- `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`
- `ADMIN_EMAIL`
- `admin_username`, `admin_password`
- `SECRET_KEY`, `HASH_SALT`
- `TRUSTED_PROXY_COUNT`

## Starta stacken

```bash
docker compose -f docker-compose.yml up -d --build
```

Serverinstallationer som använder intygsintegrationen kör med en extra
Compose-fil. Se [start, uppdatering och verifiering av det interna API:t](INTERNT_INTYGS_API.md#drift).

## Tjänster i produktion

- `app` - huvudappen för `utbildningsintyg.se`
- `postgres` - databasen
- `postgres_backup` - återkommande databasbackup
- `expiry_reminder` - schemalagt jobb för utgångspåminnelser

## Utgångspåminnelser

Tjänsten `expiry_reminder` kör bara `python -m scripts.send_expiry_reminders` och avslutas direkt när jobbet är klart.

Schema och dublettskydd styrs via miljövariabler:

```env
CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE=0 7 1 * *
CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES=60
```

`update_app.py` läser `CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE` från projektets `.env` när cron-raden skapas på Linux-servrar.

Kör manuellt:

```bash
docker compose -f docker-compose.yml run --rm expiry_reminder
```

Exempel på cron den första dagen varje månad klockan 07:00:

```bash
0 7 1 * * cd /path/till/projekt && docker compose -f docker-compose.yml run --rm expiry_reminder
```

## Portar och exponering

- `app` nås internt på port **80** via `jk_tunnel_net` på adressen `http://utbildningsintyg:80`; ingen host-port är publicerad.
- `postgres` har **ingen** publicerad host-port. Databasen finns endast på `db_net` tillsammans med appen och backup-tjänsterna.
- `expiry_reminder` använder `db_net` och ett eget `worker_net` för utgående SMTP.

Exponera inte PostgreSQL eller appens HTTP-port direkt på värden. För databasadministration: `docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'`.

SSH-skydd hanteras på servernivå.

## Cloudflare Tunnel: routing och SSL sköts centralt

Detta projekt innehåller **inte någon publik Traefik-proxy**. Den gemensamma [Cloudflare Tunnel-infrastrukturen](https://github.com/Mr-cool08/infrastruktur_JK) kör `cloudflared` i en egen Compose-stack. Cloudflare hanterar externa certifikat, DNS och publicerade hostnamn.

- Webbcontainern `app` ansluter till externt `jk_tunnel_net` med aliaset `utbildningsintyg` och lyssnar internt på port 80.
- Publicerade Cloudflare-rutter: `utbildningsintyg.se` och `www.utbildningsintyg.se` → `http://utbildningsintyg:80`.
- MTA-STS: `mta-sts.utbildningsintyg.se` → samma service för `/.well-known/mta-sts.txt`. Begränsa den publicerade rutten till denna path och verifiera att andra sökvägar ger 404.
- `postgres` ligger endast på `db_net`; `expiry_reminder` ansluter inte till tunnelnätet men kan nå utgående SMTP via `worker_net`.
- Ingen publik TLS-konfiguration eller Traefik-labels behöver finnas i appens Compose. Intern HTTP mellan `cloudflared` och `app` används på samma Docker-värd. För olika servrar krävs separat bedömning av TLS på sista hoppen.
- Behåll `PREFERRED_URL_SCHEME=https` och `SESSION_COOKIE_SECURE=true`; verifiera `TRUSTED_PROXY_COUNT`, klient-IP och rätt HTTPS-redirects.
- Säkerhetsheaders, uppladdningsgränser och andra tidigare Traefik-middlewares måste hanteras i appen eller i Cloudflare, inte antas följa med automatiskt.

Se också [den kompletta Cloudflare-guiden](PUBLIC_DEPLOYMENT_CLOUDFLARE.md).

### Säker migrering till Cloudflare Tunnel

**Merga/driftsätt inte denna PR #530 förrän Cloudflare Tunnel kan nå nätverket `jk_tunnel_net`.** Ett fungerande Kursplan-upplägg innebär inte automatiskt att Utbildningsintygets hostname är konfigurerat.

1. **Förbered:** notera aktuellt Compose-projektnamn, Git-revision, fungerande `.env`, befintliga tjänster och nätverk. Verifiera databasbackup och behåll befintliga volymer, särskilt `jk-utbildnings-intyg_pgdata`.
2. **Kontrollera infrastrukturen:** `docker network inspect jk_tunnel_net`, och se att gemensam `cloudflared` ansluter till nätverket. Konfigurera tre publicerade hostnamn/rutter i Cloudflare inklusive MTA-STS; kontrollera DNS och edge-certifikat.
3. **Planera avbrott:** om gammal lokal Traefik fortfarande serverar trafik på 80/443 ska den tas ur drift kontrollerat, utan att ändra databasvolymer. Stäng inte av fungerande routing innan den nya är verifierbar.
4. **Uppdatera appen:** använd **samma Compose-projektnamn**, befintlig `.env` och volymer. Kör `docker compose -f docker-compose.yml config --quiet` och `docker compose -f docker-compose.yml up -d --build` vid planerad migrering. Kontrollera att `app` ansluts med aliaset `utbildningsintyg`, och att PostgreSQL inte publiceras till hosten.
5. **Verifiera:** testa `https://utbildningsintyg.se/health`, `https://www.utbildningsintyg.se/health`, `https://mta-sts.utbildningsintyg.se/.well-known/mta-sts.txt`, 404 för andra vägar på MTA-STS-domänen, korrekt HTTPS, säkerhetsheaders, inloggning, filuppladdningar och e-postutskick. Kontrollera också databasbackup.
6. **Städa först efter godkänd verifiering:** frigör gamla 80/443-bindningar och tidigare Traefik-filer när återställningsmöjlighet inte längre behövs. Återuppta uppdateringsjobb sist.

Undvik `docker compose down -v`, `docker volume prune` och byte av Compose-projektnamn. Förlust av projektnamn kan innebära att olika namngivna volymer används. En extern nätverks- och DNS-flytt är **inte** ett skäl att återställa eller återskapa PostgreSQL-data.

### Återställning

Vid fel: återställ tidigare körande Git-revision/Compose-definition i **samma projekt**, och växla DNS/rutt tillbaka till den tidigare fungerande proxyn först när den är igång. Testa därefter huvuddomän, www, MTA-STS, inloggning och databaskoppling. Återställ inte databasen enbart för att routningen har ändrats.

## PostgreSQL – endast internt

PostgreSQL 16 och dess befintliga namngivna volym behålls, men databasen exponeras inte längre som `127.0.0.1:1543`. Adminåtkomst sker med exempelvis:

~~~bash
docker compose exec postgres sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB"'
~~~

Om annan programvara på värden tidigare har använt `127.0.0.1:1543` måste den migreras till en säker alternativ anslutning **innan** porten tas bort i produktion.

## Backup

Lokal återkommande backup sköts av `postgres_backup`.

Tidigare dokumentation för separat molnsynk är legacy och gäller inte längre för nuvarande `docker-compose.yml`.
Om molnsynk behövs måste den sättas upp utanför den här Compose-konfigurationen.

## Hälsokontroll och aviseringar

Applikationen exponerar fortsatt `GET /health` för extern monitorering.

Inbyggd serverövervakning, interna smoke-tester och nattlig antivirusskanning ingår inte längre i Compose-stacken.
Kritiska appnotifieringar använder `ADMIN_EMAIL` via applikationens ordinarie notifieringsflöde.

## Hjälpskript

Compose-hantering:

```bash
python scripts/manage_compose.py --action <stop|pull|up|cycle|git-pull|pytest|prune-volumes|system-df>
```

På en delad Docker-värd hanteras systemuppgraderingar separat. Låt `ENABLE_OS_UPGRADE` och `CHECK_OS_UPDATES` vara avstängda vid ordinarie JK-uppdateringar. Den manuella åtgärden `prune-volumes` gäller hela Docker-värden och ska inte användas vid tunnelmigreringen.

Uppdateringssekvens:

```bash
python scripts/update_app.py
```

Skriptet kör `git pull --ff-only` före systemuppgraderingen. Om grenarna har
gått isär avbryts uppdateringen innan några containrar stoppas. Kör
`git status -sb` och kontrollera lokala ändringar och egna commits innan du
synkroniserar grenen manuellt.

Om du har aktiverat OS-uppdatering och kör som vanlig användare kontrollerar
skriptet först `sudo -n -v`. Om kontrollen misslyckas visas en varning och
appuppdateringen fortsätter utan att köra `apt-get`. Fel när själva
paketkommandona körs avbryter fortfarande uppdateringen.

### Tester vid uppdatering i devläge

Med `DEV_MODE=true` förbereder `jkupdate` (`scripts/update_app.py`) hela
testsviten innan appens containrar stoppas. Kör kommandot som samma användare
varje gång för att återanvända webbläsaren.

- Skriptet provstartar Chromium utan grafiskt gränssnitt. Vid behov installerar
  det Playwright i projektets virtuella Python-miljö och hämtar motsvarande
  Chromium. På Debian och Ubuntu installerar skriptet vid behov `libatomic1`
  och Chromiums systembibliotek när behörighet finns. Detta gäller även om
  `ENABLE_OS_UPGRADE=false`. Om installationen kräver lösenord avbryts
  uppdateringen och skriptet visar vilket kommando du behöver köra.
- Docker startar en tillfällig PostgreSQL 16-server med ett slumpat lösenord
  och en ledig port på `127.0.0.1`. Endast pytest får den tillfälliga
  `TEST_ADMIN_POSTGRES_URL`. Du behöver inte lägga till den i `.env`.
  Testerna skapar egna databaser och skriptet tar bort containern även vid
  testfel. Appens databas och volymer används inte av testservern.
- Pytest körs med `-n auto -q -rs` så att orsaken visas om ett test hoppas
  över. Testmiljön har fortfarande `DEV_MODE=false` och SQLite som standard.
  Det påverkar inte appens devläge.

Om förberedelserna eller testerna misslyckas avbryts uppdateringen före
omstart. Utan `DEV_MODE=true` körs det vanliga teststeget utan att starta
en testcontainer eller installera webbläsaren.

### Efter testkörningen

I slutet av uppdateringen rensar skriptet stoppade containrar med samma
Compose-projektnamn som används för `docker-compose.yml`. Använd samma
`COMPOSE_PROJECT_NAME` vid uppdatering som när stacken startades, om du
anger ett eget projektnamn.

I produktion på Linux-servrar där `crontab` finns installerat säkerställer skriptet också att månadsjobbet för `expiry_reminder` finns inlagt en gång, utan dubbletter.

## Debugläge med Docker

Använd en separat lokal arbetskopia. Lägg endast följande rad i dess `.env`
eller sätt samma variabel i terminalen.

```dotenv
DEV_MODE=true
```

Starta debugmiljön fristående. Kombinera inte Compose-filen med produktions-
eller integrationsfilen. Undvik att ange produktionens `COMPOSE_PROJECT_NAME`.

```bash
docker compose -f docker-compose.debug.yml up -d --build
docker compose -f docker-compose.debug.yml logs -f app
```

Öppna [appen](http://127.0.0.1/) och kontrollera [hälsostatus](http://127.0.0.1/health).
`dev_http` väntar tills appen är redo och binder som standard till `127.0.0.1:80`.
Publicera aldrig testkontona på internet. Varken Cloudflare Tunnel, PostgreSQL,
produktionshemligheter eller externa mejltjänster behövs.

Webbappen använder alltid loggnivån `DEBUG` och en Gunicorn-process i debugläge.
Volymen `debug_data` sparar `/app/instance/debug/utbildningsintyg.sqlite3`
och lokala mejl i `/app/instance/debug/post` mellan omstarter. Se
[utvecklingsguiden](UTVECKLING.md) för testkonton och scenarier.

VS Code är ett separat tillval. Ange ett starkt `VSCODE_PASSWORD` i den lokala
`.env` innan du kör `docker compose -f docker-compose.debug.yml --profile vscode up -d`.
Tjänsten monterar arbetskopian och nås på [port 8087](http://127.0.0.1:8087).

Stoppa debugmiljön utan att radera testdata med följande kommando.

```bash
docker compose -f docker-compose.debug.yml --profile vscode down
```

`manage_compose.py` och `update_app.py` väljer automatiskt debugprojektet
`jk-utbildnings-intyg-debug` vid `DEV_MODE=true`. Uppdateringsskriptet
installerar då inget påminnelsejobb. Vid migrering från en äldre dev-server,
stoppa först den gamla HTTP-proxyn och eventuella gamla utvecklartjänster i
deras ursprungliga Compose-projekt så att portarna är lediga.

## Vid publik Cloudflare-drift

Se även:

- [PUBLIC_DEPLOYMENT_CLOUDFLARE.md](PUBLIC_DEPLOYMENT_CLOUDFLARE.md)
- [../deploy/mta-sts/README.md](../deploy/mta-sts/README.md)

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
