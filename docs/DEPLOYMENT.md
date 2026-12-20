<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
# Driftsättning

Använd `docker-compose.yml` för produktion och [den separata debugmiljön](#debugläge-med-docker)
för lokal testning. De använder samma Dockerimage. Debugmiljön har ett eget nät,
en egen datavolym och ett eget projektnamn.

## Förberedelser för produktion

Kontrollera med `python --version` att uppdaterarens virtuella miljö använder
Python 3.11 eller senare innan du påbörjar bytet. Installera beroendena från
`requirements.txt`, som inkluderar `requirements-common.txt` och Pillow 13.
Dockerbilden använder Python 3.15. Endast kompatibilitetstestet för Python
3.10 i CI använder äldre Pillow. Den kombinationen ska inte användas i drift.

1. Vid nyinstallation, kopiera `.example.env` till `.env`. Vid migrering, behåll serverns befintliga `.env`.
2. Behåll `DEV_MODE=false`. Fyll i minst databas-, admin- och SMTP-inställningar.
3. Kontrollera att det externa Docker-nätverket `jk_tunnel_net` finns på värden där gemensam `cloudflared` körs. Skapa det vid behov en gång med `docker network create jk_tunnel_net`. Se migreringsordningen nedan.

`LOG_LEVEL=INFO` är standard. Ange `DEBUG`, `INFO`, `WARNING`, `ERROR` eller
`CRITICAL` för att ändra loggnivå. Enbart `LOG_LEVEL=DEBUG` ändrar varken
databas, konton eller e-postflöden. Vid `DEV_MODE=true` vägrar den publika
webbcontainern att starta.

Kontrollera följande i både serverns miljö och `.env` innan du uppdaterar.

- Behåll `COMPOSE_PROJECT_NAME`, `POSTGRES_DB`, `POSTGRES_USER` och `POSTGRES_PASSWORD`. Vid lokal Compose-drift ska backupjobbet ansluta till samma databas som appen på `POSTGRES_HOST=postgres`.
- Appen läser **`secret_key` med gemener**. På Linux är `SECRET_KEY` en annan variabel. Behåll tidigare `secret_key`, `HASH_SALT` och `HASH_ITERATIONS`. Ändrade hashinställningar kan göra att befintliga konton och intyg inte längre hittas.
- Om databasen saknar administratörskonton krävs `admin_username` och ett unikt `admin_password` på 14–256 tecken. Kontrollera längden före bytet och ersätt ett ogiltigt lösenord i driftkonfigurationen. Spara tidigare uppgifter separat för eventuell återgång. Behåll de giltiga uppgifterna tills den första inloggningen skapat ett administratörskonto. Testa ett andra konto och återställningsadressen innan uppgifterna tas bort.
- Kontrollera `smtp_server`, `smtp_port`, `smtp_user`, `smtp_password`, `smtp_from`, `smtp_timeout` och `ADMIN_EMAIL`. Ange publik HTTPS-adress i `BASE_URL` och kontrollera `TRUSTED_PROXY_COUNT`. `DISABLE_EMAILS=true` stoppar även aktiveringar och påminnelser.
- Med `EMAILS_ADMIN_ONLY=true` skickas enbart mejl adresserade till `ADMIN_EMAIL` (en eller flera kommaseparerade adresser). Övriga utskick stoppas. Standardvärdet är `false`. `DISABLE_EMAILS=true` stoppar även adminmejl.
- Ange `DEV_MODE=false` i produktion. Lämna `TEST_ADMIN_POSTGRES_URL` utanför driftmiljön. Behåll det befintliga integrationsnätet och de två nyckelfilerna vid uppdatering.

## Första uppdateringen från tidigare main

Pausa schemalagda uppdateringar och påminnelser under servicefönstret. Kommentera
den hanterade raden med `#` i `crontab -e` och kontrollera med `crontab -l`.
Stoppa nya importer och andra skrivningar, låt pågående utskick gå klart och
ta en [verifierad backup](#backup). Notera den körande Git-revisionen, appbilden
och Compose-projektet. Behåll den ursprungliga databasen och alla volymer.
Gör en [provåterställning med skrivprov](#provåterställning-och-databasbyte)
före uppgraderingen, även om den förra driftsättningen nådde 0039.

Appbilden körs som `app:app` från start. Kontrollera före bytet att den
användaren kan skriva i den befintliga loggvolymen och öppna befintliga
loggfiler för skrivning. Kontrollera även läsåtkomst till monterad
konfiguration och integrationens nyckelfiler. Testa på en kopia med samma
ägare och rättigheter. Bevara innehållet och rätta vid behov enbart
ägarskapet för berörda loggfiler före uppdateringen. Appen ändrar inte
längre ägarskap på monterade volymer vid start.

Den äldre uppdateraren försöker stoppa den borttagna tjänsten `dev_http` efter
hämtningen. Hämta därför koden först och starta sedan det uppdaterade skriptet
i en ny process från projektroten. Använd projektets virtuella Python-miljö.

```bash
git status -sb
git pull --ff-only
git rev-parse HEAD
```

Fortsätt bara om hämtningen lyckades, arbetskopian är ren och revisionen
är den som godkänts. På en server med intern intygsintegration lägger du till
`--integration` på kommandot nedan.

```bash
python scripts/update_app.py --no-pull
```

Spara det utskrivna bild-ID:t för [återgång](#återgång-till-tidigare-appbild).
Compose återskapar `postgres_backup` vid bytet av skriptversion så att
den körande Bash-loopen läser in det nya skriptet. Kontrollera med
`docker compose logs --tail 20 postgres_backup` att en ny kopia har påbörjats.
Verifiera att den färdiga filen finns i backupvolymen enligt [backup](#backup).
Kontrollera att appen och databasen är friska, att `0040_account_settings`
finns i `schema_migrations` och att tidigare intyg finns kvar. Följ
[adminpanelens kontroller](ADMIN_PANEL.md#införande-och-återställning).
Kontrollera att `app` och `expiry_reminder` har byggts från samma godkända
Git-revision. Återuppta trafik och importer först efter kontrollerna.
Kontrollera schemat innan du tar bort kommentaren i cron. Verifiera med
`crontab -l` att bara ett påminnelsejobb är aktivt.

## Nyinstallation utan intern intygsintegration

```bash
docker compose -f docker-compose.yml config --quiet
docker compose -f docker-compose.yml build app expiry_reminder
docker compose -f docker-compose.yml up -d --wait --wait-timeout 300 postgres app postgres_backup
```

Serverinstallationer som använder intygsintegrationen kör med en extra
Compose-fil. Se [start, uppdatering och verifiering av det interna API:t](INTERNT_INTYGS_API.md#drift).

## Tjänster i produktion

- `app` - huvudappen för `utbildningsintyg.se`
- `postgres` - databasen
- `postgres_backup` - återkommande databasbackup
- `expiry_reminder` - schemalagt jobb för utgångspåminnelser

## Utgångspåminnelser

Vid både manuella och schemalagda utskick får varje aktiv mottagare på
företagskontot ett eget mejl med namn, intygstyp och utgångsdatum för de
personer som företaget har åtkomst till. Extra mottagare måste bekräfta sin
adress och får ingen behörighet i företagsportalen. Äldre mottagaradresser
som inte kan knytas till en behörig portalinloggning kan bara få en neutral
påminnelse med en länk till portalen.

Privatkontot och företagskontot styr sina utskick oberoende av varandra.
Varje konto följer administratörens standard eller väljer 1–24 månader.
Gränsdatumet ingår. Nya mottagare och längre framförhållning påverkar
nästa ordinarie utskick. Om företaget stänger av alla mottagare fortsätter
privatkontonas egna påminnelser enligt deras inställningar.

Precis före överlämningen till mejlservern kontrollerar appen privatkontots
inställningar igen. Om användaren har bekräftat ett adressbyte eller stängt
av påminnelser sedan urvalet gjordes avbryts leveransen till den mottagaren.
Vid nästa körning används den aktuella adressen och de sparade inställningarna.
Kontrollera båda fallen med `python -m pytest -q tests/test_expiry_reminders.py`
i en separat testmiljö. Testerna simulerar mejlleveransen med fiktiva konton.

Tjänsten `expiry_reminder` ligger i profilen `jobs`. Den kör
`python -m scripts.send_expiry_reminders` en gång och avslutas sedan.
Ange tjänsten direkt vid bygge och körning. Aktivera aldrig `jobs` globalt
i `COMPOSE_PROFILES` eller vid en allmän start av stacken.

Schema och dublettskydd styrs via miljövariabler:

```env
CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE=0 7 1 * *
CERTIFICATE_EXPIRY_REMINDER_DUPLICATE_GUARD_MINUTES=60
```

`update_app.py` använder `CERTIFICATE_EXPIRY_REMINDER_CRON_SCHEDULE` när det
skapar eller uppdaterar den märkta cronraden för projektet. En kommenterad
rad förblir pausad. Kontrollera alltid serverns tidszon och att det bara finns
ett aktivt schema. En manuellt tillagd omärkt rad hanteras separat.

Kommandot nedan kan skicka riktiga mejl när
`CERTIFICATE_EXPIRY_REMINDERS_ENABLED=true`. Förhandsgranska urvalet i
adminpanelen före en manuell körning.

```bash
docker compose -f docker-compose.yml run --rm expiry_reminder
```

Dublettskyddet över månadsskiftet räknas från när sändningsförsöket
avslutades. Det omfattar både accepterade och osäkra utskick.
Granska körhistoriken vid returkod 1. Även status `partial` ger den koden.
En manuell körning markeras även i granskningsloggen som delvis genomförd
om ändrad behörighet har gjort att ett utskick hoppats över.
Kontrollera mottagare och leveransstatus innan du försöker igen. En avstängd
körning kan avslutas med kod 0 utan att mejl har skickats.

Exempel på ett separat manuellt schema den första dagen i månaden klockan 07.00
för installationer som saknar uppdaterarens cronrad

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

Kontrollera före bytet att Cloudflare Tunnel kan nå `jk_tunnel_net` och att Utbildningsintygets värdnamn är konfigurerade.

1. **Förbered:** notera aktuellt Compose-projektnamn, Git-revision, fungerande `.env`, befintliga tjänster och nätverk. Verifiera databasbackup och behåll befintliga volymer, särskilt `jk-utbildnings-intyg_pgdata`.
2. **Kontrollera infrastrukturen:** `docker network inspect jk_tunnel_net`, och se att gemensam `cloudflared` ansluter till nätverket. Konfigurera tre publicerade hostnamn/rutter i Cloudflare inklusive MTA-STS; kontrollera DNS och edge-certifikat.
3. **Planera avbrott:** om gammal lokal Traefik fortfarande serverar trafik på 80/443 ska den tas ur drift kontrollerat, utan att ändra databasvolymer. Stäng inte av fungerande routing innan den nya är verifierbar.
4. Använd **samma Compose-projektnamn**, befintlig `.env` och volymer. Följ [uppdateringsordningen](#första-uppdateringen-från-tidigare-main). Kontrollera att `app` ansluts med aliaset `utbildningsintyg` och att PostgreSQL inte publiceras på värden.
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

`postgres_backup` kör `pg_dump` med PostgreSQL 16 och sparar komprimerad SQL i
`jk-utbildnings-intyg_pgdata_backups`. Standardintervallet är 86 400 sekunder
efter avslutad körning (`BACKUP_INTERVAL_SECONDS`). Efter en lyckad körning
rensas kopior vars ålder i hela dygn överstiger `BACKUP_RETENTION_DAYS`
(standard 7). Bevaka den senaste filens ålder, fel i jobbets logg och ledigt
utrymme. En lokal volym skyddar inte mot förlust av Docker-värden.

Pausa skrivningar och invänta pågående jobb. Ta en extra kopia före migrering.
Kör från projektroten med samma Compose-projekt som den aktiva databasen.

```bash
docker compose run --rm --no-deps postgres_backup bash /scripts/postgres_backup.sh --once
```

Kräv returkod 0. Före första uppdateringen från tidigare `main` heter filen
`backup-<UTC>.sql.gz`. Det äldre skriptet skriver direkt till filen och kan
lämna en ofullständig kopia vid fel. Undvik samtidiga körningar och
provåterställ kopian före uppdateringen även om gzip-kontrollen lyckas.
Den nya versionen publicerar `backup-<UTC>-<unikt suffix>.sql.gz` först efter
lyckad dump och gzip-kontroll. Kopiera filen med det exakta namnet från loggen
via den ordinarie backupcontainern till en skyddad katalog utanför projektet.
Ange namnet i `filnamn` och katalogen i `katalog`.

```bash
umask 077
docker compose cp "postgres_backup:/backups/${filnamn:?}" "${katalog:?}/$filnamn"
gzip -t -- "$katalog/$filnamn"
```

Förvara även en krypterad kopia på en annan värd. Säkra `.env`,
integrationsnycklar och uppgifter för att återskapa databasroller separat.
Kontrollera att det går att läsa tillbaka kopian från den andra värden.

### Provåterställning och databasbyte

Använd en **ny tom databas i en isolerad testcontainer** utan koppling till
drift, aktiva jobb eller SMTP. Skapa nödvändiga ägarroller i förväg.
Använd uppdaterad `postgres:16` med `psql` på samma eller senare patchnivå
som `pg_dump`. Äldre klienter kan sakna stöd för kommandon i SQL-filen.
Ange sökvägen till den återlästa filen i `backup` och ange testcontainern,
dess användare och testdatabas uttryckligen. Kör i Bash.

```bash
set -euo pipefail
gzip -t -- "${backup:?}"
gzip -dc -- "$backup" | docker exec -i "${testcontainer:?}" \
  psql -X -v ON_ERROR_STOP=1 --single-transaction -U "${testuser:?}" -d "${testdb:?}"
```

Jämför `schema_migrations`, antal rader i `users`, `companies` och `user_pdfs`
samt `sum(octet_length(content))` i `user_pdfs` mot källan.

Starta den avsedda appversionen två gånger mot den återlästa kopian med
`DEV_MODE=false`, `DISABLE_EMAILS=true` och utan SMTP-uppgifter. Kontrollera
att `/ready` ger HTTP 200 efter varje start och att `schema_migrations`
innehåller alla versioner till och med `0040_account_settings`.
Migrering 0039 kompletterar saknade standardvärden, nödvändiga `NOT NULL`-krav
och unika nycklar i äldre PostgreSQL-tabeller. Befintliga rader och
standardvärden bevaras. Migrering 0040 lägger till kontoinställningar,
inloggningshistorik och påminnelsemottagare. Kontrollera att befintliga
konton utan egna val följer administratörens framförhållning.

Vid behov återställer appen saknad ID-generering, synkroniserar sekvensen för
`schema_migrations.id` och återskapar en saknad främmande nyckel från
`internal_activations.pending_user_id` till `pending_users.id` med
`ON DELETE SET NULL`. Kontrollera att verksamhetsdata och ursprungliga ID:n
är oförändrade och att den andra starten inte upprepar migreringar.

Starten avbryts om data strider mot en regel, exempelvis vid dubbla
`companies.orgnr`, dubbla `users.personnummer` eller `NULL` i ett obligatoriskt
`id`. En motstridig främmande nyckel eller en aktivering som pekar på
ett saknat konto stoppar också starten. `pending_user_id` får däremot
vara `NULL` efter aktivering. Vid fel, håll trafik och jobb pausade. Stäm av
berörda rader mot en verifierad backup före omstart. Radera inga
rader och numrera inte om ID:n för att få igenom kontrollen.

Gör skrivprovet enbart på testkopian. Skapa ett fiktivt företag i adminpanelen
och öppna det igen för att bekräfta att uppgifterna sparats.
Logga in med ett befintligt konto på kopian och ladda upp ett nytt intyg.
Öppna både det nya och ett äldre intyg. Kontrollera företagskopplingar
och fakturaunderlag innan du släpper på trafik.

Vid skarpt återställningsbehov, håll skrivningar och jobb pausade, säkra
även den aktuella databasen och stäm av ändringar sedan kopian togs.
Återställ till en separat tom databas med en egen volym och kontrollera den
mot vald appversion. Växla app, jobb och backup till samma verifierade databas
först när nytillkomna data och redan genomförda utskick har hanterats.
Behåll ursprungsvolymen tills återställningen är godkänd.

## Återgång till tidigare appbild

Vid byggfel kör den tidigare versionen vidare. Vid fel efter tjänstebyte,
håll trafik, importer och cron pausade. Kontrollera att databasen är igång
och att den tidigare appversionen fungerar med aktuellt schema och befintliga
konton. Följ [adminpanelens råd om gamla länkar och utskick](ADMIN_PANEL.md#införande-och-återställning).
Om schemat är inkompatibelt måste databasen först återställas kontrollerat.

Ange det sparade bild-ID:t från uppdateraren (64 hextecken) i `bild_id`.
Lägg till `--integration` på integrationsservern.

```bash
python scripts/update_app.py --rollback "${bild_id:?}"
```

Skriptet kontrollerar bildens ID, stoppar integrationsprocesserna och
startar bara appen med den sparade bilden och nuvarande Compose-inställningar.
Det väntar på appens hälsokontroll. Ingen databasåterställning eller
nedgradering av schema ingår. Git och cron ändras inte.
En senare vanlig Compose-start kan byta ut bilden igen. Återställ därför
även rätt Git-revision och matchande tjänstebilder innan du återupptar
automatisk drift. Om ingen bild sparades måste föregående revision byggas
om. Kontrollera inloggning och intyg innan du släpper på trafik. Återuppta
jobb först när deras version och leveranshistorik har kontrollerats.

En version från före 0040 kan godta tidigare återkallade sessioner och
ignorera avstängda påminnelser. Kontrollera att utloggade sessioner nekas
åtkomst innan du öppnar för trafik. Håll både manuella utskick och cron
pausade tills `app` och `expiry_reminder` respekterar kontonas mottagarval.

## Hälsokontroll och aviseringar

`GET /health` svarar när webbprocessen är igång. Den inbyggda övervakningen i
`entrypoint.sh` använder den adressen så att ett databasfel inte orsakar en omstartsloop.

Docker kontrollerar `GET /ready` med en startperiod på 60 sekunder. Använd samma
adress före trafikpåsläpp. HTTP 200 betyder att appen kan läsa den senaste
migreringsposten. Vid HTTP 503 ska du kontrollera databasanslutningen och
migreringsloggen innan trafiken släpps på.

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

Skriptet kör normalt `git pull --ff-only` före systemuppgraderingen. Om grenarna har
gått isär avbryts uppdateringen innan några containrar stoppas. Kör
`git status -sb` och kontrollera lokala ändringar och egna commits innan du
synkroniserar grenen manuellt.

Om du har aktiverat OS-uppdatering och kör som vanlig användare kontrollerar
skriptet först `sudo -n -v`. Om kontrollen misslyckas visas en varning och
appuppdateringen fortsätter utan att köra `apt-get`. Fel när själva
paketkommandona körs avbryter fortfarande uppdateringen.

### Tester vid uppdatering

`jkupdate` (`scripts/update_app.py`) förbereder webbläsartesterna både i
produktion och i utvecklingsläge. Skriptet installerar Playwright i projektets
virtuella Pythonmiljö om det saknas, provstartar Chromium och hämtar
webbläsaren vid behov. Behåll `DEV_MODE=false` i produktion.

På Debian och Ubuntu installerar skriptet också saknade systembibliotek om
det har behörighet, även med `ENABLE_OS_UPGRADE=false`. Om installationen
kräver lösenord avbryts uppdateringen och skriptet visar vilket kommando
du behöver köra.

Skriptet kör sedan `python -m pytest -n auto -q -rs`. Sammanfattningen visar
varför tester har hoppats över. Om förberedelserna eller testerna misslyckas
avbryts uppdateringen innan appens containrar stoppas.

Om `TEST_ADMIN_POSTGRES_URL` saknas eller är tom startar pytest en tillfällig
PostgreSQL 16-container i Docker, oavsett `DEV_MODE`. Det gäller även när du
kör pytest direkt. Alla parallella testprocesser delar samma server. Varje
PostgreSQL-test skapar en egen databas och tar bort den efteråt. Pytest tar
bort containern när körningen avslutas, även vid testfel. Om Docker inte kan
starta testservern avbryts körningen med ett felmeddelande.

För en egen lokal testserver sätter du `TEST_ADMIN_POSTGRES_URL` till
anslutningsadressen för databasen `postgres` på `127.0.0.1` eller `::1`.
Utelämna frågeparametrar och använd ett konto som får skapa databaser.
`pytest --collect-only` listar testerna utan att starta någon container.

### Efter testkörningen

Skriptet identifierar befintliga integrationscontainrar i samma Compose-projekt.
Använd `--integration` om de ännu inte skapats. Skriptet sparar en tagg för
den körande appbilden och bygger app och påminnelsejobb innan tjänster byts.
Vid byggfel fortsätter den gamla stacken att köra.

När bygget är klart stoppas integrationsprocesserna. Skriptet inväntar
Compose-hälsokontrollerna för app och databas före API:t och startar
aktiveringsjobbet sist. Kontrollera även jobbets logg eftersom det saknar egen
hälsokontroll. Skriptet uppdaterar cron på Linux om `crontab` finns och
rensar sedan stoppade containrar i samma Compose-projekt. Datavolymer bevaras.

Om det första stoppet av integrationen misslyckas försöker skriptet stoppa
båda tjänsterna igen och avbryter appbytet. Det gäller även vid återgång.
Kontrollera status för både API och aktiveringsjobb innan du återstartar dem.

Om grundstarten misslyckas kan uppdateraren återstarta de tidigare körande
integrationscontainrarna. Det kräver att samma app- och databascontainrar
är friska före och efter försöket och att de stoppade integrationscontainrarna
fortfarande har samma ID. Uppdateringen rapporteras ändå som misslyckad.
Vid ändrat eller okänt läge ska integrationen vara pausad. Kontrollera
containerstatus, schemaversion och loggar innan du återupptar jobbet.

### Avbruten registrering av privatkonto

Vid publik självregistrering skickas aktiveringsmejlet innan databasen
slutför registreringen. Det gör att ett leveransfel kan ångra registreringen.
Om databasen i stället avbryter transaktionen efter att mejlservern har
accepterat brevet kan mottagaren få en obrukbar länk. Kontrollera om kontot
finns eller väntar på aktivering. Om det saknas kan personen registrera sig
igen. Bara den nya registreringens länk gäller. Be aldrig om aktiveringslänken.

## Debugläge med Docker

Använd en separat lokal arbetskopia. För standardläget räcker följande rad i dess `.env`.
Du kan också sätta variabeln i terminalen.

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
och lokala mejl i `/app/instance/debug/post` mellan omstarter. Med
[`EMAILS_ADMIN_ONLY=true`](UTVECKLING.md#e-post-och-loggar) får debugappen i stället
utgående nätåtkomst och använder SMTP för adminmejl. Se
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
