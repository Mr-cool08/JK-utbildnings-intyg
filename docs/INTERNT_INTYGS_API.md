# Internt API för intyg

Klientprogrammet skickar ett PDF-intyg och uppgifter om mottagaren. Vid nyregistrering får mottagaren ett mejl med en länk för att välja lösenord på Utbildningsintyg.se. Intyget är tillgängligt när mottagaren loggar in.

## Anrop

Basadressen för klientcontainern är `http://intyg-api:8080`. Skicka `Authorization: Bearer <nyckel>` vid alla anrop under `/internt/v1`. `POST` och `PUT` kräver också `Idempotency-Key` med ett UUID, och en `multipart/form-data`-kropp på högst 50 MiB inklusive formulärdata.

| Metod och sökväg | Resultat |
| --- | --- |
| `POST /internt/v1/intyg` | Skapar en import och sparar ett intyg. Versionen börjar på `1`. Returnerar `201`, eller `200` om anropet upprepas med samma nyckel och innehåll. |
| `GET /internt/v1/intyg/{import_id}` | Läser den senaste versionen och aktuell e-poststatus. Returnerar `200`. |
| `PUT /internt/v1/intyg/{import_id}/pdf` | Ersätter PDF-innehållet och ökar versionen med ett. Behåller konto, filnamn, kategori, anteckning och giltighetstid. Returnerar `200`. |

### Fält för ny import

| Fält | Krav | Innehåll |
| --- | --- | --- |
| `namn` | Ja | Mottagarens namn. |
| `epost` | Ja | Mottagarens e-postadress. |
| `personnummer` | Ja | Mottagarens svenska personnummer som text, exempelvis i formatet `ÅÅMMDD-XXXX` eller `ÅÅÅÅMMDD-XXXX`. |
| `intyg` | Ja | Fil med ändelsen `.pdf` och delens innehållstyp `application/pdf`. Använd ett unikt filnamn för varje nytt intyg på samma konto. |
| `kategori` | Ja | Kategori-ID, till exempel `arbetsmiljo-sakerhet`. [Kategorier](../course_categories.py) |
| `giltigt_till` | Nej | Giltighetsdatum som `ÅÅÅÅ-MM-DD`. |
| `anteckning` | Nej | Högst 300 tecken. |

Skicka bara `intyg` och `forvantad_version` vid byte av PDF. Versionen är heltalet från det senaste svaret för importen. Servern verifierar filformatet och skannar PDF:n vid både import och byte.

Exempel från klientcontainern med testuppgifter och en nyckel som läses från en monterad fil.

```bash
printf 'Authorization: Bearer %s\n' "$(cat /run/secrets/intyg_api_key)" |
  curl --header @- \
    --header "Idempotency-Key: ${IDEMPOTENSNYCKEL}" \
    --form-string "namn=Testperson" \
    --form-string "epost=${TEST_EPOST}" \
    --form-string "personnummer=${TEST_PERSONNUMMER}" \
    --form-string "kategori=arbetsmiljo-sakerhet" \
    --form 'intyg=@testintyg.pdf;type=application/pdf' \
    http://intyg-api:8080/internt/v1/intyg
```

Ett lyckat svar innehåller `import_id` som UUID-sträng, `intyg_id` som heltal, `version`, `konto_skapat` och `epoststatus`. Spara `import_id` i klientprogrammet för uppföljning och rättelser. Om personnumret och e-postadressen redan hör till samma aktiva eller väntande konto sparas intyget där med `konto_skapat: false` och `epoststatus: "ej_aktuellt"`. Vid ett nytt konto sparas ett väntande privatkonto och aktiveringsmejlet köas.

### Kodexempel i Python

Exemplen körs i klientcontainern med Python, paketet `requests` och en API-nyckel monterad i `/run/secrets/intyg_api_key`. Kopiera först funktionerna nedan. Använd ett fast UUID som är unikt för ditt program i `KLIENTNAMNRYMD`.

```python
import json
import time
from pathlib import Path
from uuid import UUID, uuid5

import requests


API_URL = "http://intyg-api:8080/internt/v1/intyg"
API_NYCKEL = Path("/run/secrets/intyg_api_key").read_text(encoding="utf-8").strip()
KLIENTNAMNRYMD = UUID("490d74c0-98db-4994-980a-20fb784ec6e8")


def idempotensnyckel(*delar):
    return str(uuid5(KLIENTNAMNRYMD, json.dumps(delar, separators=(",", ":"))))


def anropa(metod, adress, *, nyckel=None, data=None, files=None):
    headers = {"Authorization": f"Bearer {API_NYCKEL}"}
    if nyckel is not None:
        headers["Idempotency-Key"] = nyckel

    for forsok in (1, 2):
        try:
            svar = requests.request(
                metod, adress, headers=headers, data=data, files=files, timeout=(5, 120)
            )
        except (requests.Timeout, requests.ConnectionError):
            if forsok == 2:
                raise
            time.sleep(2)
            continue
        if svar.status_code == 503 and forsok == 1:
            time.sleep(int(svar.headers.get("Retry-After", "30")))
            continue
        break

    if not svar.ok:
        try:
            fel = svar.json()["fel"]
            beskrivning = f"{fel['kod']} – {fel['meddelande']}"
        except (KeyError, TypeError, ValueError):
            beskrivning = "API:t returnerade ett oväntat svar."
        forfragan_id = svar.headers.get("X-Request-ID", "saknas")
        raise RuntimeError(f"HTTP {svar.status_code} {beskrivning} ({forfragan_id})")
    return svar.json()
```

#### Skicka ett intyg

Byt ut testuppgifterna och använd intygets ID från ditt eget program. Behåll samma ID, formulärdata och fil vid återförsök.

```python
externt_intygs_id = "kursintyg-123"
fil = Path("testintyg.pdf")
importerat = anropa(
    "POST",
    API_URL,
    nyckel=idempotensnyckel(externt_intygs_id, "POST"),
    data={
        "namn": "Testperson",
        "epost": "testperson@example.test",
        "personnummer": "19900101-0000",
        "kategori": "arbetsmiljo-sakerhet",
    },
    files={"intyg": (fil.name, fil.read_bytes(), "application/pdf")},
)

# Spara import-ID:t tillsammans med intyget i ditt program.
import_id = importerat["import_id"]
print(import_id, importerat["epoststatus"])
```

För ett nytt konto innehåller svaret vid `201 Created` bland annat det nya intygets ID, version och köstatus.

```json
{
  "import_id": "2b6f91ee-2cd9-44f4-8bf5-3469c697144b",
  "intyg_id": 42,
  "version": 1,
  "konto_skapat": true,
  "epoststatus": "koat"
}
```

#### Läs status

Använd det sparade `import_id` för att se aktuell version och status för aktiveringsmejlet.

```python
status = anropa("GET", f"{API_URL}/{import_id}")
print(status["version"], status["epoststatus"])
```

#### Ersätt PDF-filen

Läs aktuell version med `GET` när du förbereder rättelsen. Spara versionen tillsammans med den rättade filen. Exemplet nedan rättar version `1`. Om svaret försvinner använder du samma version och fil när du försöker igen.

```python
forvantad_version = 1
rattad_fil = Path("testintyg-rattat.pdf")
rattat = anropa(
    "PUT",
    f"{API_URL}/{import_id}/pdf",
    nyckel=idempotensnyckel(externt_intygs_id, "PUT", forvantad_version),
    data={"forvantad_version": str(forvantad_version)},
    files={"intyg": (rattad_fil.name, rattad_fil.read_bytes(), "application/pdf")},
)
print(rattat["intyg_id"], rattat["version"])  # Samma intygs-ID, version 2.
```

Vid `versionskonflikt` hämtar programmet status på nytt så att den aktuella versionen kan granskas innan en ny rättelse görs.

### Upprepade anrop och rättelser

- Skapa ett stabilt UUIDv5 med ett fast klientnamespace och ett namn baserat på intygets ID i klientprogrammet och typen av operation. För `PUT` ingår även `forvantad_version`. Använd exempelvis de serialiserade JSON-arrayerna `[externt_id, "POST"]` och `[externt_id, "PUT", forvantad_version]` som namn.
- Vid timeout eller tillfälligt fel skickar klienten exakt samma formulär och PDF med samma nyckel. Om servern redan sparade anropet får klienten tillbaka dess resultat, med den version anropet sparade och aktuell e-poststatus. `GET` visar senaste versionen även om ett annat anrop har uppdaterat intyget sedan dess.
- Efter att intyget har raderats ger både `GET` och ett identiskt återförsök `404` med `intyg_hittades_inte`. Nyckeln förblir knuten till samma import, så ett återförsök återskapar inte intyget.
- Vid `versionskonflikt` hämtar klienten aktuell version och kontrollerar ändringen innan den skickar en ny begäran med ny version och ny nyckel. Ett PDF-byte påverkar bara intyget för det konto som importen redan är kopplad till.

## Fel och felsökning

Alla svar har headern `X-Request-ID`. Ett fel har samma ID som `forfragan_id` i JSON samt `fel.kod`, `fel.meddelande`, `fel.aterforsok` och vid fältfel `fel.falt`. Utgå från felkoden i klientprogrammet. Knyt supportärenden till förfrågans ID och undvik att logga personnummer, e-postadresser, PDF-innehåll, aktiveringslänkar och nycklar.

| HTTP | Felkod | Orsak och åtgärd |
| --- | --- | --- |
| `400` | `saknat_falt`, `ogiltigt_falt`, `ogiltigt_anrop` | Kontrollera obligatoriska fält, format, nyckel och att formuläret går att tolka. `fel.falt` pekar ut fältet när det är tillämpligt. |
| `400` | `ogiltig_pdf` | Filen kunde inte läsas som PDF. Exportera om intyget och validera filen. |
| `401` | `obehorig` | Nyckeln saknas eller avviker. Driftansvarig kontrollerar de monterade API-nycklarna på servern och hos klienten. |
| `404` | `import_hittades_inte`, `intyg_hittades_inte`, `sokvag_hittades_inte` | Kontrollera sparat import-ID och intern adress. Om ett sparat intyg har raderats hanterar driftansvarig ärendet via adminpanelen. |
| `405` | `fel_metod` | Kontrollera metod och sökväg. |
| `409` | `kontokonflikt` | Personnumret och e-postadressen kan inte kopplas entydigt till mottagarens konto. Kontrollera uppgifterna och be admin utreda befintliga konton vid behov. |
| `409` | `filnamn_finns` | Kontot har redan ett intyg med det filnamnet. Välj ett unikt filnamn för en ny import, eller använd `PUT` för att rätta den ursprungliga importen. |
| `409` | `ateranvand_nyckel` | Nyckeln används redan för ett annat innehåll eller anrop. Återsänd ursprungsanropet för att hämta dess resultat. |
| `409` | `versionskonflikt` | Intyget har en annan version. Hämta senaste versionen med `GET` och kontrollera ändringen. |
| `413` | `for_stor_uppladdning` | Formuläret inklusive PDF:n överskrider 50 MiB. Minska filstorleken. |
| `415` | `fel_innehallstyp` | Skicka `multipart/form-data` för `POST` och `PUT`. Filen ska ha ändelsen `.pdf` och skickas som `application/pdf`. Låt HTTP-klienten sätta formulärets avgränsare. |
| `422` | `pdf_blockerad` | PDF-skanningen blockerade filen. Kontrollera källfilen och ta fram en ny export från en betrodd källa. |
| `503` | `skanning_otillganglig`, `databas_otillganglig` | Gör om anropet med samma data och nyckel efter `Retry-After`, normalt 30 sekunder. Vid återkommande fel kontrollerar driftansvarig skanningen eller PostgreSQL. |
| `500` | `internt_fel` | Driftansvarig felsöker med förfrågans ID. Behåll nyckeln om samma anrop görs igen. |

Exempel på svaret när två rättelser använde samma förväntade version.

```json
{
  "forfragan_id": "4cfe64fe-2a19-4df4-9a7a-f802a48848c1",
  "fel": {
    "kod": "versionskonflikt",
    "meddelande": "Intygets version stämmer inte. Hämta aktuell version.",
    "falt": "forvantad_version",
    "aterforsok": false
  }
}
```

### E-poststatus

Använd `GET` för att följa aktiveringsmejlet efter en lyckad import. Ett fel i utskicket påverkar e-poststatusen. Kontot och intyget finns kvar.

| `epoststatus` | Betydelse och åtgärd |
| --- | --- |
| `koat` | Utskicket väntar. Vid tillfälliga fel görs nya försök efter 1, 5, 15 och 60 minuter räknat från föregående fel. |
| `accepterat_av_smtp` | SMTP-servern har tagit emot meddelandet. Mottagaren kan kontrollera skräpposten om mejlet dröjer. |
| `misslyckat` | Utskicket avslutades med en kod i `epostfel`. Se felsökningen nedan. |
| `ej_aktuellt` | Importen kräver inget aktiveringsmejl, exempelvis när intyget lades till på ett befintligt konto. |

- `smtp_anslutningsfel` eller `smtp_utskicksfel` innebär att driftansvarig behöver kontrollera e-postjobbets nätanslutning och SMTP-serverns drift.
- `smtp_konfigurationsfel` innebär att driftansvarig behöver kontrollera SMTP-inställningar och autentisering.
- `smtp_mottagare_avvisad` innebär att admin behöver kontrollera den sparade e-postadressen och SMTP-serverns svar.
- `smtp_osakert` visas med status `misslyckat` när SMTP-servern kan ha tagit emot mejlet utan att appen fått en bekräftelse. Detta gäller även utskick som var reserverade vid migrering 0029. Kontrollera leveransen hos SMTP-leverantören. Automatisk omsändning och nya försök från personvyn är spärrade vid osäkert utfall.
- `aktiveringslank_utgangen` innebär att länkens giltighetstid har passerat före utskick.

Om en pausad process återupptas efter den tio minuter långa reservationen kan
den återföra sitt eget jobb till kön när länken fortfarande är giltig och
processen vet att den aldrig påbörjade SMTP-anropet. Försöket räknas då inte.
En försenad bekräftelse från SMTP ger ingen automatisk omsändning.

Exempel på ett `200`-svar från `GET` för ett sparat intyg där utskicket har misslyckats.

```json
{
  "import_id": "2b6f91ee-2cd9-44f4-8bf5-3469c697144b",
  "intyg_id": 42,
  "version": 1,
  "konto_skapat": true,
  "epoststatus": "misslyckat",
  "epostfel": "smtp_anslutningsfel"
}
```

Vid ett bekräftat fel kan admin efter åtgärd välja **Skicka skapa-konto-länk** för det väntande kontot. Åtgärden köar ett mejl till kontots sparade e-postadress och gör tidigare länk ogiltig. Den nya länken gäller i 48 timmar från köningen och kan användas en gång. Mejlet visar när länken går ut. [Adminpanelen](ADMIN_PANEL.md#konton)

När admin ändrar e-postadressen för ett väntande konto från integrationen köas en ny aktiveringslänk automatiskt. Den tidigare länken blir ogiltig när ändringen sparas.

## Drift

Kör klienten i en container på samma Docker-värd. `intyg-api` och klienten delar ett separat internt nät. API:t saknar publicerad värdport och anslutning till `jk_tunnel_net`. E-postjobbet använder `worker_net` för utgående SMTP. Den publika webbappen visar sidan för att välja lösenord och kör databasmigreringarna före uppstarten av API:t och e-postjobbet.

På en ny installation skapar driftansvarig nätet och två separata slumpmässiga nycklar. Exemplen förutsätter Linux, befintlig `.env` och normal åtkomst till Docker. Behåll befintliga nyckelfiler vid uppdatering.

```bash
docker network create --internal jk_intyg_integration_net
docker compose -f docker-compose.yml -f docker-compose.integration.yml build app
app_gid=$(docker compose -f docker-compose.yml run --rm --no-deps app id -g app)
sudo install -d -m 0700 /etc/utbildningsintyg
sudo sh -ec 'umask 077; set -C; openssl rand -hex 32 > /etc/utbildningsintyg/intyg_api_key'
sudo sh -ec 'umask 077; set -C; openssl rand -hex 32 > /etc/utbildningsintyg/intyg_activation_key'
sudo chgrp "$app_gid" /etc/utbildningsintyg/intyg_api_key /etc/utbildningsintyg/intyg_activation_key
sudo chmod 0440 /etc/utbildningsintyg/intyg_api_key /etc/utbildningsintyg/intyg_activation_key
```

Montera samma API-nyckel läsbart för klientprocessen via klientens hemlighetskonfiguration. Webbappen och e-postjobbet får endast signeringsnyckeln, och klienten behöver endast API-nyckeln. Förvara nyckelfilerna utanför arbetskopian och Docker-byggkontexten. Lägg till nätet i klientens Compose-fil och behåll anslutningarna som klienten redan använder.

```yaml
services:
  klient:
    networks:
      - intyg_integration

networks:
  intyg_integration:
    external: true
    name: jk_intyg_integration_net
```

Sätt `BASE_URL` till den publika HTTPS-adressen i `.env` och kontrollera den befintliga SMTP-konfigurationen. Sätt `DEV_MODE=false` i produktion.

Vid nyinstallation, använd båda Compose-filerna och invänta webbappen
och API:t innan du startar jobbet för aktiveringsmejl.

```bash
docker compose -f docker-compose.yml -f docker-compose.integration.yml config --quiet
docker compose -f docker-compose.yml -f docker-compose.integration.yml build app expiry_reminder
docker compose -f docker-compose.yml -f docker-compose.integration.yml up -d --wait --wait-timeout 300 postgres app postgres_backup
docker compose -f docker-compose.yml -f docker-compose.integration.yml up -d --wait --wait-timeout 300 --no-deps intyg-api
docker compose -f docker-compose.yml -f docker-compose.integration.yml up -d --wait --no-deps intyg-aktiveringsmejl
```

Vid uppdatering, följ [ordningen för första uppdateringen](DEPLOYMENT.md#första-uppdateringen-från-tidigare-main).
Pausa importer, låt pågående utskick gå klart och kontrollera att inga
aktiveringsmejl väntar. Efter hämtning och kontroll av rätt Git-revision
kör du `python scripts/update_app.py --no-pull --integration`.
Uppdateraren startar aktiveringsjobbet sist. Vid
[återgång](DEPLOYMENT.md#återgång-till-tidigare-appbild) lämnas båda
integrationsprocesserna stoppade.

Verifiera integrationen efter varje uppdatering.

1. Kontrollera att API:t och webbappen är friska med `docker compose -f docker-compose.yml -f docker-compose.integration.yml ps`.
2. Kontrollera att `jk_intyg_integration_net` är internt och att API- och klientcontainern är anslutna. Testa `http://intyg-api:8080/health` från klienten samt ett API-anrop utan nyckel för att få `401`.
3. Kontrollera att `POST https://utbildningsintyg.se/internt/v1/intyg` ger `404`. Använd tom begäran utan nyckel eller personuppgifter för kontrollen.
4. Importera ett testintyg från klienten, följ e-poststatus med `GET` och öppna lösenordslänken på den publika webbplatsen. Kontrollera att testkontot ser intyget efter inloggning och att samma importanrop kan upprepas.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
