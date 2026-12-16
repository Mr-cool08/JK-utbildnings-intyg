# Adminpanelen

Adminpanelen använder egna mallar, stilmallar och JavaScript. Publika
registreringssidor, privatkontots flöden och företagsportalens ordinarie flöden
använder sina befintliga gränssnitt.

## Arbetsytor

- **Översikt** visar antal aktiva användare de senaste 15 minuterna,
  dagens besökare, aktiverade privatkonton, företag och sparade intyg.
  Arbetskön visar antal ärenden per kategori. Åtgärder och namn visas
  i **Historik**.
- **Ansökningar, Konton och Företag** samlar uppgifter, beslut och beroenden i
  detaljvyer. Varje lista har ett eget sökfält. Under **Konton** kan du söka
  på namn, fullständig e-postadress eller internt ID. Ange hela adressen för
  att även hitta äldre konton med hashad e-post. Under **Företag** och
  **Ansökningar** kan du söka på organisationsnummer. Administrativa åtkomständringar
  bekräftas och revisionsloggas. Om en äldre företagsinloggning innehåller
  tabbar eller radbrytningar runt adressen kan den blockera en annan
  inloggning men ger ingen åtkomst. Granska ägarskapet och vilande kopplingar
  innan du rättar uppgifterna.
- **Ladda upp intyg** tar emot flera filer till ett befintligt konto.
  Resultatet visas per fil. Godkända filer sparas direkt och ett nytt
  försök med samma uppladdningskvitto hoppar över redan sparade rader.
- **Utskick och påminnelser** visar försök och resultat. Bekräftat återförsök
  arbetar med det sparade verksamhetsobjektet. För misslyckade mejl i
  aktiveringskön kan du göra ett manuellt återförsök när utskick till adressen
  är tillåtna. Om utskicket stoppas av mejlinställningarna innan det skickas
  finns försöket kvar när utskick tillåts igen. Påminnelseförhandsgranskningen
  använder jobbets urval utan att skicka meddelanden. Om ett raderingsbesked
  begärs kan resultatet följas i den administrativa historiken efter raderingen.
- **Påminnelser** låter dig spara hur många månader före utgångsdatum som
  intyg tas med. Ange ett positivt heltal. När du sparar uppdateras urvalet
  direkt. Inga mejl skickas och månadsschemat och dublettskyddet behålls.
  Granska det nya urvalet innan du bekräftar ett manuellt utskick.
- **Skapa företag** låter administratören lämna fakturakontakt, fakturaadress
  och fakturareferens tomma. I den publika företagsansökan krävs alla tre.
- **Faktureringsunderlag** visar aktuella personkopplingar och fakturauppgifter.
  Listan, detaljvyn och CSV-exporten räknar varje person en gång per företag.
  De använder företagsvyns regler för att avgöra vilket företag en äldre
  koppling tillhör.
- **Avancerat** visar driftobservationer och interna intygsimporter. Äldre
  generella skriv-API:er har spärrats. Rätta poster i respektive arbetsvy.

Använd de aktuella arbetsvyerna för ansökningsbeslut, intygsuppladdning,
kontoåtgärder och företagskopplingar. De äldre skrivvägarna för dessa
åtgärder svarar med HTTP 410 vid behöriga anrop. Generella skrivningar i de
avancerade tabellvyerna svarar med HTTP 405. Stoppa automatiska återförsök
och flytta arbetet till rätt vy innan uppgraderingen.

| Tidigare åtgärd | Arbetsvy |
|---|---|
| Besluta om en ansökan | Ansökningar |
| Ladda upp intyg | Ladda upp intyg |
| Visa, ändra eller ta bort ett befintligt intyg | Kontoinnehavaren gör detta på sitt privatkonto. Åtgärderna har tagits bort från adminpanelen. |
| Ändra konto eller skapa lösenordslänk | Konton |
| Följ upp återställningsmejl | Utskick |
| Hantera företagsinloggningar och kopplingar | Företag |

Kontrollera även externa klienter som använder `GET /verify_certificate/<personnummer>`
eller `POST /admin/api/intyg/verifiera`. Båda ger HTTP 410 vid behöriga anrop
och saknar direkt ersättning. Utan giltig adminsession leder GET till
inloggningen och POST ger HTTP 403. Fastställ ett nytt arbetssätt med
berörda klientägare före bytet. Planera för att både privatpersoner och
företagsanvändare kan behöva logga in på nytt. Prova åtkomst till ett
befintligt intyg med båda kontotyperna efter uppgraderingen.

## Standardkonton med intyg

Under **Konton** öppnar **Skapa standardkonto** formuläret på
`/admin/konton/nytt`. Båda uppladdningsvyerna stöder högst 20 filer
och 50 MB per begäran. Gemensam kategori, anteckning och giltighetstid kan
ändras per fil. Giltighet i år och månader räknas från uppladdningsdagen
i Stockholm. Om dagen saknas i slutmånaden används månadens sista dag.

Vid kontoskapande valideras alla rader och bilder konverteras till PDF
före säkerhetsskanningen. Fel visas på berörd rad. Formuläret använder
JavaScript för att behålla filerna i webbläsaren medan felet rättas.
Servern kontrollerar personnummer och e-postadress mot aktiva och väntande
privatkonton under samma lås som vid registrering.

Det väntande kontot, alla intyg, historikposten och ett utskick av typen
`private_activation` sparas i en enda transaktion. Först därefter görs
ett sändningsförsök. Intygen utlöser inga egna mejl. Bekräftelsen länkar
till kontots aktiveringsmejl under **Utskick**. Om sändningen misslyckas
finns kontot och intygen kvar för ordinarie återförsök och lösenordsval.
Flödet använder befintliga tabeller och kräver ingen ny migrering.

Webbläsartesterna i `tests/test_admin_certificate_forms_ui.py` använder
Playwright och Chromium. Installera dem i testmiljön med
`python -m pip install playwright` och `python -m playwright install chromium`.
Kör sedan `pytest tests/test_admin_certificate_forms_ui.py`. Testerna
använder en lokal testdatabas och sparar skärmbilder i pytest-katalogen.

## Administratörskonton

Första lyckade inloggningen med den befintliga driftens `admin_username` och
`admin_password` skapar det första databaskontot. Lösenordet måste innehålla
14–256 tecken och lagras hashat. Om längden är fel nekas inloggningen utan
att något konto skapas. Uppdatera i så fall driftens lösenord före första start.
När ett administratörskonto finns autentiseras alla administratörer mot
databasen. Efter verifierad övergång kan de äldre bootstrapuppgifterna tas
bort från driftskonfigurationen.

Aktiva administratörer kan hantera administratörskonton. Administratörstabellen
är skild från företagskonton och ett stabilt konto-ID följer varje åtgärd.
En separat framtida rolltabell kan bindas till samma ID. Alla aktiva
administratörer har samma behörighet i denna version.

Adminsessionen har en absolut giltighetstid på åtta timmar och kontroll av
aktiv status och kontoversion vid varje administrativt anrop. Ändringsanrop
kräver sessionens CSRF-token från formulär, JSON eller HTTP-header.

Lösenordsåterställningen använder en 30 minuter lång engångslänk med
lagrad digest och kontoversion. Standardursprunget är
`https://utbildningsintyg.se`. Använd `ADMIN_RECOVERY_ORIGIN` för en
alternativ HTTPS-adress. Lokal testkörning får använda en loopback-adress.
Skydda återställningsadressen med samma interna rutiner som andra administrativa
kontaktvägar.

## Lokal körning

`python app.py` lyssnar på loopback som standard. Vid prov från en annan
enhet kan utvecklingsservern bindas till en uttryckligt vald lokal
nätverksadress med `DEV_MODE=true` och `APP_DEV_HOST`.
På Render startar samma kommando Gunicorn på den port tjänsten anger. En
worker initierar databasen i sin egen process. Antalet trådar och serverns
tidsgräns följer produktionsbildens standardvärden.
På Render används HTTPS och sessionskakan har alltid flaggan `Secure`.
Förhandsvisningen med `DEV_MODE=true` visar testkonton för besökare.
Använd bara syntetiska data där och håll riktiga mejlutskick avstängda.
Flask-felsökaren och automatisk omladdning aktiveras bara vid lokal
loopbackbindning med `DEV_MODE=true`. Produktionsbilden använder också Gunicorn.
Varje Gunicorn-process i produktionsbilden använder en egen PostgreSQL-pool.

## Införande och återställning

1. Följ [ordningen för första uppdateringen](DEPLOYMENT.md#första-uppdateringen-från-tidigare-main).
   Verifiera aktuell PostgreSQL-backup och anteckna den körande Git-revisionen.
   [Provåterställ och testa att skapa ett företag](DEPLOYMENT.md#provåterställning-och-databasbyte)
   på en isolerad kopia före uppgraderingen, även om databasen redan nått 0038.
2. Låt pågående körningar av det schemalagda påminnelsejobbet och jobbet för
   interna aktiveringsmejl slutföras och pausa nya körningar. Uppdatera appen
   och jobben tillsammans i befintligt Compose-projekt. Behåll datavolymer,
   normala proxyvägar och driftens övriga inställningar. Låt `DEV_MODE` vara avstängt.
3. Databasen migreras vid uppstart. Logga in med det befintliga
   administratörskontot, registrera återställningsadressen och prova en extra
   administratör innan bootstrapuppgifter tas bort. Kontrollera att
   `schema_migrations` innehåller alla versioner till och med 0039.
4. Prova kontostatus, ansökningsbeslut, en intygsuppladdning, en
   påminnelseförhandsgranskning och ett kontrollerat utskick. Kontrollera
   det ordinarie backupjobbet separat. Granska mottagarna i `ADMIN_EMAIL`
   eftersom påminnelsejobbets avvikelserapport kan innehålla personuppgifter
   och intygsuppgifter. Starta sedan de schemalagda jobben med den nya revisionen.

Migrationerna 0026–0029 lägger till administrativ historik och separata
tabeller för identiteter, stödanteckningar, uppladdningskvitton, utskick och
påminnelsekörningar. Ett äldre aktiveringsärende som var reserverat vid
migreringen får status Osäkert. Kontrollera utskicket före ett nytt försök.

Migration 0030 gör att ett väntande privatkonto kan få en ny giltig
aktiveringslänk efter ett e-postbyte. Administratören startar bytet i
personvyn. Kontoinnehavaren behöver godkänna bytet och bekräfta den nya
adressen. När bytet sparas spärras den tidigare aktiveringslänken i samma
transaktion. Administratören kan därefter skicka aktiveringen från personvyn.

Nya väntande privatkonton får en unik aktiveringsgeneration. En nyregistrering
efter radering får en ny generation, så tidigare utskickade länkar förblir
spärrade. En befintlig äldre länk kan fortsätta fungera för sin ursprungliga
kontorad när adressen inte har ändrats. Kör samma nya revision i alla processer
som skapar privatkonton, även den interna intygsintegrationen.

Migration 0031 knyter påminnelseförsök till en beständig intygsidentitet.
Verifierbara leveransspärrar följer intyget. Tidigare leveransrader utan
säker intygskoppling ligger kvar i den äldre historiken. Migration 0032
skyddar uppladdningskvitton i SQLite när ett intyg raderas. I PostgreSQL
bryter den befintliga främmande nyckeln länken från kvittot vid radering.

Migration 0033 lagrar administratörers förslag till företagskopplingar.
Privatkontots översikt och administratörens person- och företagsvyer visar
50 förslag per sida. Med **Äldre kopplingsförslag** går det att nå tidigare
förslag utan att först fatta beslut om nyare förslag.
Migration 0034 lagrar ärenden för byte av e-postadress.

Migration 0035 skapar två tabeller för översikten. Räkningen börjar när
den nya versionen tas i bruk. `daily_visitors` innehåller datum och antal
webbläsarsessioner som har besökt publika sidor. Appen markerar dagens
datum i den befintliga sessionskakan och använder tidszonen i `APP_TIMEZONE`.
Besök under en giltig adminsession räknas inte. Antalet är en uppskattning.
Om flera flikar öppnas innan det första svaret har sparat dagens datum
kan samma session räknas flera gånger. Vi lagrar inga besökar-id:n.

`active_accounts` innehåller en pseudonym nyckel per aktivt privatkonto
eller företagsinloggning och en utgångstid. Vid ny aktivitet flyttas
utgångstiden fram. Kontot slutar räknas efter 15 minuter och utgångna
poster rensas vid nästa registrerade kontoaktivitet. Översikten hämtar
bara antalen.

Migration 0036 lägger till en ärendegeneration i `organization_link_requests`.
Nya och återöppnade förfrågningar får ett eget värde. Ett gammalt utskick kan
därför inte knytas till en ny förfrågan som råkar få samma radnummer.
Befintliga förfrågningar får sin identitet när ett beslut köas. Låt därför
pågående utskick gå klart före uppgraderingen. Äldre beslutsmejl utan säker
koppling till ett ärende finns kvar i historiken men kan inte skickas om.

Migration 0037 skapar `certificate_expiry_reminder_settings`. Förhandsgranskning,
manuella utskick och schemalagda utskick använder den sparade framförhållningen
även efter omstart eller uppdatering. Innan första sparningen gäller
`CERTIFICATE_EXPIRY_REMINDER_MONTHS` med sex månader som standard.

Migration 0038 lägger till `company_email_lookups`. Förbered gärna uppslagen
innan trafik släpps på, med samma databas och hashinställningar som appen.
Kör `python -m scripts.prepare_company_email_lookups` från projektroten eller
i appcontainern med följande kommando.

```bash
docker compose exec app python -m scripts.prepare_company_email_lookups
```

Kommandot behandlar 100 rader åt gången och kan köras om efter avbrott.
Det beräknar saknade eller ändrade uppslag för företagsinloggningar med
läsbar adress. Adresser lagras inte i klartext i uppslagstabellen. Första
körningen kan ta tid. Utan förberäkningen görs beräkningen vid behov.

Migration `0039_postgres_legacy_constraints` reparerar äldre PostgreSQL-tabeller
där tidigare migreringar registrerats trots att tabellregler saknas. Den lägger
till saknade standardvärden, nödvändiga `NOT NULL`-krav och unika nycklar för
bland annat `companies.orgnr`, `users.personnummer` och `id`. Befintliga rader
och standardvärden bevaras. Vid konflikt avbryts starten. Kontrollera berörda
rader mot backupen före omstart utan att radera några poster. I SQLite
registreras bara migreringsversionen.

Vid [återgång till äldre kod](DEPLOYMENT.md#återgång-till-tidigare-appbild)
behöver appen och utskicksjobben hanteras
tillsammans. En gammal revision använder sin tidigare inloggningsmodell
och behöver de tidigare bootstrapuppgifterna. Den kan även godta äldre
aktiveringslänkar som har spärrats genom en adressrättning. Håll då den
äldre aktiveringsvägen stängd tills berörda väntande konton har hanterats.
Pausa det äldre påminnelsejobbet tills utfallet i den nya
leveranshistoriken har kontrollerats, eftersom det gamla jobbet använder
den tidigare historiktabellen. Om databasåterställning behövs används en
kontrollerad backup med plan för verksamhetsdata som har tillkommit sedan
backupen skapades.

Personer med aktiva privat- eller företagssessioner behöver logga in igen efter införandet.
Inloggningen knyts då till kontots aktuella lösenordsversion. Ett redan öppet
kundformulär för att godkänna en företagskoppling behöver också öppnas igen.
Godkännandet bekräftar den organisation och inloggning som visas i formuläret. Ett borttaget företagskonto förlorar åtkomst även om
samma adress senare används i en ny inloggning. Åtkomstloggarna i Gunicorn
och vid lokal serverstart innehåller metod, status och tid. Flask utelämnar aktiverings- och
återställningslänkarnas hemliga värden även vid fel.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
