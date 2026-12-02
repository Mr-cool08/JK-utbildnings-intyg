# Adminpanelen

Administratören loggar in via `/login_admin` och öppnar arbetsytan via `/admin`. [Användarguiden](../admin.md) beskriver arbetsstegen. [Täckningsmatrisen](ADMIN_TACKNING.md) redovisar funktioner, kontroller och verifiering.

## Arkitektur

`functions/admin_panel/` registrerar Flask Blueprinten `admin`. Modulerna har HTTP- och mallansvar för respektive område. Affärsregler och databasoperationer ligger i `functions/` och delas med publika flöden eller internt API där kontrakten kräver det. Jinja-mallarna ärver `admin_base.html`. JavaScript använder samma sessionsbundna CSRF-token som serverrenderade formulär.

## Administratörsidentitet och migrering

1. Behåll `admin_username` och `admin_password` vid första starten med den nya koden. Logga in med de befintliga uppgifterna på HTTPS-ingången. Första godkända inloggningen skapar kontot med stabilt ID och en envägshash av lösenordet. En databasmarkering stänger därefter vägen via miljövariablerna.
2. Öppna **Administratörer**, fyll i första kontots återställningsadress och registrera personliga konton för övriga administratörer. Verifiera inloggning och återställning med en kontrollerad testadress före produktionsövergången. Tidigare delade adminsessionscookies kräver ny inloggning.
3. Bevara databas och revisionshistorik vid driftsättning. När det första databaskontot är verifierat styrs inloggning och återställning genom databaskontona. Den tidigare miljöuppgiften kan tas bort enligt driftmiljöns konfigurationsrutin.

Samtliga aktiva administratörer har samma fullständiga åtkomst. Den centrala Blueprint-kontrollen hämtar en serververifierad `AdminActor` med stabilt ID och aktuell sessionsversion. En framtida behörighetsmodell kan använda detta ID som relationsnyckel. Objekt och åtgärder har idag ett gemensamt administratörsskydd. Inaktivering av sista aktiva konto avvisas under ett gemensamt transaktionslås.

Nya revisionsposter knyts till konto-ID och har en ögonblicksbild av namn och användarnamn. När en historisk rad bara innehåller den tidigare textreferensen behålls den. Konton inaktiveras och behåller sin identitet i revisionen. Vid inaktivering eller lösenordsbyte upphör tidigare administrationssessioner att gälla. Återställningslänkar är tidsbegränsade, används en gång och knyts till aktuell sessionsversion. Återställningar via inloggningssidan ger samma svar oavsett kontostatus.

En återställningsbegäran från inloggningssidan behandlas i webbprocessens begränsade kö. Vid en omstart medan begäran väntar kan användaren begära en ny länk. En utfärdad återställningslänk och dess utskicksutfall lagras i databasen.

Publika URL:er och de befintliga administrativa sid-URL:erna fungerar vidare. Det tidigare GET-uppslaget `/verify_certificate/<personnummer>` ersätts av POST `/admin/api/intyg/verifiera` med personnummer i JSON och CSRF-token i headern. Äldre länkar till `/logout` öppnar utloggningsbekräftelsen när en administratör är inloggad.

## Administrativa kontrakt

| Flöde | Kontroll |
| --- | --- |
| Ansökningsbeslut | Gamla och nya anrop avgör ärendet via samma tjänst. Ett villkorat tillståndsbyte, kontoförändringen och revisionen ingår i samma transaktion. E-postförsöket registreras efter beslutet. |
| Standardkonton | Skapande använder samma identitets- och e-postlås som intygsimporten. Aktiva konton får en sessionsversion. Spärrning, rättelse och använd återställning gör äldre sessioner ogiltiga. |
| Intyg | Uppladdning validerar hela satsen och sparar filer, eventuell registrering och revision atomiskt. PDF-byte för ett importerat intyg använder den befintliga versionskontrollen. Raderade importer behåller sin importreferens. |
| Företag | Organisation och kontomedlemskap har separata livscykler. Ytterligare konton väljer sin identitet med e-post vid inloggning. Äldre organisationsnummerbaserad inloggning fungerar för det befintliga primärkontot. |
| Avancerat | Schemats projektion är uttryckligen tillåten. Listor är sidindelade. Textuppslag sker via skyddad POST. Skrivningar tar en radrevision och loggas i samma transaktion. Generell infogning och radering kan inte utföras här. |
| E-post | Inga aktiverings- eller återställningstoken returneras från de nya administrativa arbetsflödena. Historiken registrerar köat, accepterat av SMTP, misslyckat, avstängt eller okänt utfall. |

## Utgångspåminnelser och importer

**Påminnelser** visar slutdatum, senaste registrerade SMTP-acceptans och mottagare som behöver följas upp. Ett bekräftat utskick för ett enskilt berättigat intyg använder samma mottagarurval och kontroller som det schemalagda jobbet. Schemalagda och manuella körningar delar lås. Ett nytt försök hoppas över för mottagare där utskicket för intyget redan har accepterats den aktuella perioden.

Framförhållning och paus kan sättas i jobbet från adminpanelen. `CERTIFICATE_EXPIRY_REMINDER_MONTHS` används som standard fram till dess att en inställning sparas. `CERTIFICATE_EXPIRY_REMINDERS_ENABLED` krävs fortfarande för att tillåta utskick i miljön. Schema och dubblettskyddets extra tidsintervall anges i driftmiljön.

**Integrationer** visar importer och aktuella versioner, tillhörande intyg och mottagare, aktiveringsstatus samt sammanställda nya fel. En administrativ PDF-ersättning följer samma versionskontroll som ett internt API-anrop. Importhistoriken bevaras efter explicit radering av intyget. Se även [dokumentationen för interna intygs-API:et](INTERNT_INTYGS_API.md).

## Databas och migrationsordning

Använd applikationens `run_migrations()` via vanliga uppstartsflödet. Migreringarna lägger till kontospärr och sessionsversion, intygskatalog, företagskontolivscykel, påminnelseuppföljning, administrativa utskicksförsök, importerad felstatistik och verksamhetsinställningar. Befintliga intygskategorier behåller sina identifierare och får sorteringsordning från den tidigare katalogen. Inaktiva kategorier kan fortfarande visas på historiska intyg.

Migration `0033` skapar individuella administratörskonton och lägger till spårbar identitet på nya revisionsposter. Migration `0034` skapar lagring för engångsåterställning av administratörslösenord. Konfigurera `BASE_URL` till webbplatsens publika HTTPS-adress för återställningsmejl. Se till att driftens åtkomstloggar maskerar tokenbärande länkar under `/login_admin/aterstallning/`.

Om en återgång kräver en äldre version med delad inloggning håller driftansvarig den administrativa ingressen stängd tills det äldre autentiseringsflödet och dess uppgifter har säkrats. Behåll tabeller, konton och revisionshistorik från den nyare versionen vid återgången.

Starta ny kod först mot en kopia av relevant historiskt schema med anonymiserade uppgifter. Kör testsviten och kontrollera att migreringarna går att köra igen. Säkerhetskopiera produktionsdatabasen enligt ordinarie rutin före driftsättning och verifiera att säkerhetskopian är läsbar. Sätt aldrig `DEV_MODE=true` i produktionsmiljön. Administrativ inloggning i produktionsläge kräver webbplatsens HTTPS-ingång för säkra cookies.

Efter driftsättning ska driftansvarig kontrollera hälsosidan, admininloggningen, Översikt, en ofarlig läsning från varje arbetsvy och fortsatt tillgänglighet för det interna API:et. Stäm av bakgrundsjobben i Systemstatus. Låt det befintliga schemat och miljöreglagen styra påminnelsejobbet. Vid en återgång kan de additiva kolumnerna och tabellerna finnas kvar. Bedöm registrerade förändringar och bevara historiken före en eventuell databasåterställning.

## Verifiering

Kör `pytest -n auto` och `mypy app.py functions services`. På en Windows-arbetsstation där den globala mypy hämtar fel stubs kan du köra `mypy --python-executable .venv\Scripts\python.exe app.py functions services`.

Sätt `TEST_ADMIN_POSTGRES_URL` för en disponibel PostgreSQL-instans på loopback när du kör de PostgreSQL-specifika testerna. Testfixturen skapar en unik testdatabas per test och tar bort den efteråt. Anslutningen behöver tillåta `CREATE DATABASE`. SQLAlchemy-URL:en får inte peka på en delad utvecklings- eller produktionsserver.

Webbläsarscenarierna i `tests/browser/` kör mot en lokal Flask-instans med en isolerad testdatabas. Använd syntetiska konton, PDF-filer och organisationer. Stäng av SMTP eller anslut en verifierad lokal testtransport. Se [det interna API-kontraktet](INTERNT_INTYGS_API.md) och [säkerhetsdokumentationen](SECURITY.md) för gränserna mellan arbetsytorna.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
