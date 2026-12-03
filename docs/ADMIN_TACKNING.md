# Administrativ täckning

## Etapper

1. Grundskydd, Blueprint, navigering, personnummer, intygsuppladdning och tabellbyte.
2. Dagliga arbetsflöden för översikt, ansökningar, standardkonton och intyg.
3. Företag, kopplingar, fakturering, kategorier, e-post, påminnelser, integrationer, datakvalitet och inställningar.
4. Avancerat, revisionshistorik, systemstatus, dokumentation och samlad verifiering.
5. Individuella administratörskonton, migrering av befintlig inloggning, spårbar identitet i revisionen samt regressionskontroll av samtliga tidigare arbetsflöden.
6. Sammanhållen adminlayout, prioriterad information i täta listor, återgång till filtrerade resultat, senaste administratörsinloggning samt webbläsargranskning på dator, surfplatta och mobil.

## Täckningsmatris

| Område | Tidigare hantering | Administrativ arbetsvy och kontroller | Status och verifiering |
| --- | --- | --- | --- |
| Översikt | Adminstart med senaste loggposter | Verksamhetsvärden, länkade arbetslistor för väntande ärenden, giltighet, register och utskicksfel. | Implementerad. Syntetiska räknevärden, navigation och responsivitet kontrollerade via Flask och webbläsare. |
| Ansökningar | `application_requests` med två beslutsspår | Sökning, filtrering, komplett ärendedetalj, ändring före beslut, gemensamt beslut, motivering och omsändning. Villkorat tillståndsbyte och logg i samma transaktion. | Implementerad. Båda anropsvägarna, verklig konkurrens i PostgreSQL, rollback och beslut i webbläsare. |
| Standardkonton | Konton skapades huvudsakligen i samband med intyg. | Fristående registrering, lista, uppgifter, intyg, kopplingar, spärr, återaktivering, kontrollerad radering, rättelse och revision. | Implementerad. Testad aktivering, lösenordsåterställning, gamla sessioner, identitetsrättelse, PostgreSQL-konkurrens och kontoåtgärder i webbläsare. |
| Intyg | Uppslag via personnummer och PDF-hantering i separata formulär. | Sökbar lista med giltighetsintervall, detalj, PDF-förhandsvisning, redigering, atomisk satsuppladdning, binärersättning, radering och kontrollerad mottagarrättelse. | Implementerad. Datumfiltrets båda gränser och återgång från detaljen kontrollerade i webbläsare. PDF- och metadataflöden testade i webbläsare samt PostgreSQL-test av importkonflikter, versionsbyte och bevarade ID:n. |
| Företag och företagskonton | Manuellt konto kunde sakna organisationskoppling. | Organisation, uppgifter, flera konton, fakturauppgifter, kontostatus, äldre medlemskap och flytt med konsekvenskontroll. | Implementerad. Testad äldre inloggning, kontoaktivering, flera konton, sessioner, företagsändringar, webbläsare och PostgreSQL-konkurrens. |
| Kopplingsförfrågningar | Användarportalerna hanterade förfrågningar. Byte använde kompensationslogik. | Sökning, väntande och tidigare ärenden, avbrytande och åtkomständringar med bekräftelse och motivering. | Implementerad. Samtidigt beslut, byte, rollback och historik verifierade på PostgreSQL, SQLite och i Chrome. |
| Fakturering | Deduplicerad översikt i en öppen databasanslutning. | Organisation, fakturauppgifter, antal konton, aktiveringsstatus, unikt antal anslutna och CSV. | Implementerad. Testad deduplicering, ofullständiga uppgifter och export i webbläsare. |
| Kategorier | Kodkatalog och historisk aliasmigrering. | Databaskatalog med stabil identifierare, namn, sortering, aktivering och antal intyg. Omklassning görs från intygets arbetsvy. | Implementerad. Testad migrering, ändring utan omstart, aktiv validering och fortsatt historisk visning. |
| E-post och aktivering | SMTP och intern aktiveringskö med begränsad gemensam uppföljning. | Skyddad historik, felkategori, tidsstämpel, försök, säkra kontoreferenser och omköning. | Implementerad. Verifierade statusar med isolerade transporttester och separata utfall för sparad verksamhetsåtgärd och SMTP. |
| Påminnelser | Schemalagt jobb och utskicksmarkering i intygsposten. | Datum-, företags- och kategorifilter, sparad period, paus, skyddat individuellt utskick samt körningsstatus. | Implementerad. Testad inställning i webbläsare och PostgreSQL-lås som håller schemalagd och manuell körning samordnad. |
| Interna importer | Internt API med separata import- och operationsregister. | Läsbar importöversikt med sökning, version, mottagare, aktiveringsstatus, aggregerade fel och bevarade ID:n. | Implementerad. Verifierad intern API-regression, samtidighet på PostgreSQL och importsökning i webbläsare. |
| Datakvalitet | Spridda verktyg och databaskontroller. | Diagnoser för äldre e-post, identitetskonflikter, saknade företags- och fakturauppgifter, föräldralösa intyg/kopplingar, kategorier och importreferenser. Länkar till berörda arbetsvyer. | Implementerad som läs- och rättelseflöde per post. Flask-tester verifierar vyn tillsammans med berörda konto-, intygs- och företagsflöden. |
| Systemstatus | Hälsosida, driftloggar och separata jobb. | Skrivskyddad översikt med DB-kontakt och senaste observerade resultat från e-post, aktiveringar, påminnelser och importer. Oobserverad status visas som okänd. | Implementerad. Verifierad i isolerad app. Status för produktionsmiljön behöver verifieras i ordinarie driftsättning. |
| Inställningar | Kod och miljövariabler. | Validerad supportadress, kategorier och påminnelseparametrar. Inställningsändringar revisionsloggas. | Implementerad. Ändrad supportadress verifierad i den publika sidan och påminnelseändring i webbläsare. |
| Avancerat | Generiska ändringar och hela tabeller. Sena svar kunde byta schema och rad. | Explicit dataprojektion, rad-ID, skyddad textsökning, sidor, sortering, radrevision och transaktionell logg. | Implementerad. Verifierad serverkontroll, parallella skrivningar med PostgreSQL och omkastade svar i webbläsaren. |
| Revisionshistorik | Senaste poster på adminstartsidan. | Separat skrivskyddad vy med tid, administratör, typ, område och säkra postreferenser. | Implementerad. Verifierad filtrering, skyddade fält, revisionsrollback och normala administrativa åtgärder. |
| Administratörskonton | Delade inloggningsuppgifter i miljövariabler. | Individuella konton med stabil identitet, samma administrativa åtkomst, lösenordsåterställning och skydd för sista aktiva kontot. | Implementerad. Verifierad första inloggning, två individuella sessioner, historik efter namnändring och inaktivering, parallell inaktivering i PostgreSQL och återställning över lokal STARTTLS. |
| Guide | Äldre guide för tidigare rutter och verktyg. | Arbetsstegen grupperas i expanderbara avsnitt på en egen guidesida och dokumenteras i versionshanterad Markdown. Jinja kodar filens text innan den visas. | Webbläsargranskning av `/admin/guide` ingår i layoutkontrollen. |

## Tvärgående acceptanskontroller

| Krav | Kontroll | Testunderlag |
| --- | --- | --- |
| Sammanhållen visuell design och responsivitet | Gemensamma adminstilar för navigering, fält, knappar, tabeller, status och återkoppling. Mobila rader har namngivna fält. Bredare tekniska tabeller kan skrollas i sin region. | `tests/browser/run_admin_layout_review.py` kör representativa arbets-, detalj- och kontovyer i Chrome med bredderna 1440, 820, 390 och 320 pixlar. Scenariot kontrollerar fältetiketter, fältstorlek, dokumentets horisontella skroll, dialog och adminmeny. |
| Återgång till listans arbetsläge | Listor skickar söktext från skyddade formulär, detaljvyer visar en återlänk och åtgärdsomdirigeringar bevarar tillämpade filter. | Flask- och webbläsarscenarier för konton, administratörer, ansökningar, intyg, företag, fakturering och uppföljning. `tests/test_admin_list_context.py` kontrollerar kryptering, sessionstillhörighet, vygräns och giltighetstid. |
| Stora listor | Administratörslistan och de löpande ärendelistorna använder begränsade databasfrågor. Mer detaljerade uppgifter nås från respektive objekt. | List- och sorteringstester med fler poster än en sida, samt mätning av administratörslistan med syntetiska 20 000 konton. CSV-export medvetet omfattar hela det valda fakturaunderlaget. |
| Första konto och senaste användning | Den ursprungliga migrerade administratören skapar flera individuella konton. Kontolistan visar skapelsedatum och senast lyckad inloggning. Detaljen visar senaste registrerade aktivitet för kontots stabila revisionsidentitet. | `tests/browser/admin_administrator_scenarios.py` provar första inloggning, två nya konton och deras egna sessioner. SQLite- och PostgreSQL-tester granskar migration och transaktioner. |
| Visuell avgränsning | Adminstilar laddas från adminens grundmall. | Layoutscenariot kontrollerar att startsida, publik inloggning och företagsansökan saknar adminens stilmall och arbetsyteklass. |
| Servervalidering och skyddad felåterkoppling | Äldre kontoåtgärder avvisar felaktiga fälttyper. Avancerat ger en generell feltext vid oväntade fel från tjänstelagret och visar vägledande texter vid valideringsfel. | Riktade HTTP-tester kontrollerar JSON-fälttyper, svenska feltexter och att interna feldetaljer stannar på servern. |
| Återställningar i revisionshistoriken | Både utfärdad och genomförd administratörsåterställning kan sökas fram med målkontots ID. | HTTP-test med utfärdande, användning av engångslänk, namnändring och sökning efter målkontot i revisionshistoriken. |
| Åtkomst till intygsfiler och fakturaexport | Förhandsgranskning och nedladdning av intyg samt export av fakturaunderlag tillskrivs den inloggade administratören. | HTTP-tester kontrollerar konto-ID, intygsreferens och filter för fakturaexport. HEAD-anrop som bara begär metadata skapar ingen post om överföring. |

## Historik och driftgränser

Rättelse av mottagare för importerade intyg kräver samordning med integrationen vid källan. Importreferenser för raderade PDF-filer behålls för spårbarhet och idempotens. Historik för företagsförfrågningar som äldre versioner tog bort börjar med de nya registreringarna. SMTP-status beskriver serverns kvittens. Den publika webbplatsens e-posttransport och Quicksand-instans kontrolleras i respektive driftmiljö.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
