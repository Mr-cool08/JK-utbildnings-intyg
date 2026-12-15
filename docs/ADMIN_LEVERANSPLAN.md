# Leveransplan för adminpanelen

Huvudgrenen `origin/main` på `83b2ef8becc55c59e7ddda063a5cb6629b234550`
är utgångspunkt för `codex/adminpanel-fran-main`. Arbetet i den stängda
PR #535 ligger utanför leveransen. De synliga arbetschattarna har egna
worktrees från samma bas. Arbetschattarnas förändringar ska granskas och
integreras innan den gemensamma PR:en öppnas för slutgodkännande.

| Krav | Ansvar | Inventering av huvudgrenen | Status och verifieringsunderlag |
| --- | --- | --- | --- |
| 5, 6 A, 7–9 | Huvudchatten | Adminrutterna finns i Flask-appen. En miljöbaserad inloggning delar identitet och vanlig session. Äldre admin-API:er har blandat CSRF-skydd. | Individuella konton, tidsbegränsad återställning, stabila aktörs-ID:n och separat adminlayout. Riktade tester täcker också historik och översiktens uppföljningslistor. |
| 6 B, C, D, G, H | Personer och företag, `01a25631-0ccd-7313-916d-2be8e5145660` | Befintliga ansökningar, separata konton och relationer samt fakturafrågor. Saknar samlad administrationsdetalj och stödanteckningar. | Detaljvyer, beslut, kontaktändringar, kontoradering, kopplingar och fakturaunderlag. Migration 0027 lägger till stöd för arbetsvyerna. |
| 6 E och intygsbatch under 8 | Intyg och uppladdning, `01a25631-c5a1-7792-8fb9-f99496f967c3` | Befintlig filskanning, PDF-tjänst, kategorier och metadata. Äldre adminflöde har delvis annan validering än ordinarie uppladdning. | Skyddad intygshantering, delresultat, säkert återförsök och spårad aktivering. Migration 0028 lägger till kvitton för uppladdningar. |
| 6 F och omsändningar under 8 | Utskick och påminnelser, `01a25632-062b-75a1-a6c9-72e5ee8c8614` | SMTP-tjänst, intern aktiveringskö och påminnelseskript finns. Gemensam spårning saknas för flera utskick. | Utskickshistorik, bekräftade återförsök och förhandsgranskning med ordinarie påminnelseurval. Migration 0029 lägger till körningshistorik. |
| 6 I, 9 | Huvudchatten | Avancerat visar råa tabelloperationer. Internt intygs-API och separat backupjobb finns. | Driftinformation, importöversikt, skyddade rättningsflöden och explicit status när en uppgift saknas. |
| 10–12 | Huvudchatten | CI kör pytest och mypy för Python 3.10–3.15. Produktionsavbildningen byggs separat. | Baslinjen på den rena huvudgrenen gav 950 godkända utan överhopp när Docker var tillgängligt, inklusive produktionsbygget. [PR #536](https://github.com/Mr-cool08/JK-utbildnings-intyg/pull/536) redovisar commit och resultat för den integrerade leveransen. |

Den oberoende granskningen i arbetschatt
`01a2564a-a817-7b42-bb32-e45847de0df8` kontrollerar åtkomst, äldre
skrivvägar, databasmigrering, utskick och berörda kundflöden. Uppgradering
från huvudgrenens schema och upprepad uppstart har provats på PostgreSQL 16
med syntetiska konton, PDF-filer och historik.

## Uppföljning av den integrerade versionen

Arbetschattarnas ändringar har integrerats i den gemensamma leveransgrenen.
Den lokala sviten körs med Docker och en isolerad PostgreSQL 16-databas.
Slutrevision, testresultat, oberoende granskning och syntetiska skärmbilder
redovisas i PR #536 för den publicerade committen.

| Krav | Ansvar | Integration och verifiering |
| --- | --- | --- |
| 6 C–D, scenario 5–7 | Personer och företag | Bekräftat företagsbyte, organisationsavgränsad åtkomst och återanslutning av fristående företagsinloggningar. Förhandsvisning, listor och skrivningar använder verifierade äldre företagsreferenser. Tillägg och flytt prövar mottagarens aktuella medlemskap och avslutar motsvarande väntande förfrågan. Äldre e-postkomplettering återställs helt vid konflikt. |
| 6 E, scenario 3–4 | Intyg och uppladdning | Intygsversion, bevarade kategorier, dubblettvarning och säkert återförsök. Uppgradering 0032 provad tillsammans med leveransspärrar och bevarade data. |
| 6 F, manuellt urval och dublettskydd | Utskick och påminnelser | Bekräftelse visar hela urvalet. Migration 0031 och bevarade spärrar provade med ett tidigare registrerat utskick. |
| 6 C och F, scenario 1 och 7 | Aktivering och utskicksmottagare | Migration 0030 och spärrade länkar efter adressrättning, radering och nyregistrering. Mottagare valideras mot aktuell konto- och organisationsstatus. |
| 6 G, 7 | Huvudchatten | Faktureringslänkens antal och lista använder samma urval. Återställningsmejlens giltighet och kända SMTP-utfall verifierade i riktade tester. |
| 10–12 | Huvudchatten och Oberoende granskning | Kör hela sviten, migrationsproven, produktionsstarten och GitHub-kontrollerna på slutcommitten. Den PR-specifika Codacy-avvikelsen gäller den uppmätta komplexitetsökningen. |

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
