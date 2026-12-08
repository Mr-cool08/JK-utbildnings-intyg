# Leveransplan för adminpanelen

Huvudgrenen `origin/main` på `83b2ef8becc55c59e7ddda063a5cb6629b234550`
är utgångspunkt för `codex/adminpanel-fran-main`. Arbetet i den stängda
PR #535 ligger utanför leveransen. De synliga arbetschattarna har egna
worktrees från samma bas. Arbetschattarnas förändringar ska granskas och
integreras innan den gemensamma PR:en öppnas för slutgodkännande.

| Krav | Ansvar | Inventering av huvudgrenen | Status och verifieringsunderlag |
| --- | --- | --- | --- |
| 5, 6 A, 7–9 | Huvudchatten | Adminrutterna finns i Flask-appen. En miljöbaserad inloggning delar identitet och vanlig session. Äldre admin-API:er har blandat CSRF-skydd. | Individuella konton, tidsbegränsad återställning, stabila aktörs-ID:n och separat adminlayout. Riktade tester täcker också sökning, historik och sparade vyer. |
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

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
