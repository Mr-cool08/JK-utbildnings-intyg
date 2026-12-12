# Guide för adminpanelen

## Översikt och sökning

Översikten länkar till ansökningar, väntande aktiveringar, fakturauppgifter
och utskick som behöver följas upp. Sparade vyer finns på
översikten för ditt eget administratörskonto.

Använd sökrutan för att hitta privatkonton, företag och ansökningar. Sök ett
privatkonto på namn, e-post eller internt ID. Kontrollera namn och kontostatus
innan du väljer vad du vill göra.

## Handläggning

Granska kontakt- och fakturauppgifterna i ansökans detalj innan du beslutar.
Beslut, kontots aktivering och mejlets utfall visas var för sig. Ett
utskicksfel efter beslut hanteras i Utskick.

Öppna privatkontot för att uppdatera namn, begära adressändring eller skicka
en lösenordsåterställning. Kontoinnehavaren godkänner adressbytet och bekräftar
den nya adressen. Återställningen går till den tidigare verifierade adressen
fram till dess.

Öppna företagskopplingarna från privatkontot eller företagsdetaljen.
När du anger ett privatkontos interna ID i företagsvyn, välj Visa privatkonto.
Kontrollera namnet och företagets portalinloggning innan du skickar förslaget.
Nya kopplingar och flyttar väntar på att privatkontots innehavare godkänner
dem i sin översikt. Vid en flytt har det tidigare företaget åtkomst tills
innehavaren godkänner flytten. Du kan ta bort en koppling direkt. När
privatkontot redan har begärt en koppling räcker det att du godkänner
förfrågan för det företag som valdes. När företagets portalinloggning
tas bort avslutas väntande förfrågningar från privatkonton till företaget.

Läs varningen i privatkontots detaljvy innan du bekräftar att kontot ska
raderas. Raderingen tar även bort uppgifter och intyg som hör till kontot och
avslutar företagens åtkomst till intygen.

## Ladda upp intyg

Välj ett befintligt privatkonto och kontrollera mottagarens namn och interna
ID. Sätt kategori och övriga uppgifter för varje fil. Efter uppladdningen
visas resultat per filrad. Använd samma formulär för att försöka igen med
filer som behöver rättas.

## Utskick och påminnelser

Ett accepterat utskick betyder att SMTP-servern kvitterade meddelandet.
Granska mottagare och aktuell åtgärd före återförsök. Vid okänt utfall behöver
det tidigare försöket kunna bedömas i driftmiljön.

Påminnelser visar tidigare körningar och totalsiffror för det aktuella
urvalet. Kontrollera uppgifterna innan du bekräftar en manuell körning.

## Faktureringsunderlag

Fakturaunderlaget bygger på de registrerade personkopplingarna vid
rapporttillfället. Öppna företagsraden för att se vilka kopplingar som ingår
och komplettera fakturauppgifter där underlaget visar en brist.

## Administratörer och drift

Registrera en återställningsadress för ditt administratörskonto. Kontots
återställningslänk gäller i 30 minuter. Inaktivering, lösenordsåterställning och
ändring av profilen påverkar befintliga adminsessioner.

Historiken visar registrerade administrativa åtgärder. Äldre händelser kan
sakna konto- eller objektreferens. Avancerat visar tillgängliga observationer
om databasen, påminnelsekörningar och interna importer. Kontrollera
säkerhetskopieringens senaste resultat i driftmiljön.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
