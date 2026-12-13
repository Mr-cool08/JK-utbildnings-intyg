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

## Skapa standardkonto

1. Öppna **Konton** och välj **Skapa standardkonto**.
2. Ange namn, personnummer och e-postadress. Kontrollera adressen noga.
   Om personnumret eller adressen redan tillhör ett aktivt eller väntande
   privatkonto behöver du öppna det befintliga kontot.
3. Klicka på **Välj filer** om du vill lägga till intyg. Du kan också lämna
   avsnittet tomt.
4. Välj **Skapa konto och skicka aktiveringsmejl**. Kontrollera antalet
   sparade intyg och mejlets status i bekräftelsen.

Om en fil underkänns sparas varken kontot eller intygen. Rätta uppgifterna
på den markerade raden, byt fil eller ta bort den. Med JavaScript aktiverat
ligger resten av filerna kvar så länge du har formuläret öppet.

Användaren får ett enda aktiveringsmejl, väljer lösenord via länken och
ser alla intyg vid första inloggningen. Om mejlet inte går fram finns
kontot och intygen kvar. Välj **Öppna Utskick** i bekräftelsen för att
granska försöket och vid behov skicka igen. Skapa inte om kontot.

## Ladda upp intyg

I båda formulären kan du markera flera filer samtidigt med **Välj filer**.
Välj högst 20 filer i PDF, PNG eller JPG. Hela uppladdningen får vara högst
50 MB. Bilder konverteras automatiskt till PDF.

Ange en kategori under **Gemensamma uppgifter** eller välj en på varje
filrad. Välj ingen utgångstid, ett exakt datum eller antal år och månader
från uppladdningsdagen. Du kan ändra varje rad för sig. Anteckningen visas
för användaren och får innehålla högst 300 tecken. Markera **Egen anteckning**
och lämna fältet tomt om en fil ska sakna den gemensamma anteckningen.
Med **Byt fil** eller **Ta bort** ändrar du bara den valda raden.

För ett befintligt konto väljer du **Ladda upp intyg** och kontrollerar
mottagarens namn och interna ID. Här sparas de godkända filerna även om
andra filer underkänns. Granska resultatet och välj bara de återstående
filerna när du försöker igen i samma formulär.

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
