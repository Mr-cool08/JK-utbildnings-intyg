# Hur man administrerar systemet

## Börja i Översikt

Översikten visar registerstorlek, väntande ärenden, intygens giltighet och de senaste administrativa åtgärderna. Klicka på en rad för att öppna arbetslistan. På mobil öppnar du navigeringen med **Meny**. Vyn du arbetar i är markerad i menyn.

Använd sökning och filter för att minska resultatlistan. Om listan har flera sidor använder du **Föregående** och **Nästa**. Öppna en rad för att hantera uppgifterna där. Återlänken från detaljen tar dig tillbaka till samma lista med tillämpad sökning och filter. Öppna expanderbara avsnitt när du behöver fler filter eller uppgifter.

## Granska en ansökan

Öppna **Ansökningar** och välj ett ärende. Kontrollera namn, kontakt- och fakturauppgifter. Väntande ansökningar kan kompletteras innan beslut. Godkänn eller avslå och bekräfta att du har granskat uppgifterna. Vid avslag anger du en motivering. På ärendesidan visas utfallet och uppgifterna om beslutet.

Ett sparat beslut gäller även när ett mejl misslyckas. Använd omsändningen i ärendet när den är tillgänglig. Du ser om ett försök har accepterats av e-postservern eller behöver följas upp.

## Hantera ett standardkonto

Öppna **Standardkonton**, sök efter namn eller e-post och öppna kontot. På detaljsidan ändrar du uppgifter, ser intyg och kopplingar samt skickar aktiverings- eller återställningsmejl. Du kan också skapa ett konto från listan och aktivera det senare.

- **Spärra kontot** avslutar befintliga sessioner och hindrar inloggning och aktivering. Efter **Återaktivera kontot** loggar användaren in på nytt.
- **Rätta personnummer** gäller ett bekräftat aktivt konto för samma person. Pågående sessioner och återställningslänkar upphör. Om kontot har importerade intyg behöver rättelsen samordnas med den interna integrationen.
- **Radera konto** tar bort intyg, kopplingar och ansökningar för kontot. Importreferenser finns kvar för spårbarhet. Läs konsekvenserna och bekräfta på detaljsidan.
- När e-postadressen visas som en äldre referens anger du den aktuella adressen med **Spara kontouppgifter**. Särskilda äldre referenser finns i **Kontoverktyg och äldre e-postreferenser**.

## Hantera intyg

Öppna **Intyg** för att söka och filtrera. Välj ett intyg för förhandsvisning, nedladdning och redigering. Använd **Ladda upp intyg** och välj kategori per fil. Hela satsen sparas först när alla filer och mottagaruppgifterna har godkänts.

Ett PDF-byte bevarar intygets ID. För importerade intyg behöver du kontrollera den aktuella versionen. För rättelse av mottagare anger du den bekräftade mottagarens uppgifter och en motivering. Importerade intyg behåller sin ursprungliga mottagarreferens i integrationen och behöver samordnas med den vid en sådan rättelse.

## Företag, kopplingar och fakturering

Öppna **Företag** och välj en organisation. Där hanterar du organisations- och fakturauppgifter, företagskonton samt användarkopplingar. Nya företagskonton tillhör ett bekräftat organisationsnummer. Äldre fristående företagskonton kan kopplas till en befintlig organisation. Bekräfta och dokumentera åtgärder som förändrar åtkomsten till användares intyg.

**Kopplingsförfrågningar** visar väntande ärenden och registrerad historik. Inaktuella förfrågningar kan avbrytas med motivering. **Fakturering** visar unika anslutna användare per organisation och kan exporteras som CSV. Du avgör vilka användare som ska ligga till grund för fakturering.

## Kategorier, e-post och påminnelser

- **Kategorier** låter dig skapa en stabil kategoriidentifierare, ändra visningsnamn och sortering eller inaktivera en kategori. Öppna kategorins intyg och välj en ny kategori på det enskilda intyget om en omklassning behövs.
- **E-post och aktivering** visar administrativa försök och interna aktiveringsjobb. Öppna kontot för att initiera ett nytt utskick. Ett misslyckat internt aktiveringsjobb kan köas igen. Statusen **Accepterat av e-postservern** visar att servern tog emot utskicket.
- **Påminnelser** visar kommande och utgångna intyg, deras utskick och eventuella problem med mottagarens adress. Välj ett specifikt intyg för ett individuellt utskick när det är tillåtet. I vyn kan du också ställa in påminnelseperioden och pausa utskick.
- **Integrationer** låter dig söka på import-ID eller intygs-ID. Kontrollera aktuell version, tillhörande konto, kända fel och eventuella bevarade importreferenser till raderade PDF-filer.

## Uppföljning och felsökning

- **Datakvalitet** sammanfattar äldre referenser, saknade kopplingar och inkonsekventa uppgifter. Följ länken till arbetsvyn för att granska rättelsen.
- **Systemstatus** visar observerad information om databas, PDF-skanning, e-post och bakgrundsjobb. När nödvändiga underlag saknas visas okänd status.
- **Inställningar** innehåller webbplatsens supportadress och länkar till kategorier och påminnelseinställningar.
- **Avancerat** visar uttryckligen tillåtna tabeller och kolumner. Välj en rad och spara de redigerbara fälten. Om någon redan har ändrat raden behöver du uppdatera uppgifterna och granska ändringen innan du försöker igen.
- **Revisionshistorik** kan filtreras på tid, administratör, typ och postreferens. Posterna är skrivskyddade.

## Administratörer och lösenord

I sidomenyn visas vem som är inloggad. Öppna **Administratörer** och välj **Skapa administratörskonto**. Ange personens användarnamn, visningsnamn och återställningsadress. Kontot kan logga in med det angivna lösenordet direkt och har samma åtkomst som övriga aktiva administratörer. Från detaljsidan kan du välja **Skapa administratörskonto** igen för nästa person.

Listan visar vilka konton som finns, deras status, när de skapades och deras senaste registrerade inloggning. Kontots detalj visar även tidpunkten för senaste registrerade aktivitet i revisionshistoriken. Välj ett konto för att ändra uppgifterna, skicka lösenordsåterställning, inaktivera eller återaktivera. **Tillbaka till administratörer** återställer listans sökning, filter och sida.

En inaktiverad administratör loggas ut. Det sista aktiva kontot kan inte inaktiveras. Administratörens tidigare åtgärder finns kvar i revisionshistoriken även efter namnändring och inaktivering. Vid glömt lösenord finns återställning på administratörsinloggningen. Om det första kontot migrerades från miljövariabler fyller du i dess e-postadress i kontots detaljvy för att kunna återställa lösenordet.

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
