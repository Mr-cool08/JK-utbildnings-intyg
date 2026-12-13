# Skapa standardkonton med intyg i adminpanelen

Administratören kan välja **Konton → Skapa standardkonto**, fylla i
kontouppgifterna och lägga till upp till 20 intyg. Båda uppladdningsvyerna
stöder flerval samt gemensam och individuell kategori, giltighetstid och
anteckning. Bilder sparas som PDF. Gränsen är 50 MB för hela uppladdningen.

Om en fil underkänns vid kontoskapande visas felet på rätt rad och de andra
filerna ligger kvar i webbläsaren. Kontot, intygen, administratörshistoriken
och ett aktiveringsutskick sparas tillsammans. Ett misslyckat mejl kan följas
upp under **Utskick**. För befintliga konton sparas godkända filer även om
andra filer behöver rättas.

Flödet kräver varken en ny databasmigrering eller utvecklingsläge.

## Verifiering

- Alla 1 586 tester godkändes med `pytest -n auto`, inklusive PostgreSQL 16
  och Docker-bygget. `mypy app.py functions services` hittade inga fel.
- Testerna fångade aktiveringsmejlet före SMTP och följde länken genom
  lösenordsval och första inloggning. Intygen kunde hämtas från kontot.
- Webbläsartesterna i Chromium kontrollerade båda formulären vid 320, 390
  och 1 440 pixlars bredd. Efter den sista mobiljusteringen kördes de om.
  Skärmbilderna visar påhittade uppgifter.

## Skapa standardkonto

![Kontouppgifter, gemensamma inställningar och två filrader](standardkonto-1440.png)

## Ladda upp till ett befintligt konto

![Flerval för en vald mottagare](intyg-flerval-1440.png)

## Mobilvy

| Skapa standardkonto | Befintligt konto |
| --- | --- |
| ![Nytt konto på mobil](standardkonto-390.png) | ![Flerval på mobil](intyg-flerval-390.png) |

<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
