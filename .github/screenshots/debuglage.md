## Debugläge

Med `DEV_MODE=true` och `python app.py` får du en lokal testmiljö med åtta aktiva testkonton, fiktiva intyg och loggnivån `DEBUG`. Mejlen stannar i `instance/debug/post` och databasen behåller ändringar efter omstart.

Öppna **Debugläge → Testkonton** för att välja inloggningssida. Panelen visar det startlösenord som skapades för din nya debugdatabas. Det är gemensamt för alla aktiva testkonton i databasen och är oförändrat efter omstart. På skärmbilderna är lösenordet maskerat.

Kopieringsknapparna bredvid personnummer, organisationsnummer, användarnamn, startlösenord och sökväg till testmejlen kopierar en uppgift i taget. En bock och meddelandet **Kopierat!** bekräftar att det gick bra. Om webbläsaren blockerar kopiering markeras värdet för manuell kopiering.

Äldre debugdatabaser behåller sina tidigare inloggningsuppgifter. Då visar panelen inget nytt lösenord.

I produktion är `DEV_MODE=false` standard. Välj loggnivå separat med `LOG_LEVEL`.

### Dator

![Testkonton grupperade efter inloggningssida på en 1440 pixlar bred skärm](debuglage-1440.png)

### Mobil

![Testkonton och lokala e-postinställningar på en 390 pixlar bred skärm](debuglage-390.png)

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
