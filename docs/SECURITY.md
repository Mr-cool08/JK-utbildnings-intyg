<!-- # Copyright (c) Liam Suorsa and Mika Suorsa -->
# Säkerhetsrapportering

Hittar du en säkerhetsbrist i projektet eller den publika tjänsten ska du rapportera den privat.

## Kontakt

- E-post: `liam@utbildningsintyg.se`

## Inkludera gärna

1. En kort beskrivning av problemet.
2. Steg för att återskapa felet.
3. Vilken miljö som berörs, till exempel lokal utveckling, Docker eller publik drift.
4. Eventuella loggutdrag eller skärmbilder som hjälper analysen.

## Viktigt

- Försök inte utnyttja bristen mer än nödvändigt för att visa problemet.
- Publicera inte detaljer öppet innan felet är åtgärdat.
- Dela inte personuppgifter, hemligheter eller autentiseringsuppgifter i klartext.

## Relaterade dokument

Adminpanelen kräver en administratörssession för alla arbetsvyer och en sessionsbunden CSRF-token för skrivningar. Personnummeruppslag skickas i skyddade formuläranrop. Avancerat exponerar endast en explicit uppsättning tabeller och fält. Utskicks- och revisionsvyer visar tillåtna statusar och referenser. Råa token, lösenordshashar och anslutningsuppgifter visas aldrig där. Se [adminpanelens säkerhetskontrakt](ADMIN_PANEL.md).

Administratörssessionen behöver matcha ett aktivt individuellt konto och kontots aktuella sessionsversion. Första godkända inloggningen med äldre miljöuppgifter migrerar kontot en gång. Revisionsidentiteten kommer från den verifierade sessionen och sparas tillsammans med kontots stabila ID. Återställningstoken lagras som envägshashar. Inaktivering, kontots e-postbyte och ändrat lösenord ogiltigförklarar tidigare sessioner och återställningslänkar.

Återgång från en detalj till en filtrerad lista använder en krypterad referens bunden till listan och den aktuella administratörssessionen. Referensen ger endast tillbaka sök- och filterval efter serverns vanliga åtkomstkontroll. Fritext skickas från formulär och finns i krypterad form i återgångslänken. Applikationens åtkomstloggar maskerar `lista` och återställningslänkens token. Undanta dessa även i den administrativa ingressens loggning. En ny session börjar med listans standardval.

- [Kritiska händelser och aviseringar](CRITICAL_EVENTS_NOTIFICATIONS.md)
- [Publik drift med Cloudflare](PUBLIC_DEPLOYMENT_CLOUDFLARE.md)
- [Loggningsstilguide](loggningsstilguide.md)

<!-- Copyright (c) Liam Suorsa and Mika Suorsa -->
