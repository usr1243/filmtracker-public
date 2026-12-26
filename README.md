# Filmtracker

Eine Film-App mit eigenem Konto: Filme suchen, bewerten, in Listen ordnen und wiederfinden. Jede Sammlung ist privat.

_A film app with your own account: search for films, rate them, sort them into lists and find them again. Every collection is private._

![Filmtracker mit erfundenen Beispielfilmen](docs/screenshot.png)

Ausprobieren / try it: [filmtracker-public.questside.workers.dev](https://filmtracker-public.questside.workers.dev)

Die Filme und Plakate im Bild sind erfunden. / The films and posters in the picture are made up.

## Deutsch

### Problem

Wer seine Filme festhalten will, landet oft bei einer Excel-Liste. Titel, Jahr und Genre trägt man von Hand ein, Plakate gibt es keine, und am Handy ist so eine Liste kaum zu gebrauchen.

### Lösung

In der App tippt man einen Titel ein, wählt den richtigen Film aus der Filmdatenbank TMDb, und Plakat, Jahr, Genre und Beschreibung sind da. Dazu kommen eine Bewertung in vier Stufen, eine Notiz, eigene Listen und Filter nach Genre, Bewertung und Status.

Wer schon eine Liste hat, muss nicht von vorn anfangen: Excel- und CSV-Dateien lassen sich einlesen, und aus einem eingefügten Text sucht eine KI die Filmtitel heraus. Alles lässt sich auch wieder als Datei herunterladen.

### Wie es gebaut ist

- Die Oberfläche ist eine einzelne HTML-Datei ohne Framework. Einmal geöffnet, zeigt sie die Sammlung auch ohne Internet.
- Der Server ist ein Cloudflare Worker. Jedes Konto hat im Speicher (Cloudflare KV) seinen eigenen Eintrag.
- Das Login habe ich selbst gebaut. Passwörter werden mit PBKDF2-SHA256 und einem eigenen Salt pro Konto gespeichert, die Anmeldung steckt in einem signierten HttpOnly-Cookie, das 30 Tage gilt.
- Nach mehreren falschen Passwörtern sperrt der Server weitere Versuche für eine Weile. Ob es ein Konto gibt, verrät die Fehlermeldung nicht.
- Ein Passwort lässt sich nicht zurücksetzen. Dafür bräuchte es einen Mail-Dienst, und den wollte ich für dieses Projekt nicht einbauen.

## English

### Problem

If you want to keep track of films, you often end up with a spreadsheet. You type in title, year and genre by hand, there are no posters, and on a phone the list is close to useless.

### Solution

Type a title, pick the right film from the TMDb database, and the poster, year, genre and description are filled in. You can rate a film in four steps, add a note, build your own lists and filter by genre, rating and status.

If you already have a list, you can bring it along. The app reads Excel and CSV files, and an AI model picks film titles out of any text you paste. You can download everything as a file again.

### How it is built

- The front end is a single HTML file without a framework. Once opened, it shows your collection offline too.
- The server is a Cloudflare Worker. Each account has its own entry in Cloudflare KV.
- I built the login myself. Passwords are stored with PBKDF2-SHA256 and a separate salt per account. The session is a signed HttpOnly cookie that lasts 30 days.
- After several wrong passwords the server blocks further attempts for a while. The error message does not tell you whether an account exists.
- There is no password reset. It would need a mail service, and I did not want to add one for this project.

## Lokal starten / Run it locally

```bash
cp .dev.vars.example .dev.vars
npx wrangler kv namespace create FILM_STATE
npx wrangler dev
```

`SESSION_SECRET`, `TMDB_KEY` und `GROQ_API_KEY` kommen lokal in `.dev.vars` und online in die Cloudflare-Secrets. / Put them in `.dev.vars` locally and in Cloudflare secrets online.

This product uses the TMDB API but is not endorsed or certified by TMDB.
