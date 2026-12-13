# Entscheidungen

Dauerhafte Festlegungen mit Datum und Begründung. `HANDOFF.md` ist nur die
Übergabe an die nächste Sitzung (≤ 80 Zeilen, wird ersetzt, nie ergänzt); was hier
steht, soll sie überleben. Muster und Fallen stehen in `wisdom.md`. Verworfene
Alternativen stehen mit dabei — ohne sie wird eine Entscheidung beim nächsten Mal
neu aufgerollt.

## 2026-07-24 — Geteilter Team-Store bleibt Tier A (git-basiert, offline, kein Server)

Der Shared-Store + das Read-Audit (PR #103) sind reine Git-Primitive: ein
gopass-Mount pro Team, ein GPG-Recipient pro Mitglied, signierte Audit-Events in
einem separaten Repo.

Verworfen: **Tier B / Broker** — ein Server mit durchsetzbarer per-Nutzer-Zugriffskontrolle.
Wäre die einzige Variante mit echter (nicht nur advisory) Durchsetzung, aber
Infrastruktur-Aufwand, den der Auftrag nicht deckte. Tier B bleibt als spätere
Option in `docs/SHARED-TEAM-RUNBOOK.md` benannt, falls durchsetzbare Kontrolle
je gebraucht wird.

## 2026-07-24 — Nutzeridentität = GPG-Signing-Key-Fingerprint

`team-keys.yaml` bildet Fingerprint → Name/E-Mail ab; das Audit identifiziert
Nutzer über den Signing-Key, nicht über einen selbstgemeldeten Namen.

Verworfen: Name/E-Mail als Primärschlüssel — nicht kryptographisch an den Schreiber
gebunden, ließe sich im Audit-Eintrag selbst fälschen. Der Fingerprint ist die
einzige Angabe, die die Signatur tatsächlich bestätigt.

## 2026-07-24 — Signiertes Read-Audit ist advisory, nicht enforceable

Jeder Recipient (Key in `.gpg-id`) kann ein Secret mit nacktem `gpg`/`pass`/`gopass`
lesen, ohne dass ein Audit-Eintrag entsteht. Tier A liefert ehrliche
Nachvollziehbarkeit für regelkonforme Clients (inklusive KI-Agent-Attribution),
aber keinen Schutz gegen einen umgehenden oder kompromittierten Nutzer. Dieser
Caveat steht bewusst im PR-Text und im Runbook, nicht nur im Code-Kommentar.

Verworfen: den Fakt zu verschweigen oder das Audit als „Kontrolle" zu vermarkten —
hätte dem Team ein falsches Sicherheitsgefühl gegeben. Vollständige Durchsetzung
bräuchte Tier B (siehe oben).

## 2026-07-24 — KI darf Shared-Secrets lesen, aber nur mit erfolgreichem Pflicht-Audit-Write (fail-closed)

Ein Read im Shared-Mount gelingt nur, wenn der signierte Audit-Eintrag geschrieben
werden konnte. Die vorhandene AI-Caller-Sperre von `bw-import` bleibt unabhängig
davon bestehen (Bitwarden-Import ist kein Read-Pfad).

Verworfen zwei Alternativen: (a) KI-Zugriff auf den Shared-Store grundsätzlich
sperren — hätte den eigentlichen Zweck (Team-Secrets für KI-Agenten nutzbar zu
machen) unterlaufen; (b) Audit best-effort/optional statt fail-closed — hätte
genau die Lücke offengelassen, die das Audit eigentlich schließen soll.

## 2026-07-24 — Audit-Ablage: separates Repo, Remote konfigurierbar

Default ist ein eigenes privates Repo für Audit-Events (append-only NDJSON pro
Nutzer), getrennt vom Secret-Store selbst; der Remote-Pfad ist aber ein
Config-Key, kein Hardcode.

Verworfen: Audit-Events im selben Repo wie die Secrets ablegen — vermischt
Zugriffs-Log und Zugriffs-Ziel und macht das Audit-Repo selbst zu einem
lohnenden Angriffsziel auf die Secrets.

## 2026-11-18 — Lesezugriffe teilen sich die Sperre, Warten ist begrenzt (#124)

Lesende Operationen (`get`, `ls`, `search`, Browse, History) nehmen den Lock-Anker
geteilt (`flock LOCK_SH`), schreibende (`add`, `rotate`, `rm`, Sync-Push, Policy-Setup)
weiter exklusiv. Damit schließt ein laufender Schreibvorgang aus `mys` Leser weiter aus,
aber eine minutenlange Suche blockiert kein `get` mehr. `mys sync pull` nimmt die Sperre
bisher gar nicht (Folge-Issue #126); bei Team-Mounts fängt der Snapshot-Abgleich des
Team-Audits das fail-closed ab. Eine verschachtelte exklusive Anforderung unter
einem geteilten Lease scheitert hart (`ErrSharedLeaseUpgrade`) statt still zu wachsen.
Wer wartet, sieht nach 3 s die PID des Halters und bricht nach 2 min ab
(`MYS_LOCK_WAIT_TIMEOUT`). Der MCP-Server bricht eine laufende Anfrage bei
`notifications/cancelled` ab und gibt nach dem Schließen von stdin noch 10 s Zeit.
Das SQLite-Audit bekommt `busy_timeout`, weil parallele Leser jetzt gleichzeitig
schreiben und sonst Zeilen mit `SQLITE_BUSY` verlieren.

Bewusst in Kauf genommen: `flock` kennt keinen Schreiber-Vorrang. Überlappen sich
Leser länger als das Warte-Limit, scheitert `add`/`rotate` mit klarem Fehler statt
unbegrenzt zu warten. MCP-Suchen sind auf 10 s begrenzt, daher selten.

Verworfen: (a) Sperre zwischen einzelnen Entschlüsselungen freigeben — zerreißt den
Team-Audit-Snapshot, der für die ganze Suche gilt; (b) nur ein Timeout auf die Suche —
blockiert `get` weiter bis zum Timeout.

## 2026-12-13 — `sync pull` nimmt die Sperre exklusiv, verlorene Lese-Audits halten das Ergebnis zurück (#126, #127)

`mys sync pull` hält den Lock-Anker exklusiv, solange `git pull` den Store umschreibt.
Ein Leser sieht so nie einen halb gezogenen Baum. Die Sync-Konfiguration wird erst nach
der Freigabe gespeichert, weil `syncpkg.Save` den Anker selbst nimmt. `mys bw-import`
hält beim Shared-Pull schon die Mount-Sperre auf demselben Anker. Ein langer Pull lässt
Leser warten, höchstens bis `MYS_LOCK_WAIT_TIMEOUT`.

Jede lesende Operation (`get`, TOTP, `ls`, Browse, Inspect, History, Suchen, Doctor-Rotation)
gibt ihr Ergebnis nur zurück, wenn ihre `ok`-Zeile im lokalen Audit steht. Scheitert der
Write oder ist kein Audit offen, endet der Aufruf mit `ErrAuditWriteFailed`, für alle
Aufrufer-Arten, auch Menschen: „jeder Zugriff wird protokolliert“ ist das Kernversprechen
von mys, und ein kaputtes Audit soll sofort auffallen statt still Lücken zu bilden. Nur
Menschen sehen die Ursache; KI und Skripte bekommen den festen Text, weil die Ursache
lokale Pfade nennen kann. Schleifen über viele Einträge (`ls`-Filter, bw-export/-push/-import)
brechen bei diesem Fehler ab, statt den Eintrag zu überspringen: bw-import hätte einen
übersprungenen Eintrag sonst als neu überschrieben. Schreibende Operationen bleiben
best-effort: die Änderung ist zu dem Zeitpunkt schon im Store.

Bewusst anders bleibt das signierte Team-Audit (2026-07-24): dort scheitern nur KI-Lesezugriffe
hart, Menschen bekommen eine Warnung. Das Team-Audit ist ein Git-Ledger mit Netzwerk-Push und
nach eigener Entscheidung advisory; das lokale Audit trägt die Garantie.

Verworfen: (a) Menschen nur warnen — eine Warnung auf stderr geht in Skripten und der
Web-UI verloren; (b) bei Audit-Fehler eine Ersatzzeile schreiben — dieselbe DB ist kaputt.
