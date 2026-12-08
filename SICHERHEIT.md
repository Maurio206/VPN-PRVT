# Sicherheitskonzept von Prvt-VPN

Dieses Dokument erklärt ehrlich, **wovor Prvt-VPN schützt – und wovor nicht.**

## 1. Grundprinzip

Ein VPN funktioniert nur mit **zwei Enden**: deinem Laptop und einem Server
irgendwo im Internet. Dein Laptop verschlüsselt *allen* Verkehr und schickt ihn
durch einen Tunnel zum Server. Erst dort geht er ins offene Internet.

```
 Laptop ──(verschlüsselt, WLAN sieht nur Datensalat)──► dein Server ──► Internet
```

Ein Programm, das *nur* lokal läuft, kann deinen Verkehr nicht vor dem WLAN
verbergen – irgendwo muss er ja wieder heraus. Deshalb besteht Prvt-VPN aus
zwei Teilen: dem Windows-Programm und dem Server-Skript.

## 2. Bewusste Entscheidungen

| Entscheidung | Begründung |
|---|---|
| **WireGuard** statt eigener Verschlüsselung | Selbst gebaute Kryptografie ist der häufigste Grund für unsichere VPNs. WireGuard ist klein, modern, öffentlich geprüft und im Linux-Kernel. Verfahren: Curve25519, ChaCha20-Poly1305, BLAKE2s. |
| **Pre-Shared-Key pro Gerät** | Zusätzliche symmetrische Schicht – schützt aufgezeichneten Verkehr auch gegen künftige Quantencomputer. |
| **Privater Schlüssel entsteht auf dem Laptop** | Er wird nie übertragen. Der Server bekommt nur den öffentlichen Schlüssel. |
| **Offizielles "WireGuard für Windows"** | Prvt-VPN steuert es nur. Treiber, Tunnel und Kill-Switch stammen vom WireGuard-Projekt. |
| **Kill-Switch** | Genau ein Peer mit `0.0.0.0/0, ::/0` → WireGuard für Windows blockiert per Windows-Firewall (WFP) **jeden** Verkehr außerhalb des Tunnels, inkl. DNS an fremde Server. |
| **IPv6 wird immer getunnelt** | `::/0` ist immer enthalten. Hat der Server kein IPv6, ist IPv6 eben blockiert – aber es leckt nicht. |
| **Eigener DNS-Resolver** (unbound) | DNS-Anfragen verlassen den Tunnel nicht. DNSSEC-Prüfung aktiv, **keine Protokollierung** von Anfragen. Optional: verschlüsselt (DNS-over-TLS) an Quad9. |
| **Dienst mit Autostart** | Der Tunnel ist ein Windows-Dienst und startet vor der Anmeldung. Nach einem Neustart bist du sofort wieder geschützt. |
| **Strenge Prüfung aller Werte** | Antworten des Servers und importierte Dateien werden geprüft. Daraus wird eine neue Konfiguration gebaut. Skript-Optionen (`PostUp` usw.) werden immer entfernt. |
| **Geschützte Ablage** | Die Konfigurationen liegen in `C:\ProgramData\PrvtVPN\tunnels`. Lesen dürfen sie nur SYSTEM und Administratoren. Besitzer und Rechte werden bei jedem Speichern neu gesetzt. Links und Junctions werden abgelehnt. |
| **Server-Firewall** | Eingehend erlaubt sind nur SSH, der VPN-Port und DNS aus dem Tunnel. Neue SSH-Verbindungen sind gedrosselt. Geräte können sich gegenseitig nicht erreichen. Der Zugriff auf Cloud-Metadaten ist gesperrt. |
| **Automatische Sicherheitsupdates** | `unattended-upgrades` wird auf dem Server eingeschaltet. |

## 3. Wovor Prvt-VPN schützt

* **Fremdes WLAN** (Hotel, Café, Bahn, Uni): Betreiber und Mitlauschende sehen
  nur verschlüsselte Pakete zu *einer* IP-Adresse. Sie sehen nicht, welche Seiten
  du besuchst, und können keine DNS-Antworten fälschen.
* **Dein Internetanbieter** sieht ebenfalls nur den Tunnel.
* **Webseiten** sehen die IP-Adresse deines Servers, nicht deine.
* **Abbrüche**: Fällt der Tunnel aus, blockiert der Kill-Switch alles, statt
  ungeschützt weiterzusurfen.

## 4. Wovor Prvt-VPN NICHT schützt (wichtig!)

* **Das ist kein Tor.** Tor schickt deinen Verkehr über drei fremde Knoten, so
  dass niemand Herkunft und Ziel zugleich kennt. Bei einem eigenen VPN **kennt
  der Server-Anbieter beides**. Er weiß, dass der Server dir gehört (Rechnung),
  und kann den Verkehr am Ausgang sehen. Für echte Anonymität: **Tor Browser
  zusätzlich zum VPN** benutzen.
* **Anmeldungen und Cookies**: Bist du bei Google, Facebook usw. eingeloggt,
  wissen die, wer du bist – VPN hin oder her. Gegen Browser-Fingerprinting hilft
  ein VPN auch nicht.
* **Unverschlüsselte Seiten (http://)** sind ab dem Server wieder lesbar, für
  den Server-Anbieter und alle danach. Heute ist fast alles HTTPS.
* **Ein gehackter Laptop.** Schadsoftware mit Adminrechten kann alles mitlesen.
* **Der Moment vor dem Verbinden**: Verbindest du dich erst nach dem Hochfahren
  oder trennst du manuell, läuft der Verkehr in dieser Zeit ungeschützt.
  Empfehlung: Tunnel einfach immer verbunden lassen. Er startet automatisch.
* **Rechtliches**: Alles, was über deinen Server ins Internet geht, kommt von
  *deiner* Server-IP. Du bist dafür verantwortlich.

## 5. Ein bekanntes Problem: WLAN mit Anmeldeseite

Hotel- oder Bahn-WLANs mit Anmeldeseite ("Captive Portal") funktionieren
nicht, solange der Kill-Switch aktiv ist. So gehst du vor:
1. In Prvt-VPN auf **Trennen** klicken.
2. Im Browser auf der Anmeldeseite einloggen. Auf **keiner anderen Seite**
   surfen.
3. Sofort wieder **Verbinden**.

## 6. Vertrauensanker & Restrisiken

* **SSH-Host-Key**: Beim ersten Verbinden wird der Server-Schlüssel gespeichert
  ("Trust on first use"). Ändert er sich später, bricht Prvt-VPN mit einer
  Warnung ab. Wer ganz sicher gehen will, vergleicht den Fingerabdruck beim
  ersten Mal mit dem, den der Anbieter in seiner Konsole zeigt.
* **Server-Anbieter**: Er hat physischen Zugriff auf den Server. Wähle einen
  seriösen Anbieter, möglichst in einem Land mit gutem Datenschutz.
* **Hostname als Server-Adresse** (z. B. DynDNS): Vor jedem Verbinden wird
  einmal per DNS aufgelöst, noch außerhalb des Tunnels. Eine feste IP-Adresse
  vermeidet das.

## 7. Prüfen statt glauben

* **Leak-Test** in der App: prüft öffentliche IPv4- und IPv6-Adresse, den
  DNS-Resolver (über `whoami.akamai.net`) und die Kill-Switch-Voraussetzungen.
* Unabhängig prüfen: im Browser `https://browserleaks.com/ip` oder
  `https://ipleak.net` aufrufen. Dort muss die IP deines Servers stehen.
* `tests/e2e_docker.py` baut einen echten Tunnel zwischen Containern und prüft
  Handshake, DNS/DNSSEC, Firewall, Client-Isolation und Geräteverwaltung.
