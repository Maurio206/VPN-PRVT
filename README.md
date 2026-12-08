# Prvt-VPN – dein eigenes, privates VPN

Prvt-VPN verschlüsselt **deinen gesamten Internetverkehr** auf dem Laptop und
leitet ihn durch einen Tunnel zu **deinem eigenen Server**. Das klappt in jedem
WLAN, ob Hotel, Café, Uni oder Bahn. Wer im selben WLAN sitzt oder das WLAN
betreibt, sieht nur verschlüsselten Datensalat.

* Verschlüsselung durch **WireGuard** (modern, schnell, geprüft) plus
  Pre-Shared-Key
* **Kill-Switch**: bricht der Tunnel ab, wird das Internet blockiert und
  läuft nicht ungeschützt weiter
* **Kein DNS-Leak, kein IPv6-Leak**: eigener DNS-Server, IPv6 wird immer
  mitgetunnelt
* **Startet automatisch mit Windows**
* **Leak-Test** auf Knopfdruck
* Weitere Geräte wie das Handy kommen per **QR-Code** dazu

> **Ehrlicher Hinweis:** Ein eigenes VPN schützt dich vor dem WLAN und vor
> deinem Internetanbieter. Es macht dich aber **nicht anonym wie Tor**, denn dein
> Server-Anbieter weiß, dass der Server dir gehört. Für Anonymität nimmst du
> zusätzlich den Tor Browser. Details stehen in [SICHERHEIT.md](SICHERHEIT.md).

```
 Laptop ──(WireGuard, verschlüsselt)──► dein Server ──► Internet
   ▲                                       ▲
 Prvt-VPN (Windows-Programm)           prvt-vpn-server.sh
```

---

## Was du brauchst

1. **Windows 10/11** mit **Python 3.10 oder neuer**. Python ist auf diesem PC
   schon installiert.
2. **WireGuard für Windows** (kostenlos, offizielle Quelle):
   ```powershell
   winget install --id WireGuard.WireGuard -e
   ```
   Alternativ von <https://www.wireguard.com/install/> herunterladen.
3. **Einen Server**. Du hast drei Möglichkeiten:

| Möglichkeit | Kosten | Geeignet für |
|---|---|---|
| **A) Cloud-Server (VPS)**, z. B. Hetzner, netcup, IONOS, Contabo | ca. 4–5 €/Monat | Empfohlen. Deine IP wird verborgen, du bist im fremden WLAN geschützt. |
| **B) Raspberry Pi zu Hause** (Raspberry Pi OS) | einmalig | Schutz im fremden WLAN. Der Verkehr geht dann über deinen Heimanschluss. Am Router brauchst du eine Portfreigabe (UDP 51820) und DynDNS. |
| **C) FRITZ!Box** (ab FRITZ!OS 7.50) oder ein WireGuard-Anbieter | – | Dort eine WireGuard-Datei erzeugen und in Prvt-VPN **importieren**. |

---

## Schritt-für-Schritt (Möglichkeit A: Cloud-Server)

### 1. Server mieten
* Wähle das **kleinste Paket**. Das reicht locker.
* Als Betriebssystem nimmst du **Ubuntu 24.04** oder **Debian 12**.
* Am besten hinterlegst du beim Anlegen einen **SSH-Schlüssel**. Den erzeugst du
  vorher in PowerShell (alle Fragen mit Enter bestätigen):
  ```powershell
  ssh-keygen -t ed25519
  ```
  Den Inhalt von `C:\Users\<du>\.ssh\id_ed25519.pub` kopierst du beim Anbieter
  ins Feld "SSH-Key". Ohne Schlüssel geht es auch mit dem Root-Passwort aus der
  E-Mail des Anbieters.
* Hat der Anbieter eine eigene **Cloud-Firewall**: **UDP-Port 51820** freigeben,
  SSH (TCP 22) offen lassen.
* Notiere dir die **IPv4-Adresse** des Servers.

### 2. Prvt-VPN starten
Doppelklick auf **`Prvt-VPN starten.cmd`**. Windows fragt nach
Administratorrechten. Das ist nötig, weil der Tunnel als Windows-Dienst läuft.

### 3. Server einrichten
**"Neuen Server einrichten …"** klicken und ausfüllen:
* **Server-Adresse**: die IP aus Schritt 1
* **SSH-Benutzer**: meist `root` (bei manchen Anbietern `ubuntu` oder `debian`)
* **SSH-Schlüssel**: z. B. `C:\Users\<du>\.ssh\id_ed25519`. Leer lassen, wenn
  du dich mit Passwort anmeldest. Dann öffnet sich ein schwarzes Fenster für
  die Passworteingabe.
* Den Rest kannst du so lassen.

Mit **Einrichten** startet der Vorgang. Er dauert 1–3 Minuten. Im Protokoll
siehst du, was passiert. Danach steht oben grün **"Geschützt"**.

### 4. Prüfen
**"Leak-Test"** klicken. Alle Punkte sollten ✔ zeigen:
* IPv4 = IP deines Servers
* DNS läuft über deinen Server
* Kill-Switch aktiv

Zusätzlich kannst du im Browser <https://ipleak.net> öffnen. Dort muss die
Server-IP stehen.

**Fertig.** Der Tunnel bleibt verbunden, auch nach einem Neustart.

---

## Sonderfall: Server, auf dem schon Coolify oder Docker läuft

Das funktioniert. Prvt-VPN erkennt beim Einrichten selbst, dass weitere Dienste
laufen, und passt sich an:

* **Eingangs-Firewall bleibt aus.** Die strenge Server-Firewall würde sonst
  z. B. Coolifys eigene SSH-Verbindungen drosseln. Stattdessen nutzt du die
  Firewall deines Anbieters, etwa die Hetzner Cloud Firewall.
* **Interne Netze bleiben gesperrt.** VPN-Geräte kommen nicht an interne
  Docker-Netze (z. B. Datenbanken). Deine veröffentlichten Webseiten bleiben
  erreichbar.
* **Nicht über Coolify oder GitHub installieren.** Coolify ist für
  Web-Apps in Containern gedacht. Ein VPN braucht Zugriff auf Netzwerk und
  Firewall des Servers selbst. Das Windows-Programm installiert es direkt per
  SSH.
* **VPN-Port 51820 lassen**, nicht 443. Port 443 braucht Coolify für deine
  Webseiten.
* In der **Hetzner Cloud Firewall** (falls dem Server eine zugewiesen ist)
  eine eingehende Regel ergänzen: **UDP, Port 51820, Quelle: Any IPv4 + Any
  IPv6**. Die vorhandenen Regeln für Coolify bleiben unverändert.

---

## Im Alltag

* **Einfach verbunden lassen.** Prvt-VPN muss dafür nicht geöffnet sein. Der
  Tunnel läuft als Windows-Dienst.
* **Hotel- oder Bahn-WLAN mit Anmeldeseite**: kurz **Trennen**, auf der Seite
  einloggen, sofort wieder **Verbinden**.
* **Netz blockiert das VPN?** Manche Netze sperren ungewöhnliche UDP-Ports.
  Dann richtest du den Server erneut mit **VPN-Port 443** ein.
* Den Tunnel siehst du auch in der WireGuard-App. Bitte steuere ihn trotzdem
  über Prvt-VPN.

## Handy hinzufügen

1. Installiere die App **WireGuard** (Android/iOS) auf dem Handy.
2. In Prvt-VPN wählst du **Weitere … → Handy / weiteres Gerät hinzufügen**
   und gibst einen Namen ein, z. B. `handy`.
3. Es öffnet sich ein Fenster mit einem **QR-Code**. In der App tippst du auf
   **+ → QR-Code scannen**.

Der private Schlüssel des Handys wird nur dieses eine Mal angezeigt und nicht
auf dem Server gespeichert. Ein Gerät entfernst du über **Weitere … → Gerät auf
dem Server entfernen**.

---

## Kommandozeile (optional)

```powershell
python -m prvtvpn setup --host 203.0.113.10 --key $HOME\.ssh\id_ed25519 --connect
```
```powershell
python -m prvtvpn status
```
```powershell
python -m prvtvpn leaktest
```
```powershell
python -m prvtvpn disconnect
```
```powershell
python -m prvtvpn import C:\Pfad\fritzbox.conf
```
```powershell
python -m prvtvpn add-device handy
```

Alle Befehle zeigt `python -m prvtvpn --help`. Verbinden und Trennen brauchen
eine **Administrator-PowerShell**.

## Server von Hand einrichten (ohne das Windows-Programm)

Kopiere `server/prvt-vpn-server.sh` auf den Server und führe es dort aus:
```bash
sudo bash prvt-vpn-server.sh install
sudo bash prvt-vpn-server.sh add-peer laptop --generate --endpoint <SERVER-IP>
```
Die angezeigte Konfiguration speicherst du als `laptop.conf` und importierst
sie in Prvt-VPN mit **"Konfiguration importieren …"**. Weitere Befehle:
`list`, `status`, `remove-peer NAME`, `uninstall --yes`.

---

## Problemlösung

| Problem | Lösung |
|---|---|
| "WireGuard für Windows fehlt" | Siehe "Was du brauchst", Punkt 2 |
| "Anmeldung abgelehnt" | Benutzername, Passwort oder Schlüssel prüfen. Manche Anbieter erlauben root nur mit Schlüssel. |
| "Host-Key hat sich geändert" | Nur nach einer Neuinstallation des Servers normal. Dann `ssh-keygen -R <Server-IP>` ausführen und neu einrichten. **Sonst nicht fortfahren!** |
| "sudo braucht ein Passwort" | Als `root` verbinden oder die manuelle Einrichtung nutzen |
| Verbunden, aber kein Internet ("keine Antwort vom Server") | Cloud-Firewall des Anbieters: UDP-Port freigeben. Oder Port 443 versuchen. |
| Webseiten laden langsam oder hängen | Beim Einrichten per Kommandozeile `--mtu 1380` setzen |
| Leak-Test meldet IPv4 ≠ Server | Ist der Tunnel verbunden? Manche Server haben eine andere Ausgangs-IP. Prüfe das auf <https://ipleak.net>. |

## Entfernen

* **Windows**: In Prvt-VPN unter **Weitere … → Tunnel lokal löschen**. Danach
  kannst du WireGuard und diesen Ordner löschen.
* **Server**: `sudo prvt-vpn uninstall --yes`. Oder den Server beim Anbieter
  einfach löschen.

---

## Projektaufbau

```
Prvt-VPN starten.cmd       Startet die App (mit Adminrechten)
Prvt-VPN.pyw               Einstieg für Doppelklick
prvtvpn/
  gui.py                   Oberfläche (tkinter)
  __main__.py              Kommandozeile
  core.py                  Abläufe: Einrichten, Verbinden, Status, Leak-Test
  remote.py                Server-Einrichtung über SSH
  wgconfig.py              Konfigurationen erzeugen und prüfen (gegen Leaks und Einschleusung)
  winwg.py                 Steuerung von "WireGuard für Windows"
  store.py                 Geschützte Ablage (nur SYSTEM und Administratoren)
  leaktest.py              IP-, IPv6- und DNS-Leak-Test
server/
  prvt-vpn-server.sh       Server: WireGuard, nftables-Firewall, unbound-DNS, Updates
tests/
  test_unit.py             Unit-Tests:  python -m unittest discover -s tests -v
  e2e_docker.py            Echter Tunnel-Test mit Docker:  python tests/e2e_docker.py
SICHERHEIT.md              Sicherheitskonzept und Grenzen
```

Prvt-VPN braucht nur die Python-Standardbibliothek, keine Fremdpakete.
