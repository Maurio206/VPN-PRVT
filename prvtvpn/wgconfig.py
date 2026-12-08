"""WireGuard-Konfigurationen lesen, erzeugen und auf Sicherheit prüfen.

Wichtig: Konfigurationen werden ausschließlich aus geprüften Einzelwerten
zusammengesetzt. Werte von außen (Server-Antwort, importierte Datei) werden
streng validiert, damit z. B. keine zusätzlichen Zeilen wie ``PostUp = ...``
eingeschleust werden können.
"""

from __future__ import annotations

import base64
import ipaddress
import re
from dataclasses import dataclass, field

# --------------------------------------------------------------------------- Validierung

_KEY_RE = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$")
TUNNEL_NAME_RE = re.compile(r"^[A-Za-z0-9_=+.-]{1,32}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")

# Optionen, die Programme/Skripte ausführen würden. WireGuard für Windows ignoriert
# sie standardmäßig, wir entfernen sie trotzdem grundsätzlich.
SCRIPT_KEYS = {"preup", "postup", "predown", "postdown"}

INTERFACE_KEYS = {
    "privatekey", "address", "dns", "mtu", "listenport", "table",
    "preup", "postup", "predown", "postdown", "saveconfig", "fwmark",
}
PEER_KEYS = {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}

_CANON = {
    "privatekey": "PrivateKey", "address": "Address", "dns": "DNS", "mtu": "MTU",
    "listenport": "ListenPort", "table": "Table", "preup": "PreUp", "postup": "PostUp",
    "predown": "PreDown", "postdown": "PostDown", "saveconfig": "SaveConfig",
    "fwmark": "FwMark", "publickey": "PublicKey", "presharedkey": "PresharedKey",
    "allowedips": "AllowedIPs", "endpoint": "Endpoint",
    "persistentkeepalive": "PersistentKeepalive",
}


class ConfigError(ValueError):
    """Ungültige oder unsichere Konfiguration."""


def is_valid_key(value: str) -> bool:
    """Prüft einen WireGuard-Schlüssel (32 Byte, Base64)."""
    if not isinstance(value, str) or not _KEY_RE.match(value):
        return False
    try:
        return len(base64.b64decode(value, validate=True)) == 32
    except (ValueError, TypeError):
        return False


def is_valid_tunnel_name(name: str) -> bool:
    return bool(isinstance(name, str) and TUNNEL_NAME_RE.match(name))


def is_valid_host(host: str) -> bool:
    """IP-Adresse oder DNS-Name (ohne Port)."""
    if not isinstance(host, str) or not host:
        return False
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass
    if not _HOST_RE.match(host) or host.startswith(("-", ".")) or ".." in host:
        return False
    return all(0 < len(label) <= 63 and not label.startswith("-") and not label.endswith("-")
               for label in host.rstrip(".").split("."))


def parse_endpoint(value: str) -> tuple[str, int]:
    """'host:port' bzw. '[v6]:port' -> (host, port)."""
    value = value.strip()
    m = re.match(r"^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$", value)
    if m:
        host, port = m.group(1), int(m.group(2))
        ipaddress.IPv6Address(host)
    else:
        m = re.match(r"^([A-Za-z0-9.-]+):(\d{1,5})$", value)
        if not m:
            raise ConfigError(f"Ungültiger Endpoint: {value!r}")
        host, port = m.group(1), int(m.group(2))
        if not is_valid_host(host):
            raise ConfigError(f"Ungültiger Endpoint-Host: {host!r}")
    if not 1 <= port <= 65535:
        raise ConfigError(f"Ungültiger Port im Endpoint: {port}")
    return host, port


def format_endpoint(host: str, port: int) -> str:
    try:
        if isinstance(ipaddress.ip_address(host), ipaddress.IPv6Address):
            return f"[{host}]:{port}"
    except ValueError:
        pass
    return f"{host}:{port}"


def _split_list(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


# --------------------------------------------------------------------------- Datenmodell

@dataclass
class Section:
    name: str                       # "Interface" oder "Peer"
    entries: list[tuple[str, str]] = field(default_factory=list)  # (kanonischer Key, Wert)

    def get(self, key: str) -> str | None:
        key = key.lower()
        for k, v in self.entries:
            if k.lower() == key:
                return v
        return None

    def get_all(self, key: str) -> list[str]:
        key = key.lower()
        return [v for k, v in self.entries if k.lower() == key]

    def list_values(self, key: str) -> list[str]:
        out: list[str] = []
        for v in self.get_all(key):
            out.extend(_split_list(v))
        return out

    def remove(self, key: str) -> None:
        key = key.lower()
        self.entries = [(k, v) for k, v in self.entries if k.lower() != key]


@dataclass
class WgConfig:
    interface: Section
    peers: list[Section]

    def render(self) -> str:
        lines: list[str] = []
        for sec in [self.interface, *self.peers]:
            if lines:
                lines.append("")
            lines.append(f"[{sec.name}]")
            for k, v in sec.entries:
                if "\n" in v or "\r" in v:
                    raise ConfigError("Zeilenumbruch in einem Wert ist nicht erlaubt.")
                lines.append(f"{k} = {v}")
        return "\n".join(lines) + "\n"


def parse(text: str) -> WgConfig:
    """Liest eine WireGuard-Konfiguration (INI-ähnliches Format)."""
    if len(text) > 64 * 1024:
        raise ConfigError("Datei ist zu groß für eine WireGuard-Konfiguration.")
    interface: Section | None = None
    peers: list[Section] = []
    current: Section | None = None
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            name = line[1:-1].strip().lower()
            if name == "interface":
                if interface is not None:
                    raise ConfigError("Mehr als ein [Interface]-Abschnitt.")
                interface = current = Section("Interface")
            elif name == "peer":
                current = Section("Peer")
                peers.append(current)
            else:
                raise ConfigError(f"Zeile {lineno}: unbekannter Abschnitt [{line[1:-1]}]")
            continue
        if "=" not in line:
            raise ConfigError(f"Zeile {lineno}: erwartet 'Schlüssel = Wert'.")
        if current is None:
            raise ConfigError(f"Zeile {lineno}: Wert außerhalb eines Abschnitts.")
        key, value = (p.strip() for p in line.split("=", 1))
        lk = key.lower()
        allowed = INTERFACE_KEYS if current.name == "Interface" else PEER_KEYS
        if lk not in allowed:
            raise ConfigError(f"Zeile {lineno}: unbekannte Option '{key}' in [{current.name}].")
        current.entries.append((_CANON[lk], value))
    if interface is None:
        raise ConfigError("Kein [Interface]-Abschnitt gefunden.")
    if not peers:
        raise ConfigError("Kein [Peer]-Abschnitt gefunden.")
    return WgConfig(interface, peers)


# --------------------------------------------------------------------------- Prüfung

@dataclass
class Finding:
    level: str      # "fehler", "warnung", "info"
    message: str

    def __str__(self) -> str:
        return f"[{self.level.upper()}] {self.message}"


def audit(cfg: WgConfig) -> list[Finding]:
    """Bewertet eine Konfiguration im Hinblick auf Schutz vor Datenlecks."""
    f: list[Finding] = []
    iface = cfg.interface

    priv = iface.get("PrivateKey")
    if not priv or not is_valid_key(priv):
        f.append(Finding("fehler", "PrivateKey fehlt oder ist ungültig."))
    addrs = iface.list_values("Address")
    if not addrs:
        f.append(Finding("fehler", "Address fehlt."))
    for a in addrs:
        try:
            ipaddress.ip_interface(a)
        except ValueError:
            f.append(Finding("fehler", f"Ungültige Adresse: {a}"))

    for k in SCRIPT_KEYS:
        if iface.get(k):
            f.append(Finding("warnung", f"{_CANON[k]} (Skript-Ausführung) wird aus Sicherheitsgründen entfernt."))
    table = (iface.get("Table") or "").lower()
    if table == "off":
        f.append(Finding("fehler", "Table = off: Verkehr würde NICHT durch den Tunnel geleitet."))

    dns = iface.list_values("DNS")
    if not dns:
        f.append(Finding("warnung", "Kein DNS-Server gesetzt – DNS-Anfragen könnten am VPN vorbei gehen (DNS-Leak)."))
    for d in dns:
        try:
            ipaddress.ip_address(d)
        except ValueError:
            f.append(Finding("info", f"DNS-Eintrag '{d}' ist eine Suchdomain, keine IP."))

    if len(cfg.peers) != 1:
        f.append(Finding("warnung", "Mehr als ein Peer: der Kill-Switch von WireGuard für Windows ist dann NICHT aktiv."))
    for i, p in enumerate(cfg.peers, 1):
        tag = f"Peer {i}"
        pk = p.get("PublicKey")
        if not pk or not is_valid_key(pk):
            f.append(Finding("fehler", f"{tag}: PublicKey fehlt oder ist ungültig."))
        psk = p.get("PresharedKey")
        if psk is not None and not is_valid_key(psk):
            f.append(Finding("fehler", f"{tag}: PresharedKey ist ungültig."))
        if psk is None:
            f.append(Finding("info", f"{tag}: kein PresharedKey (zusätzlicher Schutz fehlt)."))
        allowed = p.list_values("AllowedIPs")
        nets = []
        for a in allowed:
            try:
                nets.append(ipaddress.ip_network(a, strict=False))
            except ValueError:
                f.append(Finding("fehler", f"{tag}: ungültiger AllowedIPs-Eintrag {a}"))
        has_v4_all = any(n.version == 4 and n.prefixlen == 0 for n in nets)
        has_v6_all = any(n.version == 6 and n.prefixlen == 0 for n in nets)
        if not has_v4_all:
            f.append(Finding("warnung", f"{tag}: nicht der gesamte IPv4-Verkehr läuft durch das VPN (AllowedIPs ohne 0.0.0.0/0)."))
        if not has_v6_all:
            f.append(Finding("warnung", f"{tag}: IPv6-Verkehr läuft NICHT durch das VPN (::/0 fehlt) – Gefahr eines IPv6-Leaks."))
        ep = p.get("Endpoint")
        if not ep:
            f.append(Finding("fehler", f"{tag}: Endpoint fehlt."))
        else:
            try:
                host, _ = parse_endpoint(ep)
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    f.append(Finding("info", f"{tag}: Endpoint ist ein Hostname – er wird vor dem Verbinden per DNS aufgelöst."))
            except (ConfigError, ValueError) as e:
                f.append(Finding("fehler", f"{tag}: {e}"))
        ka = p.get("PersistentKeepalive")
        if ka is not None and not ka.isdigit():
            f.append(Finding("fehler", f"{tag}: PersistentKeepalive muss eine Zahl sein."))
    return f


def has_errors(findings: list[Finding]) -> bool:
    return any(x.level == "fehler" for x in findings)


def sanitize(cfg: WgConfig) -> WgConfig:
    """Entfernt gefährliche Optionen (Skripte, Table=off, SaveConfig)."""
    for k in (*SCRIPT_KEYS, "table", "saveconfig", "fwmark"):
        cfg.interface.remove(k)
    return cfg


# --------------------------------------------------------------------------- Erzeugen

def build_client_config(*, private_key: str, address4: str, address6: str | None,
                        dns: list[str], server_public_key: str, preshared_key: str | None,
                        endpoint_host: str, endpoint_port: int,
                        mtu: int | None = None, keepalive: int = 25) -> str:
    """Erzeugt eine Voll-Tunnel-Konfiguration mit aktivem Kill-Switch.

    WireGuard für Windows aktiviert den Kill-Switch ("Block untunneled traffic")
    automatisch, wenn es genau einen Peer mit 0.0.0.0/0 bzw. ::/0 gibt.
    """
    if not is_valid_key(private_key):
        raise ConfigError("Ungültiger privater Schlüssel.")
    if not is_valid_key(server_public_key):
        raise ConfigError("Ungültiger Server-Schlüssel.")
    if preshared_key is not None and not is_valid_key(preshared_key):
        raise ConfigError("Ungültiger Pre-Shared-Key.")
    addresses = [str(ipaddress.ip_interface(address4))]
    if ipaddress.ip_interface(address4).version != 4:
        raise ConfigError("address4 ist keine IPv4-Adresse.")
    if address6:
        if ipaddress.ip_interface(address6).version != 6:
            raise ConfigError("address6 ist keine IPv6-Adresse.")
        addresses.append(str(ipaddress.ip_interface(address6)))
    dns_clean = [str(ipaddress.ip_address(d)) for d in dns]
    if not dns_clean:
        raise ConfigError("Mindestens ein DNS-Server ist nötig (Schutz vor DNS-Leaks).")
    if not is_valid_host(endpoint_host):
        raise ConfigError("Ungültige Server-Adresse.")
    if not 1 <= int(endpoint_port) <= 65535:
        raise ConfigError("Ungültiger Server-Port.")
    if mtu is not None and not 1280 <= int(mtu) <= 1500:
        raise ConfigError("MTU muss zwischen 1280 und 1500 liegen.")

    iface = Section("Interface", [
        ("PrivateKey", private_key),
        ("Address", ", ".join(addresses)),
        ("DNS", ", ".join(dns_clean)),
    ])
    if mtu:
        iface.entries.append(("MTU", str(int(mtu))))
    peer = Section("Peer", [("PublicKey", server_public_key)])
    if preshared_key:
        peer.entries.append(("PresharedKey", preshared_key))
    peer.entries += [
        ("AllowedIPs", "0.0.0.0/0, ::/0"),
        ("Endpoint", format_endpoint(endpoint_host, int(endpoint_port))),
        ("PersistentKeepalive", str(int(keepalive))),
    ]
    text = WgConfig(iface, [peer]).render()
    # Gegenprobe: erzeugte Konfiguration muss die eigene Prüfung fehlerfrei bestehen.
    findings = audit(parse(text))
    if has_errors(findings):
        raise ConfigError("Interne Prüfung fehlgeschlagen: " + "; ".join(map(str, findings)))
    return text


def endpoint_ip(cfg: WgConfig) -> str | None:
    """Host aus dem Endpoint des ersten Peers."""
    if not cfg.peers:
        return None
    ep = cfg.peers[0].get("Endpoint")
    if not ep:
        return None
    try:
        return parse_endpoint(ep)[0]
    except (ConfigError, ValueError):
        return None
