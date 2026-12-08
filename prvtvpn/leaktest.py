"""Leak-Test: Läuft wirklich alles durch das VPN?

Geprüft wird:
1. Öffentliche IPv4-Adresse  -> muss die des VPN-Servers sein.
2. Öffentliche IPv6-Adresse  -> darf nicht die des lokalen Anschlusses sein
   (entweder über das VPN oder ganz blockiert).
3. DNS-Leak                  -> welcher Resolver fragt für uns im Internet?
   (``whoami.akamai.net`` liefert die IP des anfragenden Resolvers.)
4. Kill-Switch-Voraussetzungen der Konfiguration.
"""

from __future__ import annotations

import ipaddress
import socket
import ssl
import urllib.request
from dataclasses import dataclass

from . import wgconfig

IPV4_SERVICES = ["https://api.ipify.org", "https://ipv4.icanhazip.com"]
IPV6_SERVICES = ["https://api6.ipify.org", "https://ipv6.icanhazip.com"]

QUAD9_PREFIXES = [ipaddress.ip_network(n) for n in (
    "9.9.9.0/24", "149.112.112.0/24", "2620:fe::/48",
)]


@dataclass
class CheckResult:
    name: str
    status: str        # "ok", "warnung", "fehler", "info"
    detail: str

    def __str__(self) -> str:
        sym = {"ok": "✔", "warnung": "⚠", "fehler": "✖", "info": "ℹ"}.get(self.status, "?")
        return f"{sym} {self.name}: {self.detail}"


def _fetch_ip(urls: list[str], timeout: float = 8.0) -> str | None:
    ctx = ssl.create_default_context()
    for url in urls:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "prvtvpn-leaktest"})
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
                txt = r.read(100).decode("ascii", "replace").strip()
            return str(ipaddress.ip_address(txt))
        except Exception:
            continue
    return None


def _resolve_all(host: str) -> set[str]:
    try:
        return {ai[4][0] for ai in socket.getaddrinfo(host, None)}
    except OSError:
        return set()


def resolver_egress_ip() -> str | None:
    """IP-Adresse des DNS-Resolvers, der für uns rekursiv auflöst."""
    try:
        return socket.gethostbyname("whoami.akamai.net")
    except OSError:
        return None


def run(conf_text: str | None, server_host: str | None) -> list[CheckResult]:
    results: list[CheckResult] = []
    server_ips: set[str] = set()
    if server_host:
        try:
            ipaddress.ip_address(server_host)
            server_ips = {server_host}
        except ValueError:
            server_ips = _resolve_all(server_host)

    # 1) IPv4
    ip4 = _fetch_ip(IPV4_SERVICES)
    if ip4 is None:
        results.append(CheckResult("IPv4", "fehler", "Keine Internetverbindung über IPv4 (Tunnel aktiv? Server erreichbar?)"))
    elif ip4 in server_ips:
        results.append(CheckResult("IPv4", "ok", f"Öffentliche Adresse {ip4} = VPN-Server. Deine echte IP ist verborgen."))
    elif server_ips:
        results.append(CheckResult("IPv4", "warnung",
                                   f"Öffentliche Adresse {ip4} ist NICHT die Server-Adresse "
                                   f"({', '.join(sorted(server_ips))}). Ist der Tunnel verbunden?"))
    else:
        results.append(CheckResult("IPv4", "info", f"Öffentliche Adresse: {ip4}"))

    # 2) IPv6
    ip6 = _fetch_ip(IPV6_SERVICES, timeout=5.0)
    if ip6 is None:
        results.append(CheckResult("IPv6", "ok", "Kein IPv6 nach außen – kein IPv6-Leak möglich."))
    elif ip6 in server_ips:
        results.append(CheckResult("IPv6", "ok", f"IPv6 {ip6} = VPN-Server."))
    else:
        results.append(CheckResult("IPv6", "info",
                                   f"IPv6-Adresse {ip6}. Bei Voll-Tunnel (::/0) läuft auch IPv6 über den Server – "
                                   "prüfe, ob das die IPv6-Adresse deines Servers ist."))

    # 3) DNS
    rip = resolver_egress_ip()
    if rip is None:
        results.append(CheckResult("DNS", "warnung", "DNS-Test nicht möglich (whoami.akamai.net nicht auflösbar)."))
    else:
        rip_obj = ipaddress.ip_address(rip)
        if rip in server_ips:
            results.append(CheckResult("DNS", "ok", f"DNS-Anfragen laufen über deinen Server ({rip}). Kein DNS-Leak."))
        elif any(rip_obj in n for n in QUAD9_PREFIXES):
            results.append(CheckResult("DNS", "ok", f"DNS läuft über Quad9 ({rip}) – verschlüsselt vom Server aus."))
        elif ip4 and rip == ip4:
            results.append(CheckResult("DNS", "ok", f"DNS-Resolver nutzt dieselbe Ausgangs-IP wie das VPN ({rip})."))
        else:
            results.append(CheckResult("DNS", "warnung",
                                       f"DNS-Anfragen kommen von {rip} – das ist weder dein Server noch Quad9. "
                                       "Möglicher DNS-Leak (oder dein Anbieter nutzt eine andere Ausgangs-IP)."))

    # 4) Konfiguration
    if conf_text:
        try:
            cfg = wgconfig.parse(conf_text)
            findings = wgconfig.audit(cfg)
            bad = [x for x in findings if x.level in ("fehler", "warnung")]
            if not bad:
                results.append(CheckResult("Kill-Switch", "ok",
                                           "Voll-Tunnel mit einem Peer (0.0.0.0/0 + ::/0): WireGuard blockiert jeden "
                                           "Verkehr außerhalb des Tunnels, solange er aktiv ist."))
            else:
                for x in bad:
                    results.append(CheckResult("Konfiguration", "warnung", x.message))
        except wgconfig.ConfigError as e:
            results.append(CheckResult("Konfiguration", "fehler", str(e)))
    return results


def summary(results: list[CheckResult]) -> str:
    if any(r.status == "fehler" for r in results):
        return "PROBLEM gefunden"
    if any(r.status == "warnung" for r in results):
        return "Bitte Warnungen prüfen"
    return "Alles dicht – kein Leak gefunden"
