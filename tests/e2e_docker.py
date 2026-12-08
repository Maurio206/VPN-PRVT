"""Ende-zu-Ende-Test mit Docker (echter WireGuard-Tunnel zwischen zwei Containern).

    python tests/e2e_docker.py [--image ubuntu:24.04] [--user root|deploy] [--keep]

Ablauf:
  1. Server-Container (frisches Debian/Ubuntu mit nur SSH) starten.
  2. Vom Windows-Host aus mit dem ECHTEN Prvt-VPN-Code (remote.provision über
     ssh.exe) einrichten – inkl. Paketinstallation, Firewall, DNS.
  3. Client-Container verbindet sich mit der erzeugten Konfiguration.
  4. Prüfungen: Handshake, Ping, DNS + DNSSEC, Internet über den Tunnel,
     Firewall, Client-Isolation, Idempotenz, Geräteverwaltung.
"""

from __future__ import annotations

import argparse
import base64
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from prvtvpn import remote, wgconfig  # noqa: E402

NET = "prvt-e2e-net"
SRV = "prvt-e2e-srv"
CLI = "prvt-e2e-cli"
CLI2 = "prvt-e2e-cli2"
SSH_PORT = 2222

failures: list[str] = []


def sh(*args: str, check: bool = True, input_text: str | None = None, timeout: int = 900) -> subprocess.CompletedProcess:
    cp = subprocess.run(list(args), capture_output=True, text=True, input=input_text, timeout=timeout,
                        encoding="utf-8", errors="replace")
    if check and cp.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:4])}... rc={cp.returncode}\n{cp.stdout}\n{cp.stderr}")
    return cp


def dexec(container: str, cmd: str, check: bool = True, timeout: int = 300) -> subprocess.CompletedProcess:
    return sh("docker", "exec", container, "bash", "-c", cmd, check=check, timeout=timeout)


def check(name: str, ok: bool, detail: str = "") -> None:
    print(f"  [{'OK ' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail and not ok else ""))
    if not ok:
        failures.append(name)


def cleanup() -> None:
    for c in (SRV, CLI, CLI2):
        sh("docker", "rm", "-f", c, check=False)
    sh("docker", "network", "rm", NET, check=False)


def build_images(image: str) -> tuple[str, str]:
    tag = image.replace(":", "-").replace("/", "-")
    srv_img, cli_img = f"prvt-e2e-srv:{tag}", f"prvt-e2e-cli:{tag}"
    srv_df = f"""FROM {image}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server sudo \\
 && mkdir -p /run/sshd && useradd -m -s /bin/bash deploy \\
 && echo 'deploy ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/deploy && chmod 440 /etc/sudoers.d/deploy
CMD ["/usr/sbin/sshd","-D","-e"]
"""
    cli_df = f"""FROM {image}
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \\
    wireguard-tools iproute2 iputils-ping dnsutils curl ca-certificates iptables procps
CMD ["sleep","infinity"]
"""
    for img, df in ((srv_img, srv_df), (cli_img, cli_df)):
        print(f"Baue {img} ...")
        sh("docker", "build", "-t", img, "-", input_text=df, timeout=1200)
    return srv_img, cli_img


def make_ssh_key(tmp: Path) -> tuple[Path, str]:
    key = tmp / "id_ed25519"
    sh("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key))
    # Windows-OpenSSH verlangt, dass nur der Benutzer den Schlüssel lesen darf
    user = os.environ.get("USERNAME", "")
    sh("icacls", str(key), "/inheritance:r", "/grant:r", f"{user}:F", check=False)
    return key, (tmp / "id_ed25519.pub").read_text().strip()


def wg_keypair(container: str) -> tuple[str, str]:
    priv = dexec(container, "wg genkey").stdout.strip()
    pub = dexec(container, f"echo '{priv}' | wg pubkey").stdout.strip()
    return priv, pub


def bring_up_client(container: str, conf_text: str, server_ip: str, port: int) -> None:
    cfg = wgconfig.parse(conf_text)
    # Im Test liegt der Server unter seiner Docker-Netz-IP statt der SSH-Adresse 127.0.0.1
    cfg.peers[0].remove("Endpoint")
    cfg.peers[0].entries.append(("Endpoint", f"{server_ip}:{port}"))
    cfg.interface.remove("DNS")          # resolvconf gibt es im Container nicht; DNS wird direkt geprüft
    text = cfg.render()
    b64 = base64.b64encode(text.encode()).decode()
    dexec(container, f"umask 077; mkdir -p /etc/wireguard; echo {b64} | base64 -d > /etc/wireguard/prvtvpn.conf"
                     " && wg-quick up prvtvpn")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", default="ubuntu:24.04")
    ap.add_argument("--user", default="root")
    ap.add_argument("--dns", default="recursive", choices=["recursive", "quad9"])
    ap.add_argument("--other-service", action="store_true",
                    help="Simuliert einen Server mit weiteren Diensten (wie Coolify/Docker)")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()

    cleanup()
    srv_img, cli_img = build_images(a.image)
    sh("docker", "network", "create", NET)
    sh("docker", "run", "-d", "--name", SRV, "--hostname", "vpn-server", "--network", NET, "--privileged",
       "-p", f"127.0.0.1:{SSH_PORT}:22", srv_img)
    for c in (CLI, CLI2):
        sh("docker", "run", "-d", "--name", c, "--network", NET, "--privileged", cli_img)
    server_ip = sh("docker", "inspect", "-f", "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}", SRV).stdout.strip()
    print(f"Server-Container: {server_ip}  (SSH über 127.0.0.1:{SSH_PORT}, Benutzer {a.user})")

    tmp = Path(tempfile.mkdtemp(prefix="prvt-e2e-"))
    key, pubkey_line = make_ssh_key(tmp)
    home = "/root" if a.user == "root" else f"/home/{a.user}"
    dexec(SRV, f"mkdir -p {home}/.ssh && echo '{pubkey_line}' >> {home}/.ssh/authorized_keys && "
               f"chmod 700 {home}/.ssh && chmod 600 {home}/.ssh/authorized_keys && chown -R {a.user}: {home}/.ssh")
    known = tmp / "known_hosts"

    # ---- 1) Einrichtung mit dem echten Client-Code
    print("\n[1] Server-Einrichtung über remote.provision (ssh.exe) ...")
    if a.other_service:
        # Ein fremder Webdienst auf Port 8080 (wie eine Coolify-App)
        sh("docker", "exec", "-d", SRV, "perl", "-MIO::Socket::INET", "-e",
           "$s=IO::Socket::INET->new(LocalPort=>8080,Listen=>5,ReuseAddr=>1) or die; while($c=$s->accept){close $c}")
        time.sleep(1)
    cli_priv, cli_pub = wg_keypair(CLI)
    target =remote.ServerTarget(host="127.0.0.1", ssh_user=a.user, ssh_port=SSH_PORT, ssh_key=key,
                                 vpn_port=51820, dns_mode=a.dns)
    orig_args = remote.ssh_base_args

    def test_args(t, **kw):
        args = orig_args(t, **kw)
        return args[:1] + ["-o", f"UserKnownHostsFile={known}"] + args[1:]

    remote.ssh_base_args = test_args
    t0 = time.time()
    log_lines: list[str] = []

    def logf(line: str) -> None:
        log_lines.append(line)
        if os.environ.get("E2E_VERBOSE") or "FEHLER" in line or "WARNUNG" in line:
            print("    |", line)

    res = remote.provision(target, "laptop", cli_pub, batch=True, log=logf)
    print(f"  Einrichtung dauerte {time.time() - t0:.0f} s")
    check("Server liefert gültiges Ergebnis", wgconfig.is_valid_key(res.server_public_key))
    check("Selbsttest erfolgreich", any("Selbsttest erfolgreich" in ln for ln in log_lines))
    conf = wgconfig.build_client_config(
        private_key=cli_priv, address4=res.address4, address6=res.address6,
        dns=[res.dns4] + ([res.dns6] if res.dns6 else []), server_public_key=res.server_public_key,
        preshared_key=res.preshared_key, endpoint_host="127.0.0.1", endpoint_port=res.listen_port)

    # ---- 2) Tunnel
    print("\n[2] Client verbindet sich ...")
    bring_up_client(CLI, conf, server_ip, res.listen_port)
    ok = False
    for _ in range(10):
        if dexec(CLI, "ping -c1 -W2 " + res.dns4, check=False).returncode == 0:
            ok = True
            break
        time.sleep(1)
    check("Ping zum Server durch den Tunnel", ok)
    hs = dexec(CLI, "wg show prvtvpn latest-handshakes").stdout.split()
    check("WireGuard-Handshake", len(hs) == 2 and hs[1] != "0", " ".join(hs))
    if res.dns6:
        check("IPv6 im Tunnel (Ping Server-ULA)",
              dexec(CLI, f"ping -6 -c1 -W2 {res.dns6}", check=False).returncode == 0)
    route = dexec(CLI, "ip route get 1.1.1.1").stdout
    check("Gesamter Verkehr geht in den Tunnel", "dev prvtvpn" in route, route.strip())

    # ---- 3) DNS
    print("\n[3] DNS ...")
    d = dexec(CLI, f"dig +time=5 +tries=2 @{res.dns4} example.com A +short", check=False)
    check("DNS-Auflösung über eigenen Resolver", d.returncode == 0 and d.stdout.strip() != "", d.stdout + d.stderr)
    d = dexec(CLI, f"dig +time=5 +tries=2 @{res.dns4} dnssec-failed.org A", check=False)
    check("DNSSEC-Validierung (gefälschte Zone wird abgelehnt)", "SERVFAIL" in d.stdout, d.stdout[-300:])
    d = dexec(CLI, f"dig +time=5 +tries=2 @{res.dns4} cloudflare.com A +dnssec", check=False)
    check("DNSSEC: AD-Flag bei signierter Zone", " ad" in d.stdout.split("flags:")[1].split(";")[0] if "flags:" in d.stdout else False)
    d = dexec(CLI2, f"dig +time=2 +tries=1 @{server_ip} example.com A", check=False)
    check("DNS-Resolver von außen NICHT erreichbar", "ANSWER SECTION" not in d.stdout)
    d = dexec(CLI2, f"dig +time=2 +tries=1 @{res.dns4} example.com", check=False)
    check("DNS ohne Tunnel nicht nutzbar", "ANSWER SECTION" not in d.stdout)

    # ---- 4) Internet über den Tunnel
    print("\n[4] Internet über den Tunnel ...")
    before = dexec(CLI, "wg show prvtvpn transfer").stdout.split()
    c = dexec(CLI, "curl -s -m 15 -o /dev/null -w '%{http_code}' --resolve example.com:443:$(dig +short "
                   f"@{res.dns4} example.com A | head -1) https://example.com", check=False)
    after = dexec(CLI, "wg show prvtvpn transfer").stdout.split()
    check("HTTPS-Abruf über den Tunnel", c.stdout.strip() in ("200", "301", "302"), c.stdout + c.stderr)
    check("Datenverkehr floss durch WireGuard", len(after) == 3 and int(after[1]) > int(before[1]) + 1000)

    # ---- 5) Firewall
    print("\n[5] Firewall & Isolation ...")
    nft = dexec(SRV, "nft list table inet prvtvpn").stdout
    check("Interne Netze aus dem VPN gesperrt", "172.16.0.0/12" in nft and "fc00::/7" in nft and "masquerade" in nft)
    c = dexec(CLI2, f"timeout 3 bash -c 'echo > /dev/tcp/{server_ip}/8080'", check=False)
    if a.other_service:
        check("Fremde Dienste erkannt, Warnung ausgegeben", any("weitere Dienste" in ln for ln in log_lines))
        check("Eingangs-Firewall bleibt aus (nichts kaputt)", "chain input" not in nft)
        check("Fremder Dienst (Port 8080) weiter erreichbar", c.returncode == 0, c.stderr)
    else:
        check("Eingangs-Firewall aktiv", "chain input" in nft and "policy drop" in nft)
        check("Unbekannter Port von außen gesperrt", c.returncode != 0)
    c = dexec(CLI2, f"timeout 5 bash -c 'echo > /dev/tcp/{server_ip}/22'", check=False)
    check("SSH weiterhin erreichbar (kein Aussperren)", c.returncode == 0, c.stderr)

    # Zweites Gerät per --generate (wie fürs Handy)
    out = dexec(SRV, ("" if a.user == "root" else "") + "prvt-vpn add-peer handy --generate --endpoint "
                f"{server_ip} 2>&1").stdout
    conf2 = out.split("-" * 64)[1].strip() if out.count("-" * 64) >= 2 else ""
    check("add-peer --generate liefert Konfiguration", "[Interface]" in conf2, out[-500:])
    if conf2:
        bring_up_client(CLI2, conf2 + "\n", server_ip, res.listen_port)
        time.sleep(1)
        check("Zweites Gerät verbunden",
              dexec(CLI2, f"ping -c1 -W3 {res.dns4}", check=False).returncode == 0)
        cli1_ip = res.address4.split("/")[0]
        check("Client-Isolation (Gerät 2 erreicht Gerät 1 NICHT)",
              dexec(CLI2, f"ping -c2 -W2 {cli1_ip}", check=False).returncode != 0)

    # ---- 6) Idempotenz: erneute Einrichtung darf bestehende Verbindungen nicht stören
    print("\n[6] Erneute Einrichtung (gleiches Gerät, neuer Schlüssel) ...")
    hs_before = dexec(CLI2, "wg show prvtvpn latest-handshakes").stdout.split()
    new_priv, new_pub = wg_keypair(CLI)
    log_lines.clear()
    res2 = remote.provision(target, "laptop", new_pub, batch=True, log=logf)
    check("Gleiche Adresse für gleiches Gerät", res2.address4 == res.address4)
    check("Gleicher Server-Schlüssel", res2.server_public_key == res.server_public_key)
    check("Tunnel lief ohne Neustart weiter (handy)",
          dexec(CLI2, f"ping -c1 -W3 {res.dns4}", check=False).returncode == 0)
    dexec(CLI, "wg-quick down prvtvpn", check=False)
    conf_new = wgconfig.build_client_config(
        private_key=new_priv, address4=res2.address4, address6=res2.address6, dns=[res2.dns4],
        server_public_key=res2.server_public_key, preshared_key=res2.preshared_key,
        endpoint_host="127.0.0.1", endpoint_port=res2.listen_port)
    bring_up_client(CLI, conf_new, server_ip, res2.listen_port)
    time.sleep(1)
    check("Neuer Schlüssel funktioniert", dexec(CLI, f"ping -c1 -W3 {res.dns4}", check=False).returncode == 0)

    # ---- 7) Verwaltung
    print("\n[7] Verwaltung ...")
    sudo = "" if a.user == "root" else "sudo "
    lst = dexec(SRV, "prvt-vpn list").stdout
    check("list zeigt beide Geräte", "laptop" in lst and "handy" in lst, lst)
    stt = dexec(SRV, "prvt-vpn status").stdout
    check("status: Tunnel & Firewall aktiv", "Tunnel:    aktiv" in stt and "Firewall:  aktiv" in stt, stt)
    dexec(SRV, "prvt-vpn remove-peer handy")
    dexec(CLI2, "wg set prvtvpn peer $(wg show prvtvpn peers) endpoint " + f"{server_ip}:{res.listen_port}", check=False)
    check("Entferntes Gerät hat keinen Zugang mehr",
          dexec(CLI2, f"ping -c2 -W2 {res.dns4}", check=False).returncode != 0)
    perms = dexec(SRV, "stat -c '%a' /etc/prvtvpn /etc/prvtvpn/server.key /etc/wireguard/prvtvpn.conf").stdout.split()
    check("Schlüsseldateien nur für root lesbar", perms == ["700", "600", "600"], " ".join(perms))
    bad = dexec(SRV, "prvt-vpn add-peer 'x;id' --generate", check=False)
    check("Ungültige Gerätenamen werden abgelehnt", bad.returncode != 0)
    bad = dexec(SRV, "prvt-vpn add-peer evil --pubkey 'abc'", check=False)
    check("Ungültige Schlüssel werden abgelehnt", bad.returncode != 0)
    _ = sudo

    print()
    if failures:
        print(f"FEHLGESCHLAGEN: {len(failures)} Prüfung(en): {', '.join(failures)}")
    else:
        print("ALLE PRÜFUNGEN BESTANDEN")
    if not a.keep:
        cleanup()
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
