#!/usr/bin/env python3
# ============================================================
#   ___   ___  ______ ____    _____ _____ ____ _   _
#  / _ \ / _ \|  ____|  _ \  |_   _| ____/ ___| | | |
# | | | | | | | |__  | |_) |   | | |  _|| |   | |_| |
# | |_| | |_| |  __| |  _ <    | | | |___| |___|  _  |
#  \___/ \___/|_|    |_| \_\   |_| |_____|\____|_| |_|
#
#   AOFR TECH — Atitude Orientação Força Resultado
#   Autor  : Alfredo Ociola Francisco Romano
#   Módulo : CATEGORIA 2 — Varredura & Enumeração
#   Versão : 1.0.0
#   Uso    : Exclusivo para ambientes autorizados / Pentest legal
# ============================================================

import socket
import sys
import json
import datetime
import ipaddress
from concurrent.futures import ThreadPoolExecutor, as_completed


BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║         A O F R   T E C H   —   C Y B E R S E C             ║
║      Atitude  ·  Orientação  ·  Força  ·  Resultado          ║
║──────────────────────────────────────────────────────────────║
║  Módulo  : Varredura & Enumeração                           ║
║  Autor   : Alfredo Ociola Francisco Romano                   ║
║  Versão  : 1.0.0                                            ║
╚══════════════════════════════════════════════════════════════╝
"""


class Cor:
    RESET   = "\033[0m"
    VERDE   = "\033[92m"
    AZUL    = "\033[94m"
    AMARELO = "\033[93m"
    VERMELHO= "\033[91m"
    CIANO   = "\033[96m"
    NEGRITO = "\033[1m"


def ok(msg):   print(f"  {Cor.VERDE}[+]{Cor.RESET} {msg}")
def info(msg): print(f"  {Cor.AZUL}[*]{Cor.RESET} {msg}")
def warn(msg): print(f"  {Cor.AMARELO}[!]{Cor.RESET} {msg}")
def erro(msg): print(f"  {Cor.VERMELHO}[-]{Cor.RESET} {msg}")
def titulo(t): print(f"\n{Cor.NEGRITO}{Cor.CIANO}{'─'*60}\n  {t}\n{'─'*60}{Cor.RESET}")


# ──────────────────────────────────────────────
#  BANNERS DE SERVIÇO (GRAB)
# ──────────────────────────────────────────────
PROBES = {
    21:   b"",
    22:   b"",
    25:   b"",
    80:   b"HEAD / HTTP/1.0\r\n\r\n",
    443:  b"HEAD / HTTP/1.0\r\n\r\n",
    3306: b"",
    5432: b"",
    6379: b"PING\r\n",
    8080: b"HEAD / HTTP/1.0\r\n\r\n",
    8443: b"HEAD / HTTP/1.0\r\n\r\n",
    27017:b"",
}

SERVICOS_CONHECIDOS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "RPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "SMTP-TLS", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 2049: "NFS", 3306: "MySQL",
    3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 5985: "WinRM",
    6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "Jupyter",
    9200: "Elasticsearch", 27017: "MongoDB", 50070: "Hadoop",
}


# ──────────────────────────────────────────────
#  FERRAMENTA 1 — Port Scanner TCP
# ──────────────────────────────────────────────
def scan_porta(host: str, porta: int, timeout: float = 0.8) -> dict | None:
    """Testa uma porta TCP e captura banner se possível."""
    try:
        with socket.create_connection((host, porta), timeout=timeout) as s:
            banner = ""
            probe = PROBES.get(porta, b"")
            if probe:
                s.sendall(probe)
            try:
                s.settimeout(1.0)
                banner = s.recv(1024).decode(errors="ignore").strip()[:120]
            except Exception:
                pass
            servico = SERVICOS_CONHECIDOS.get(porta, "?")
            return {"porta": porta, "servico": servico, "banner": banner}
    except Exception:
        return None


def port_scan(host: str, portas: list = None, workers: int = 100) -> list:
    """
    Scanner de portas TCP com captura de banner.
    Por padrão varre as 1000 portas mais comuns.
    """
    titulo(f"PORT SCAN TCP — {host}")

    if not portas:
        # Top 1000 portas mais comuns
        portas = list(range(1, 1025)) + [
            1433, 1521, 2049, 2181, 3306, 3389, 4443, 4848,
            5432, 5900, 5985, 6379, 7001, 8080, 8443, 8888,
            9090, 9200, 9300, 10000, 27017, 28017, 50070,
        ]

    try:
        ip = socket.gethostbyname(host)
        ok(f"IP resolvido : {ip}")
    except Exception:
        erro(f"Não foi possível resolver {host}")
        return []

    info(f"Varrendo {len(portas)} portas com {workers} threads...")
    abertas = []

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futuros = {ex.submit(scan_porta, host, p): p for p in portas}
        for fut in as_completed(futuros):
            res = fut.result()
            if res:
                banner_str = f" | {res['banner'][:60]}" if res["banner"] else ""
                ok(f"ABERTA {res['porta']:5d}/tcp  {res['servico']:15s}{banner_str}")
                abertas.append(res)

    abertas.sort(key=lambda x: x["porta"])
    info(f"Total de portas abertas: {len(abertas)}")
    return abertas


# ──────────────────────────────────────────────
#  FERRAMENTA 2 — Ping Sweep (host discovery)
# ──────────────────────────────────────────────
def _ping_host(ip: str) -> str | None:
    """Testa se host está activo via conexão TCP à porta 80 ou 443."""
    for porta in (80, 443, 22, 445, 8080):
        try:
            with socket.create_connection((str(ip), porta), timeout=0.5):
                return str(ip)
        except Exception:
            continue
    return None


def host_discovery(rede: str, workers: int = 100) -> list:
    """
    Descobre hosts activos numa sub-rede CIDR.
    Usa TCP connect em portas comuns (sem ICMP — não requer root).
    """
    titulo(f"HOST DISCOVERY — {rede}")
    activos = []

    try:
        net = ipaddress.ip_network(rede, strict=False)
        hosts = list(net.hosts())
    except ValueError as e:
        erro(f"Rede inválida: {e}")
        return []

    info(f"Varrendo {len(hosts)} hosts em {rede}...")

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futuros = {ex.submit(_ping_host, str(ip)): ip for ip in hosts}
        for fut in as_completed(futuros):
            res = fut.result()
            if res:
                try:
                    nome = socket.gethostbyaddr(res)[0]
                except Exception:
                    nome = "N/D"
                ok(f"Activo: {res:18s} ({nome})")
                activos.append({"ip": res, "hostname": nome})

    info(f"Hosts activos encontrados: {len(activos)}")
    return activos


# ──────────────────────────────────────────────
#  FERRAMENTA 3 — Enumeração de Directórios Web
# ──────────────────────────────────────────────
import urllib.request
import ssl

WORDLIST_WEB = [
    "admin", "administrator", "login", "panel", "dashboard", "console",
    "api", "api/v1", "api/v2", "wp-admin", "wp-login.php",
    "phpmyadmin", "pma", "mysql", "db", "database",
    "backup", "backups", "bkp", ".git", ".env", ".htaccess",
    "config", "config.php", "configuration.php", "settings",
    "upload", "uploads", "files", "media", "assets", "static",
    "images", "img", "js", "css", "includes", "include",
    "lib", "libs", "vendor", "node_modules", "src",
    "temp", "tmp", "cache", "logs", "log", "error.log",
    "access.log", "debug.log", "info.log",
    "robots.txt", "sitemap.xml", "crossdomain.xml", "security.txt",
    "README", "README.md", "CHANGELOG", "LICENSE",
    "test", "testing", "dev", "development", "staging",
    "old", "new", "v1", "v2", "v3", "archive",
    "portal", "intranet", "internal", "private",
    "user", "users", "register", "signup", "signin", "logout",
    "forgot", "reset", "password", "profile", "account",
    "search", "query", "ajax", "xhr", "graphql",
    "server-status", "server-info", ".well-known", "health",
    "status", "metrics", "actuator", "actuator/env",
    "actuator/health", "actuator/info", "swagger", "swagger-ui",
    "swagger-ui.html", "api-docs", "openapi.json",
]


def _testar_caminho(base_url: str, caminho: str, ctx) -> dict | None:
    url = f"{base_url.rstrip('/')}/{caminho}"
    try:
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "AOFR-TECH-DirEnum/1.0"},
            method="GET"
        )
        with urllib.request.urlopen(req, context=ctx, timeout=4) as resp:
            codigo = resp.status
            tamanho = len(resp.read())
            if codigo in (200, 201, 204, 301, 302, 307, 308, 401, 403):
                return {"url": url, "codigo": codigo, "tamanho": tamanho}
    except urllib.error.HTTPError as e:
        if e.code in (401, 403):
            return {"url": url, "codigo": e.code, "tamanho": 0}
    except Exception:
        pass
    return None


def enumerar_diretorios(base_url: str, workers: int = 20) -> list:
    """
    Enumera directórios e ficheiros comuns em servidores web.
    Detecta painéis de admin, ficheiros de configuração expostos, etc.
    """
    titulo(f"ENUMERAÇÃO WEB — {base_url}")
    encontrados = []

    if not base_url.startswith("http"):
        base_url = "https://" + base_url

    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    info(f"Testando {len(WORDLIST_WEB)} caminhos com {workers} threads...")

    CORES_CODIGO = {
        200: Cor.VERDE, 201: Cor.VERDE, 204: Cor.VERDE,
        301: Cor.AZUL,  302: Cor.AZUL,  307: Cor.AZUL, 308: Cor.AZUL,
        401: Cor.AMARELO, 403: Cor.AMARELO,
    }

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futuros = {ex.submit(_testar_caminho, base_url, c, ctx): c
                   for c in WORDLIST_WEB}
        for fut in as_completed(futuros):
            res = fut.result()
            if res:
                cor = CORES_CODIGO.get(res["codigo"], Cor.RESET)
                print(f"  {cor}[{res['codigo']}]{Cor.RESET} "
                      f"{res['url']:60s} ({res['tamanho']} bytes)")
                encontrados.append(res)

    encontrados.sort(key=lambda x: x["codigo"])
    info(f"Caminhos encontrados: {len(encontrados)}")
    return encontrados


# ──────────────────────────────────────────────
#  FERRAMENTA 4 — Banner Grabbing Multi-protocolo
# ──────────────────────────────────────────────
def banner_grab(host: str, portas: list = None) -> list:
    """
    Captura banners de múltiplos serviços para identificar
    versões e tecnologias expostas.
    """
    titulo(f"BANNER GRABBING — {host}")

    if not portas:
        portas = [21, 22, 23, 25, 80, 110, 143, 443, 445,
                  3306, 3389, 5432, 6379, 8080, 27017]

    resultados = []
    for porta in portas:
        probe = PROBES.get(porta, b"\r\n")
        try:
            with socket.create_connection((host, porta), timeout=3) as s:
                if probe:
                    s.sendall(probe)
                s.settimeout(2)
                banner = s.recv(2048).decode(errors="ignore").strip()
                if banner:
                    servico = SERVICOS_CONHECIDOS.get(porta, "?")
                    ok(f"Porta {porta:5d} ({servico:12s}): {banner[:80]}")
                    resultados.append({
                        "porta": porta, "servico": servico, "banner": banner
                    })
        except Exception:
            pass

    info(f"Banners capturados: {len(resultados)}")
    return resultados


# ──────────────────────────────────────────────
#  EXPORTAR RELATÓRIO
# ──────────────────────────────────────────────
def exportar_relatorio(dados: dict, nome: str = None):
    if not nome:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome = f"AOFR_SCAN_{ts}.json"
    relatorio = {
        "empresa": "AOFR TECH",
        "slogan": "Atitude Orientação Força Resultado",
        "autor": "Alfredo Ociola Francisco Romano",
        "modulo": "Varredura & Enumeração",
        "versao": "1.0.0",
        "gerado_em": datetime.datetime.now().isoformat(),
        "dados": dados,
    }
    with open(nome, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, indent=2, ensure_ascii=False)
    ok(f"Relatório exportado: {nome}")
    return nome


# ──────────────────────────────────────────────
#  MENU
# ──────────────────────────────────────────────
def menu():
    print(BANNER)
    print("  [1] Port Scan TCP (Top 1000)")
    print("  [2] Host Discovery (rede CIDR)")
    print("  [3] Enumeração de Directórios Web")
    print("  [4] Banner Grabbing multi-protocolo")
    print("  [5] Executar tudo (relatório completo)")
    print("  [0] Sair")

    opcao = input(f"\n{Cor.CIANO}  AOFR >{Cor.RESET} ").strip()
    if opcao == "0":
        sys.exit(0)

    todos = {}

    if opcao in ("1", "4", "5"):
        alvo = input("  Host / IP alvo: ").strip()
        if opcao in ("1", "5"):
            todos["port_scan"] = port_scan(alvo)
        if opcao in ("4", "5"):
            todos["banner_grab"] = banner_grab(alvo)

    if opcao in ("2", "5"):
        rede = input("  Rede CIDR (ex: 192.168.1.0/24): ").strip()
        todos["host_discovery"] = host_discovery(rede)

    if opcao in ("3", "5"):
        url = input("  URL base (ex: https://alvo.com): ").strip()
        todos["diretorios_web"] = enumerar_diretorios(url)

    if todos:
        if input("\n  Exportar relatório JSON? (s/n): ").strip().lower() == "s":
            exportar_relatorio(todos)

    print(f"\n  {Cor.VERDE}{Cor.NEGRITO}AOFR TECH — Atitude Orientação Força Resultado{Cor.RESET}\n")


if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        print(f"\n\n  {Cor.AMARELO}[!] Interrompido. AOFR TECH.{Cor.RESET}\n")
        sys.exit(0)
