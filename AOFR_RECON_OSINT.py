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
#   Módulo : CATEGORIA 1 — Reconhecimento & OSINT
#   Versão : 1.0.0
#   Uso    : Exclusivo para ambientes autorizados / Pentest legal
# ============================================================

import socket
import ssl
import subprocess
import json
import re
import sys
import ipaddress
import datetime
import urllib.request
import urllib.parse
from concurrent.futures import ThreadPoolExecutor, as_completed


# ──────────────────────────────────────────────
#  BANNER
# ──────────────────────────────────────────────
BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║         A O F R   T E C H   —   C Y B E R S E C             ║
║      Atitude  ·  Orientação  ·  Força  ·  Resultado          ║
║──────────────────────────────────────────────────────────────║
║  Módulo  : Reconhecimento & OSINT                            ║
║  Autor   : Alfredo Ociola Francisco Romano                   ║
║  Versão  : 1.0.0                                            ║
╚══════════════════════════════════════════════════════════════╝
"""

AVISO = """
[!] AVISO LEGAL — AOFR TECH
    Este script destina-se EXCLUSIVAMENTE a:
    - Testes de penetração com autorização escrita
    - Auditoria de infraestrutura própria
    - Fins educativos e de pesquisa
    O uso não autorizado é crime nos termos da lei.
"""


# ──────────────────────────────────────────────
#  CORES (ANSI)
# ──────────────────────────────────────────────
class Cor:
    RESET  = "\033[0m"
    VERDE  = "\033[92m"
    AZUL   = "\033[94m"
    AMARELO= "\033[93m"
    VERMELHO="\033[91m"
    CIANO  = "\033[96m"
    NEGRITO= "\033[1m"


def ok(msg):   print(f"  {Cor.VERDE}[+]{Cor.RESET} {msg}")
def info(msg): print(f"  {Cor.AZUL}[*]{Cor.RESET} {msg}")
def warn(msg): print(f"  {Cor.AMARELO}[!]{Cor.RESET} {msg}")
def erro(msg): print(f"  {Cor.VERMELHO}[-]{Cor.RESET} {msg}")
def titulo(t): print(f"\n{Cor.NEGRITO}{Cor.CIANO}{'─'*60}\n  {t}\n{'─'*60}{Cor.RESET}")


# ──────────────────────────────────────────────
#  FERRAMENTA 1 — Resolução DNS completa
# ──────────────────────────────────────────────
def dns_lookup(alvo: str) -> dict:
    """
    Realiza resolução DNS para múltiplos tipos de registo:
    A, AAAA, MX, NS, TXT, CNAME.
    Usa apenas a biblioteca padrão do Python (socket + nslookup).
    """
    titulo("DNS LOOKUP — Resolução Completa")
    resultado = {"alvo": alvo, "registros": {}}

    # Tipos suportados via nslookup/host
    tipos = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]

    for tipo in tipos:
        try:
            proc = subprocess.run(
                ["nslookup", f"-type={tipo}", alvo],
                capture_output=True, text=True, timeout=5
            )
            linhas = [l.strip() for l in proc.stdout.splitlines()
                      if l.strip() and "answer" not in l.lower()
                      and "server" not in l.lower()[:10]
                      and "address" not in l.lower()[:10]]
            if linhas:
                resultado["registros"][tipo] = linhas
                ok(f"{tipo:6s} → {linhas[0]}")
                for l in linhas[1:]:
                    print(f"          {l}")
        except Exception:
            pass

    # Resolução direta via socket
    try:
        ips = socket.getaddrinfo(alvo, None)
        ipv4 = list({r[4][0] for r in ips if r[0] == socket.AF_INET})
        ipv6 = list({r[4][0] for r in ips if r[0] == socket.AF_INET6})
        resultado["ipv4"] = ipv4
        resultado["ipv6"] = ipv6
        ok(f"IPv4 resolvido : {', '.join(ipv4)}")
        if ipv6:
            ok(f"IPv6 resolvido : {', '.join(ipv6)}")
    except Exception as e:
        erro(f"Falha na resolução: {e}")

    return resultado


# ──────────────────────────────────────────────
#  FERRAMENTA 2 — WHOIS simplificado
# ──────────────────────────────────────────────
def whois_lookup(alvo: str) -> dict:
    """
    Consulta WHOIS via protocolo raw (porta 43) ao servidor
    whois.iana.org para obter informações de registo de domínio.
    """
    titulo("WHOIS — Informação de Registo")
    resultado = {}

    # Campos de interesse
    campos = {
        "Registrar":          r"Registrar:\s*(.+)",
        "Creation Date":      r"Creation Date:\s*(.+)",
        "Expiry Date":        r"Registry Expiry Date:\s*(.+)",
        "Name Servers":       r"Name Server:\s*(.+)",
        "Registrant Org":     r"Registrant Organization:\s*(.+)",
        "Registrant Country": r"Registrant Country:\s*(.+)",
        "Status":             r"Domain Status:\s*(.+)",
        "DNSSEC":             r"DNSSEC:\s*(.+)",
    }

    try:
        # Determinar servidor WHOIS correto (via iana)
        with socket.create_connection(("whois.iana.org", 43), timeout=8) as s:
            tld = alvo.split(".")[-1]
            s.sendall(f"{tld}\r\n".encode())
            resp = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                resp += data
        texto = resp.decode(errors="ignore")

        # Extrair servidor WHOIS do TLD
        m = re.search(r"whois:\s*(\S+)", texto, re.IGNORECASE)
        servidor_whois = m.group(1) if m else "whois.verisign-grs.com"

        # Consultar servidor WHOIS do domínio
        with socket.create_connection((servidor_whois, 43), timeout=8) as s:
            s.sendall(f"{alvo}\r\n".encode())
            resp = b""
            while True:
                data = s.recv(4096)
                if not data:
                    break
                resp += data
        texto = resp.decode(errors="ignore")

        for campo, padrao in campos.items():
            matches = re.findall(padrao, texto, re.IGNORECASE)
            if matches:
                valor = matches[0].strip()
                resultado[campo] = valor
                ok(f"{campo:22s}: {valor}")

    except Exception as e:
        erro(f"Erro WHOIS: {e}")

    return resultado


# ──────────────────────────────────────────────
#  FERRAMENTA 3 — Enumeração de Subdomínios
# ──────────────────────────────────────────────
WORDLIST_SUBDOMINIOS = [
    "www", "mail", "ftp", "remote", "blog", "webmail", "server",
    "ns1", "ns2", "smtp", "secure", "vpn", "m", "shop", "dev",
    "admin", "portal", "api", "app", "staging", "test", "cloud",
    "cdn", "static", "media", "files", "backup", "db", "database",
    "git", "jenkins", "ci", "monitor", "sso", "auth", "login",
    "intranet", "internal", "extranet", "mx", "mx1", "mx2",
    "pop", "pop3", "imap", "exchange", "autodiscover", "owa",
    "hr", "crm", "erp", "jira", "confluence", "wiki", "support",
    "helpdesk", "ticket", "dashboard", "panel", "cpanel", "whm",
    "plesk", "phpmyadmin", "pma", "old", "new", "demo", "beta",
]


def enumerar_subdominios(dominio: str, workers: int = 30) -> list:
    """
    Enumeração de subdomínios por força bruta DNS.
    Usa ThreadPoolExecutor para paralelismo.
    """
    titulo(f"ENUMERAÇÃO DE SUBDOMÍNIOS — {dominio}")
    encontrados = []

    def testar(sub):
        alvo = f"{sub}.{dominio}"
        try:
            ip = socket.gethostbyname(alvo)
            return (alvo, ip)
        except Exception:
            return None

    info(f"Testando {len(WORDLIST_SUBDOMINIOS)} subdomínios com {workers} threads...")

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futuros = {ex.submit(testar, s): s for s in WORDLIST_SUBDOMINIOS}
        for fut in as_completed(futuros):
            res = fut.result()
            if res:
                ok(f"Encontrado: {res[0]:40s} → {res[1]}")
                encontrados.append({"subdominio": res[0], "ip": res[1]})

    info(f"Total encontrado: {len(encontrados)} subdomínio(s)")
    return encontrados


# ──────────────────────────────────────────────
#  FERRAMENTA 4 — Extração de Metadados HTTP
# ──────────────────────────────────────────────
HEADERS_INTERESSE = [
    "Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version",
    "X-Generator", "X-Drupal-Cache", "X-WordPress", "Via",
    "X-Forwarded-For", "X-Real-IP", "CF-RAY", "X-Cache",
    "Strict-Transport-Security", "Content-Security-Policy",
    "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection",
    "Access-Control-Allow-Origin", "Set-Cookie", "WWW-Authenticate",
    "X-Backend-Server", "X-Varnish", "X-Request-ID",
]


def extrair_headers_http(url: str) -> dict:
    """
    Extrai headers HTTP reveladores de tecnologia e configurações
    de segurança. Identifica tecnologias expostas e headers ausentes.
    """
    titulo(f"FINGERPRINT HTTP — {url}")
    resultado = {"url": url, "headers": {}, "ausentes": [], "tecnologias": []}

    if not url.startswith("http"):
        url = "https://" + url

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        req = urllib.request.Request(url, headers={"User-Agent": "AOFR-TECH-Scanner/1.0"})
        with urllib.request.urlopen(req, context=ctx, timeout=8) as resp:
            headers_raw = dict(resp.headers)
            resultado["status"] = resp.status
            ok(f"Status HTTP : {resp.status}")
            ok(f"URL Final  : {resp.url}")

            # Headers de tecnologia
            print(f"\n  {Cor.AMARELO}[TECNOLOGIA DETECTADA]{Cor.RESET}")
            for h in ["Server", "X-Powered-By", "X-AspNet-Version", "X-Generator"]:
                val = headers_raw.get(h) or headers_raw.get(h.lower())
                if val:
                    ok(f"  {h}: {val}")
                    resultado["tecnologias"].append(f"{h}: {val}")

            # Headers de segurança
            print(f"\n  {Cor.AZUL}[HEADERS DE SEGURANÇA]{Cor.RESET}")
            seg = ["Strict-Transport-Security", "Content-Security-Policy",
                   "X-Frame-Options", "X-Content-Type-Options", "X-XSS-Protection"]
            for h in seg:
                val = headers_raw.get(h) or headers_raw.get(h.lower())
                if val:
                    ok(f"  {h}: {val[:80]}")
                else:
                    warn(f"  AUSENTE → {h}")
                    resultado["ausentes"].append(h)

            resultado["headers"] = {k: v for k, v in headers_raw.items()}

    except Exception as e:
        erro(f"Erro ao conectar: {e}")

    return resultado


# ──────────────────────────────────────────────
#  FERRAMENTA 5 — Verificação de Certificado SSL
# ──────────────────────────────────────────────
def analisar_ssl(host: str, porta: int = 443) -> dict:
    """
    Extrai e analisa o certificado SSL/TLS:
    validade, emissor, SANs, versão TLS, cifras.
    """
    titulo(f"ANÁLISE SSL/TLS — {host}:{porta}")
    resultado = {}

    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host, porta), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                versao = ssock.version()
                cifra = ssock.cipher()

                ok(f"Versão TLS    : {versao}")
                ok(f"Cifra         : {cifra[0]} / {cifra[1]} bits")

                # Datas
                not_before = cert.get("notBefore", "N/A")
                not_after  = cert.get("notAfter",  "N/A")
                ok(f"Válido de     : {not_before}")
                ok(f"Válido até    : {not_after}")

                # Expiração
                try:
                    exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                    dias = (exp - datetime.datetime.utcnow()).days
                    if dias < 30:
                        warn(f"Certificado expira em {dias} dias!")
                    else:
                        ok(f"Expira em     : {dias} dias")
                except Exception:
                    pass

                # Emissor
                emissor = dict(x[0] for x in cert.get("issuer", []))
                ok(f"Emissor       : {emissor.get('organizationName', 'N/A')}")
                ok(f"CN Emissor    : {emissor.get('commonName', 'N/A')}")

                # SANs (Subject Alternative Names)
                sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]
                if sans:
                    ok(f"SANs ({len(sans)})     : {', '.join(sans[:5])}")
                    if len(sans) > 5:
                        info(f"              + {len(sans)-5} mais...")

                # Versão TLS fraca?
                if versao in ("TLSv1", "TLSv1.1", "SSLv3"):
                    warn(f"VERSÃO TLS INSEGURA DETECTADA: {versao}")

                resultado = {
                    "versao_tls": versao,
                    "cifra": cifra[0],
                    "bits": cifra[1],
                    "valido_ate": not_after,
                    "emissor": emissor,
                    "sans": sans,
                }

    except ssl.SSLError as e:
        erro(f"Erro SSL: {e}")
    except Exception as e:
        erro(f"Erro de conexão: {e}")

    return resultado


# ──────────────────────────────────────────────
#  EXPORTAR RELATÓRIO JSON
# ──────────────────────────────────────────────
def exportar_relatorio(dados: dict, nome_arquivo: str = None):
    """Exporta resultados para JSON com carimbo AOFR TECH."""
    if not nome_arquivo:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome_arquivo = f"AOFR_RECON_{ts}.json"

    relatorio = {
        "empresa":  "AOFR TECH",
        "slogan":   "Atitude Orientação Força Resultado",
        "autor":    "Alfredo Ociola Francisco Romano",
        "modulo":   "Reconhecimento & OSINT",
        "versao":   "1.0.0",
        "gerado_em": datetime.datetime.now().isoformat(),
        "dados":    dados,
    }

    with open(nome_arquivo, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, indent=2, ensure_ascii=False)

    ok(f"Relatório exportado: {nome_arquivo}")
    return nome_arquivo


# ──────────────────────────────────────────────
#  MENU PRINCIPAL
# ──────────────────────────────────────────────
def menu():
    print(BANNER)
    print(AVISO)

    print(f"{Cor.NEGRITO}  Ferramentas disponíveis:{Cor.RESET}")
    print("  [1] DNS Lookup completo")
    print("  [2] WHOIS de domínio")
    print("  [3] Enumeração de Subdomínios")
    print("  [4] Fingerprint HTTP (Headers)")
    print("  [5] Análise de Certificado SSL/TLS")
    print("  [6] Executar tudo (relatório completo)")
    print("  [0] Sair")

    opcao = input(f"\n{Cor.CIANO}  AOFR >{Cor.RESET} ").strip()

    if opcao == "0":
        print(f"\n  {Cor.VERDE}AOFR TECH — Até logo!{Cor.RESET}\n")
        sys.exit(0)

    alvo = input(f"  Alvo (domínio ou URL): ").strip()
    if not alvo:
        erro("Alvo não pode ser vazio.")
        return

    todos = {}

    if opcao in ("1", "6"):
        todos["dns"] = dns_lookup(alvo)

    if opcao in ("2", "6"):
        todos["whois"] = whois_lookup(alvo)

    if opcao in ("3", "6"):
        todos["subdominios"] = enumerar_subdominios(alvo)

    if opcao in ("4", "6"):
        url = alvo if alvo.startswith("http") else f"https://{alvo}"
        todos["http_headers"] = extrair_headers_http(url)

    if opcao in ("5", "6"):
        host = alvo.replace("https://", "").replace("http://", "").split("/")[0]
        todos["ssl"] = analisar_ssl(host)

    if todos:
        exportar = input(f"\n  Exportar relatório JSON? (s/n): ").strip().lower()
        if exportar == "s":
            exportar_relatorio(todos)

    print(f"\n  {Cor.VERDE}{Cor.NEGRITO}AOFR TECH — Atitude Orientação Força Resultado{Cor.RESET}\n")


# ──────────────────────────────────────────────
#  ENTRADA
# ──────────────────────────────────────────────
if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        print(f"\n\n  {Cor.AMARELO}[!] Interrompido pelo utilizador. AOFR TECH.{Cor.RESET}\n")
        sys.exit(0)
