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
#   Módulo : CATEGORIA 3 — Análise de Vulnerabilidades
#   Versão : 1.0.0
#   Uso    : Exclusivo para ambientes autorizados / Pentest legal
# ============================================================

import socket
import ssl
import json
import datetime
import urllib.request
import urllib.parse
import urllib.error
import re
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed


BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║         A O F R   T E C H   —   C Y B E R S E C             ║
║      Atitude  ·  Orientação  ·  Força  ·  Resultado          ║
║──────────────────────────────────────────────────────────────║
║  Módulo  : Análise de Vulnerabilidades                       ║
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


def ok(msg):    print(f"  {Cor.VERDE}[+]{Cor.RESET} {msg}")
def info(msg):  print(f"  {Cor.AZUL}[*]{Cor.RESET} {msg}")
def warn(msg):  print(f"  {Cor.AMARELO}[!]{Cor.RESET} {msg}")
def erro(msg):  print(f"  {Cor.VERMELHO}[-]{Cor.RESET} {msg}")
def vuln(msg):  print(f"  {Cor.VERMELHO}{Cor.NEGRITO}[VULN]{Cor.RESET} {msg}")
def titulo(t):  print(f"\n{Cor.NEGRITO}{Cor.CIANO}{'─'*60}\n  {t}\n{'─'*60}{Cor.RESET}")


def _ctx_inseguro():
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _get(url: str, timeout: int = 6, headers: dict = None) -> tuple:
    """Faz GET e retorna (status, headers_dict, body_str)."""
    h = {"User-Agent": "AOFR-TECH-VulnScan/1.0"}
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, context=_ctx_inseguro(), timeout=timeout) as r:
            return r.status, dict(r.headers), r.read().decode(errors="ignore")
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), ""
    except Exception:
        return 0, {}, ""


# ──────────────────────────────────────────────
#  FERRAMENTA 1 — Verificação de Headers de Segurança
# ──────────────────────────────────────────────
HEADERS_SEGURANCA = {
    "Strict-Transport-Security": {
        "desc": "HSTS — força HTTPS",
        "risco": "ALTO",
        "remediacao": "Adicionar: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    },
    "Content-Security-Policy": {
        "desc": "CSP — previne XSS e injecção",
        "risco": "ALTO",
        "remediacao": "Definir política CSP restritiva"
    },
    "X-Frame-Options": {
        "desc": "Protecção contra Clickjacking",
        "risco": "MÉDIO",
        "remediacao": "Adicionar: X-Frame-Options: DENY"
    },
    "X-Content-Type-Options": {
        "desc": "Previne MIME sniffing",
        "risco": "MÉDIO",
        "remediacao": "Adicionar: X-Content-Type-Options: nosniff"
    },
    "X-XSS-Protection": {
        "desc": "Protecção XSS (legado)",
        "risco": "BAIXO",
        "remediacao": "Adicionar: X-XSS-Protection: 1; mode=block"
    },
    "Referrer-Policy": {
        "desc": "Controlo de referrer",
        "risco": "BAIXO",
        "remediacao": "Adicionar: Referrer-Policy: strict-origin-when-cross-origin"
    },
    "Permissions-Policy": {
        "desc": "Controlo de funcionalidades do browser",
        "risco": "BAIXO",
        "remediacao": "Definir Permissions-Policy para desactivar APIs não necessárias"
    },
}


def verificar_headers_seguranca(url: str) -> dict:
    """
    Audita a presença e configuração de headers de segurança HTTP.
    Classifica por nível de risco.
    """
    titulo(f"AUDITORIA DE HEADERS — {url}")
    if not url.startswith("http"):
        url = "https://" + url

    status, headers_resp, _ = _get(url)
    if not status:
        erro("Falha ao conectar ao alvo.")
        return {}

    ok(f"Status: {status}")
    resultados = {"presentes": [], "ausentes": [], "url": url}

    headers_lower = {k.lower(): v for k, v in headers_resp.items()}

    print(f"\n  {'HEADER':40s} {'STATUS':12s} {'RISCO':8s}")
    print(f"  {'─'*40} {'─'*12} {'─'*8}")

    for header, meta in HEADERS_SEGURANCA.items():
        val = headers_lower.get(header.lower())
        if val:
            print(f"  {header:40s} {Cor.VERDE}PRESENTE{Cor.RESET}     {meta['risco']}")
            resultados["presentes"].append({"header": header, "valor": val})
        else:
            print(f"  {header:40s} {Cor.VERMELHO}AUSENTE{Cor.RESET}      {meta['risco']}")
            resultados["ausentes"].append({
                "header": header,
                "risco": meta["risco"],
                "remediacao": meta["remediacao"]
            })

    # Informações expostas
    print(f"\n  {Cor.AMARELO}[INFORMAÇÃO EXPOSTA]{Cor.RESET}")
    for h in ["Server", "X-Powered-By", "X-AspNet-Version"]:
        val = headers_lower.get(h.lower())
        if val:
            vuln(f"Tecnologia exposta — {h}: {val}")

    return resultados


# ──────────────────────────────────────────────
#  FERRAMENTA 2 — Detecção de Injecção SQL básica
# ──────────────────────────────────────────────
PAYLOADS_SQLI = [
    "'", "\"", "' OR '1'='1", "' OR 1=1--",
    "' OR 'x'='x", "\" OR \"x\"=\"x",
    "1' ORDER BY 1--", "1' ORDER BY 2--",
    "' UNION SELECT NULL--", "'; DROP TABLE users--",
    "' AND SLEEP(2)--", "' AND 1=CONVERT(int, @@version)--",
    "admin'--", "' OR EXISTS(SELECT * FROM users)--",
]

ERROS_SQL = [
    "sql syntax", "mysql_fetch", "ora-", "postgresql",
    "sqlite", "microsoft ole db", "odbc", "jdbc",
    "syntax error", "unclosed quotation", "quoted string",
    "invalid column", "unknown column", "table or view",
    "division by zero", "conversion failed",
]


def testar_sqli(url: str, params: list = None) -> list:
    """
    Testa parâmetros URL para injecção SQL por detecção de erros.
    Não realiza exploração — apenas identifica pontos suspeitos.
    """
    titulo(f"DETECÇÃO SQLi — {url}")
    vulnerabilidades = []

    if not url.startswith("http"):
        url = "https://" + url

    # Extrair parâmetros da URL ou usar lista fornecida
    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    params_teste = list(qs.keys()) if qs else (params or ["id", "q", "search", "user", "page"])

    info(f"Parâmetros a testar: {params_teste}")
    info(f"Payloads: {len(PAYLOADS_SQLI)}")

    for param in params_teste:
        for payload in PAYLOADS_SQLI:
            try:
                # Construir URL com payload
                novos_params = {p: "1" for p in params_teste}
                novos_params[param] = payload
                qs_enc = urllib.parse.urlencode(novos_params)
                url_teste = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{qs_enc}"

                _, _, corpo = _get(url_teste, timeout=5)
                corpo_lower = corpo.lower()

                for erro_sql in ERROS_SQL:
                    if erro_sql in corpo_lower:
                        vuln(f"Possível SQLi em param '{param}' com payload: {payload[:40]}")
                        vuln(f"Erro detectado: '{erro_sql}' na resposta")
                        vulnerabilidades.append({
                            "parametro": param,
                            "payload": payload,
                            "erro_detectado": erro_sql,
                            "url": url_teste,
                        })
                        break

            except Exception:
                pass

    if not vulnerabilidades:
        ok("Nenhuma injecção SQL óbvia detectada nos parâmetros testados.")

    return vulnerabilidades


# ──────────────────────────────────────────────
#  FERRAMENTA 3 — Detecção XSS Reflectido
# ──────────────────────────────────────────────
PAYLOADS_XSS = [
    "<script>alert('AOFR')</script>",
    "'\"><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "<body onload=alert(1)>",
    "<input onfocus=alert(1) autofocus>",
    "';alert(String.fromCharCode(88,83,83))//",
    "\"><img src=1 onerror=alert(1)>",
    "<iframe src=javascript:alert(1)>",
]


def testar_xss(url: str, params: list = None) -> list:
    """
    Detecta reflexão de payloads XSS na resposta HTTP.
    Identifica potencial XSS reflectido sem executar código.
    """
    titulo(f"DETECÇÃO XSS — {url}")
    vulnerabilidades = []

    if not url.startswith("http"):
        url = "https://" + url

    parsed = urllib.parse.urlparse(url)
    qs = urllib.parse.parse_qs(parsed.query)
    params_teste = list(qs.keys()) if qs else (params or ["q", "search", "s", "query", "name"])

    info(f"Parâmetros: {params_teste} | Payloads: {len(PAYLOADS_XSS)}")

    for param in params_teste:
        for payload in PAYLOADS_XSS:
            try:
                novos_params = {p: "test" for p in params_teste}
                novos_params[param] = payload
                qs_enc = urllib.parse.urlencode(novos_params)
                url_teste = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{qs_enc}"

                _, headers_r, corpo = _get(url_teste, timeout=5)

                csp = headers_r.get("Content-Security-Policy", "")
                if payload.lower() in corpo.lower():
                    vuln(f"XSS REFLECTIDO em param '{param}'")
                    vuln(f"Payload reflectido: {payload[:60]}")
                    if csp:
                        info(f"CSP presente (pode mitigar): {csp[:60]}")
                    vulnerabilidades.append({
                        "parametro": param,
                        "payload": payload,
                        "csp": csp,
                        "url": url_teste,
                    })

            except Exception:
                pass

    if not vulnerabilidades:
        ok("Nenhum XSS reflectido detectado nos parâmetros testados.")

    return vulnerabilidades


# ──────────────────────────────────────────────
#  FERRAMENTA 4 — Verificação de Credenciais Padrão
# ──────────────────────────────────────────────
CREDENCIAIS_PADRAO = [
    ("admin",    "admin"),
    ("admin",    "password"),
    ("admin",    "123456"),
    ("admin",    "admin123"),
    ("root",     "root"),
    ("root",     "toor"),
    ("root",     "password"),
    ("user",     "user"),
    ("test",     "test"),
    ("guest",    "guest"),
    ("operator", "operator"),
    ("support",  "support"),
]


def verificar_credenciais_padrao(host: str, porta: int, servico: str = "ssh") -> list:
    """
    Testa credenciais padrão em serviços comuns (SSH, FTP).
    Requer autorização explícita. Apenas para auditoria.
    """
    titulo(f"CREDENCIAIS PADRÃO — {servico.upper()} {host}:{porta}")
    encontradas = []

    warn("Este teste requer autorização expressa do proprietário do sistema.")

    if servico.lower() == "ftp":
        for user, passwd in CREDENCIAIS_PADRAO:
            try:
                with socket.create_connection((host, porta), timeout=4) as s:
                    s.recv(1024)  # banner
                    s.sendall(f"USER {user}\r\n".encode())
                    s.recv(1024)
                    s.sendall(f"PASS {passwd}\r\n".encode())
                    resp = s.recv(1024).decode(errors="ignore")
                    if "230" in resp:
                        vuln(f"FTP — Credencial válida: {user}:{passwd}")
                        encontradas.append({"user": user, "pass": passwd, "servico": "FTP"})
                    s.sendall(b"QUIT\r\n")
            except Exception:
                pass
    else:
        info(f"Serviço '{servico}' — verificação de credenciais via TCP básico.")
        for user, passwd in CREDENCIAIS_PADRAO[:5]:
            info(f"A testar: {user}:{passwd} (requer módulo específico para {servico})")

    if not encontradas:
        ok("Nenhuma credencial padrão encontrada nos testes realizados.")

    return encontradas


# ──────────────────────────────────────────────
#  FERRAMENTA 5 — Verificação SSL/TLS Avançada
# ──────────────────────────────────────────────
CIFRAS_INSEGURAS = [
    "RC4", "DES", "3DES", "EXPORT", "NULL", "anon",
    "MD5", "SHA1withRSA", "TLS_RSA",
]

PROTOCOLOS_INSEGUROS = ["SSLv2", "SSLv3", "TLSv1", "TLSv1.1"]


def auditoria_ssl_avancada(host: str, porta: int = 443) -> dict:
    """
    Verifica configurações TLS/SSL inseguras:
    protocolos obsoletos, cifras fracas, expiração, Self-signed.
    """
    titulo(f"AUDITORIA SSL AVANÇADA — {host}:{porta}")
    resultado = {"host": host, "porta": porta, "vulnerabilidades": []}

    # Verificar cada protocolo
    print(f"\n  {Cor.AZUL}[PROTOCOLOS]{Cor.RESET}")
    protocolo_usado = "N/D"

    for proto_const, proto_nome in [
        (ssl.PROTOCOL_TLS_CLIENT, "TLS"),
    ]:
        try:
            ctx = ssl.SSLContext(proto_const)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with socket.create_connection((host, porta), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                    versao = ssock.version()
                    cifra_nome = ssock.cipher()[0]
                    protocolo_usado = versao
                    ok(f"Versão negociada: {versao}")
                    ok(f"Cifra negociada : {cifra_nome}")

                    # Protocolo inseguro?
                    if versao in PROTOCOLOS_INSEGUROS:
                        vuln(f"Protocolo INSEGURO detectado: {versao}")
                        resultado["vulnerabilidades"].append(f"Protocolo inseguro: {versao}")

                    # Cifra insegura?
                    for c in CIFRAS_INSEGURAS:
                        if c.lower() in cifra_nome.lower():
                            vuln(f"Cifra INSEGURA detectada: {cifra_nome}")
                            resultado["vulnerabilidades"].append(f"Cifra insegura: {cifra_nome}")

                    # Certificado
                    cert = ssock.getpeercert(binary_form=False)
                    if cert:
                        # Self-signed?
                        sujeito  = dict(x[0] for x in cert.get("subject", []))
                        emissor  = dict(x[0] for x in cert.get("issuer", []))
                        if sujeito.get("commonName") == emissor.get("commonName"):
                            vuln("Certificado AUTO-ASSINADO (self-signed) detectado!")
                            resultado["vulnerabilidades"].append("Certificado self-signed")

                        # Expirado / prestes a expirar?
                        not_after = cert.get("notAfter", "")
                        try:
                            exp = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                            dias = (exp - datetime.datetime.utcnow()).days
                            if dias < 0:
                                vuln(f"Certificado EXPIRADO há {abs(dias)} dias!")
                                resultado["vulnerabilidades"].append("Certificado expirado")
                            elif dias < 30:
                                warn(f"Certificado expira em {dias} dias!")
                                resultado["vulnerabilidades"].append(f"Expira em {dias} dias")
                            else:
                                ok(f"Validade restante: {dias} dias")
                        except Exception:
                            pass

                    resultado["protocolo"] = versao
                    resultado["cifra"] = cifra_nome

        except ssl.SSLError as e:
            erro(f"SSLError: {e}")
        except Exception as e:
            erro(f"Erro: {e}")

    # HSTS
    print(f"\n  {Cor.AZUL}[HSTS]{Cor.RESET}")
    _, hdr, _ = _get(f"https://{host}", timeout=5)
    hsts = hdr.get("Strict-Transport-Security")
    if hsts:
        ok(f"HSTS presente: {hsts}")
        if "includeSubDomains" not in hsts:
            warn("HSTS sem includeSubDomains")
        if "preload" not in hsts:
            info("HSTS sem directiva preload")
    else:
        vuln("HSTS AUSENTE — vulnerável a downgrade attacks")
        resultado["vulnerabilidades"].append("HSTS ausente")

    total = len(resultado["vulnerabilidades"])
    print(f"\n  {'─'*50}")
    if total == 0:
        ok("Nenhuma vulnerabilidade SSL/TLS crítica encontrada.")
    else:
        warn(f"Total de problemas SSL encontrados: {total}")
        for v in resultado["vulnerabilidades"]:
            vuln(v)

    return resultado


# ──────────────────────────────────────────────
#  EXPORTAR RELATÓRIO
# ──────────────────────────────────────────────
def exportar_relatorio(dados: dict, nome: str = None):
    if not nome:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome = f"AOFR_VULN_{ts}.json"
    relatorio = {
        "empresa": "AOFR TECH",
        "slogan": "Atitude Orientação Força Resultado",
        "autor": "Alfredo Ociola Francisco Romano",
        "modulo": "Análise de Vulnerabilidades",
        "versao": "1.0.0",
        "gerado_em": datetime.datetime.now().isoformat(),
        "dados": dados,
    }
    with open(nome, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, indent=2, ensure_ascii=False)
    ok(f"Relatório exportado: {nome}")


# ──────────────────────────────────────────────
#  MENU
# ──────────────────────────────────────────────
def menu():
    print(BANNER)
    print("  [1] Auditoria de Headers de Segurança HTTP")
    print("  [2] Detecção de Injecção SQL")
    print("  [3] Detecção de XSS Reflectido")
    print("  [4] Verificação de Credenciais Padrão (FTP)")
    print("  [5] Auditoria SSL/TLS Avançada")
    print("  [6] Executar tudo (relatório completo)")
    print("  [0] Sair")

    opcao = input(f"\n{Cor.CIANO}  AOFR >{Cor.RESET} ").strip()
    if opcao == "0":
        sys.exit(0)

    todos = {}

    if opcao in ("1", "6"):
        url = input("  URL alvo: ").strip()
        todos["headers"] = verificar_headers_seguranca(url)

    if opcao in ("2", "6"):
        url = input("  URL com parâmetros (ex: http://site.com/page?id=1): ").strip()
        todos["sqli"] = testar_sqli(url)

    if opcao in ("3", "6"):
        url = input("  URL com parâmetros: ").strip()
        todos["xss"] = testar_xss(url)

    if opcao in ("4", "6"):
        host = input("  Host FTP: ").strip()
        todos["credenciais"] = verificar_credenciais_padrao(host, 21, "ftp")

    if opcao in ("5", "6"):
        host = input("  Host HTTPS: ").strip().replace("https://", "").split("/")[0]
        todos["ssl"] = auditoria_ssl_avancada(host)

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
