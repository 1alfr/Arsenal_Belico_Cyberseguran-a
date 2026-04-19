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
#   Módulo : CATEGORIA 5 — Forense & Resposta a Incidentes
#   Versão : 1.0.0
#   Uso    : Exclusivo para ambientes autorizados / DFIR legal
# ============================================================

import os
import sys
import json
import hashlib
import datetime
import platform
import subprocess
import re
import stat
from pathlib import Path
from collections import defaultdict, Counter


BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║         A O F R   T E C H   —   C Y B E R S E C             ║
║      Atitude  ·  Orientação  ·  Força  ·  Resultado          ║
║──────────────────────────────────────────────────────────────║
║  Módulo  : Forense & Resposta a Incidentes (DFIR)           ║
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
def alerta(msg):print(f"  {Cor.VERMELHO}{Cor.NEGRITO}[ALERTA]{Cor.RESET} {msg}")
def titulo(t):  print(f"\n{Cor.NEGRITO}{Cor.CIANO}{'─'*60}\n  {t}\n{'─'*60}{Cor.RESET}")


# ──────────────────────────────────────────────
#  FERRAMENTA 1 — Hashing Forense de Ficheiros
# ──────────────────────────────────────────────
def hash_ficheiro(caminho: str) -> dict:
    """Calcula MD5, SHA1, SHA256, SHA512 de um ficheiro."""
    resultados = {}
    try:
        algoritmos = {
            "MD5":    hashlib.md5(),
            "SHA1":   hashlib.sha1(),
            "SHA256": hashlib.sha256(),
            "SHA512": hashlib.sha512(),
        }
        with open(caminho, "rb") as f:
            while True:
                bloco = f.read(65536)
                if not bloco:
                    break
                for h in algoritmos.values():
                    h.update(bloco)
        for nome, h in algoritmos.items():
            resultados[nome] = h.hexdigest()
    except Exception as e:
        erro(f"Erro ao calcular hash de {caminho}: {e}")
    return resultados


def inventario_forense(directorio: str, extensoes: list = None) -> list:
    """
    Cria inventário forense de ficheiros: hash, tamanho,
    timestamps de criação/modificação/acesso. Essencial para
    preservação de evidência digital.
    """
    titulo(f"INVENTÁRIO FORENSE — {directorio}")
    inventario = []
    erros_count = 0

    ext_filtro = set(extensoes) if extensoes else None
    caminho_base = Path(directorio)

    if not caminho_base.exists():
        erro(f"Directório não existe: {directorio}")
        return []

    ficheiros = list(caminho_base.rglob("*"))
    info(f"Processando {len(ficheiros)} entradas...")

    print(f"\n  {'FICHEIRO':50s} {'TAMANHO':12s} {'SHA256[:16]':18s}")
    print(f"  {'─'*50} {'─'*12} {'─'*18}")

    for f in ficheiros:
        if not f.is_file():
            continue
        if ext_filtro and f.suffix.lower() not in ext_filtro:
            continue
        try:
            s = f.stat()
            hashes = hash_ficheiro(str(f))
            entrada = {
                "caminho":   str(f),
                "nome":      f.name,
                "extensao":  f.suffix,
                "tamanho":   s.st_size,
                "sha256":    hashes.get("SHA256", ""),
                "md5":       hashes.get("MD5", ""),
                "sha1":      hashes.get("SHA1", ""),
                "modificado": datetime.datetime.fromtimestamp(s.st_mtime).isoformat(),
                "acedido":   datetime.datetime.fromtimestamp(s.st_atime).isoformat(),
                "criado":    datetime.datetime.fromtimestamp(s.st_ctime).isoformat(),
            }
            nome_curto = str(f)[-48:] if len(str(f)) > 48 else str(f)
            sha_curto  = hashes.get("SHA256", "")[:16]
            tam_str    = f"{s.st_size:,} B"
            print(f"  {nome_curto:50s} {tam_str:12s} {sha_curto}")
            inventario.append(entrada)
        except Exception:
            erros_count += 1

    ok(f"Inventário concluído: {len(inventario)} ficheiros | {erros_count} erros")
    return inventario


# ──────────────────────────────────────────────
#  FERRAMENTA 2 — Análise de Logs de Sistema
# ──────────────────────────────────────────────
PADROES_IOC = {
    "IP Privado suspeito":   r'\b(10\.\d+\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)\b',
    "IP Público":            r'\b(?!10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.)(\d{1,3}\.){3}\d{1,3}\b',
    "URL suspeita":          r'https?://[^\s"\'<>]+',
    "Base64 longo":          r'[A-Za-z0-9+/]{40,}={0,2}',
    "PowerShell encoded":    r'(?i)-enc(?:odedcommand)?\s+[A-Za-z0-9+/]{20,}',
    "Cmd suspeito":          r'(?i)(cmd\.exe|powershell|wget|curl|nc\.exe|ncat|netcat)\s+.{5,}',
    "Credencial exposta":    r'(?i)(password|passwd|pwd|secret|token|api_?key)\s*[=:]\s*\S+',
    "Erro crítico":          r'(?i)(critical|fatal|panic|exploit|attack|breach|intrusion)',
    "Tentativa de login":    r'(?i)(failed password|authentication failure|invalid user|login failed)',
    "Sudo/root escalação":   r'(?i)(sudo:|su -|runAs|privilege escalat)',
}


def analisar_log(caminho_log: str, linhas_max: int = 50000) -> dict:
    """
    Analisa ficheiros de log em busca de IoCs (Indicators of Compromise):
    IPs, URLs, comandos suspeitos, tentativas de login, escalação de privilégios.
    """
    titulo(f"ANÁLISE DE LOG — {caminho_log}")
    resultado = {
        "ficheiro": caminho_log,
        "iocs": defaultdict(list),
        "estatisticas": {},
        "timeline": [],
    }

    if not os.path.exists(caminho_log):
        erro(f"Ficheiro não encontrado: {caminho_log}")
        return resultado

    tamanho = os.path.getsize(caminho_log)
    info(f"Tamanho: {tamanho:,} bytes | Processando até {linhas_max} linhas...")

    contadores = Counter()
    linhas_processadas = 0

    try:
        with open(caminho_log, "r", encoding="utf-8", errors="ignore") as f:
            for num_linha, linha in enumerate(f, 1):
                if num_linha > linhas_max:
                    break
                linha = linha.rstrip()
                linhas_processadas += 1

                for nome_padrao, padrao in PADROES_IOC.items():
                    matches = re.findall(padrao, linha)
                    if matches:
                        contadores[nome_padrao] += len(matches)
                        for m in matches[:3]:  # Max 3 por linha
                            entrada = {
                                "linha": num_linha,
                                "valor": m if isinstance(m, str) else m[0],
                                "contexto": linha[:120],
                            }
                            resultado["iocs"][nome_padrao].append(entrada)

    except Exception as e:
        erro(f"Erro ao ler log: {e}")
        return resultado

    resultado["estatisticas"]["linhas_processadas"] = linhas_processadas
    resultado["estatisticas"]["iocs_totais"] = sum(contadores.values())

    # Mostrar resultados
    print(f"\n  {'PADRÃO IOC':35s} {'OCORRÊNCIAS':12s}")
    print(f"  {'─'*35} {'─'*12}")
    for padrao, cnt in contadores.most_common():
        cor = Cor.VERMELHO if cnt > 10 else (Cor.AMARELO if cnt > 0 else Cor.VERDE)
        print(f"  {padrao:35s} {cor}{cnt}{Cor.RESET}")
        # Mostrar exemplos
        exemplos = resultado["iocs"].get(padrao, [])[:2]
        for ex in exemplos:
            print(f"    Linha {ex['linha']}: {ex['contexto'][:90]}")

    ok(f"Linhas processadas: {linhas_processadas}")
    warn(f"Total de IoCs encontrados: {sum(contadores.values())}")

    return resultado


# ──────────────────────────────────────────────
#  FERRAMENTA 3 — Triagem de Sistema (Live Response)
# ──────────────────────────────────────────────
def triagem_sistema() -> dict:
    """
    Coleta informação forense do sistema em execução (live response):
    processos activos, conexões de rede, utilizadores, ficheiros recentes.
    Não modifica o sistema — apenas leitura.
    """
    titulo("TRIAGEM DO SISTEMA — LIVE RESPONSE")
    warn("Apenas leitura. Nenhuma alteração é feita ao sistema.")
    sistema = platform.system().lower()
    dados = {
        "sistema": platform.system(),
        "hostname": platform.node(),
        "plataforma": platform.platform(),
        "hora_coleta": datetime.datetime.now().isoformat(),
    }

    # ── Processos ──
    print(f"\n  {Cor.AZUL}[PROCESSOS ACTIVOS]{Cor.RESET}")
    try:
        if sistema == "windows":
            proc = subprocess.run(["tasklist", "/fo", "csv"], capture_output=True, text=True)
        else:
            proc = subprocess.run(
                ["ps", "aux", "--sort=-%cpu"],
                capture_output=True, text=True
            )
        linhas_proc = proc.stdout.splitlines()[:15]
        for l in linhas_proc:
            print(f"  {l[:110]}")
        dados["processos"] = linhas_proc
    except Exception as e:
        erro(f"Processos: {e}")

    # ── Conexões de Rede ──
    print(f"\n  {Cor.AZUL}[CONEXÕES DE REDE ACTIVAS]{Cor.RESET}")
    try:
        if sistema == "windows":
            proc = subprocess.run(["netstat", "-ano"], capture_output=True, text=True)
        else:
            proc = subprocess.run(["ss", "-tunap"], capture_output=True, text=True)
            if proc.returncode != 0:
                proc = subprocess.run(["netstat", "-tunap"], capture_output=True, text=True)
        linhas_net = proc.stdout.splitlines()[:20]
        for l in linhas_net:
            print(f"  {l[:110]}")
        dados["conexoes"] = linhas_net
    except Exception as e:
        erro(f"Conexões: {e}")

    # ── Utilizadores com Sessão ──
    print(f"\n  {Cor.AZUL}[UTILIZADORES COM SESSÃO]{Cor.RESET}")
    try:
        cmd = ["query", "user"] if sistema == "windows" else ["who"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        for l in proc.stdout.splitlines():
            ok(l)
        dados["utilizadores"] = proc.stdout.splitlines()
    except Exception as e:
        erro(f"Utilizadores: {e}")

    # ── Ficheiros Modificados nas Últimas 24h ──
    print(f"\n  {Cor.AZUL}[FICHEIROS MODIFICADOS NAS ÚLTIMAS 24H — /tmp /var]{Cor.RESET}")
    try:
        if sistema != "windows":
            proc = subprocess.run(
                ["find", "/tmp", "/var/tmp", "-newer", "/etc/passwd",
                 "-type", "f", "-maxdepth", "4"],
                capture_output=True, text=True, timeout=10
            )
            for l in proc.stdout.splitlines()[:20]:
                warn(f"Modificado: {l}")
            dados["ficheiros_recentes"] = proc.stdout.splitlines()[:20]
    except Exception as e:
        erro(f"Ficheiros recentes: {e}")

    # ── Serviços / Daemons ──
    print(f"\n  {Cor.AZUL}[SERVIÇOS ACTIVOS]{Cor.RESET}")
    try:
        if sistema == "windows":
            proc = subprocess.run(["sc", "query", "type=", "all", "state=", "running"],
                                  capture_output=True, text=True)
        else:
            proc = subprocess.run(["systemctl", "list-units", "--type=service",
                                   "--state=running", "--no-pager", "--plain"],
                                  capture_output=True, text=True)
        for l in proc.stdout.splitlines()[:20]:
            print(f"  {l[:110]}")
        dados["servicos"] = proc.stdout.splitlines()[:20]
    except Exception as e:
        erro(f"Serviços: {e}")

    # ── Últimos Logins ──
    print(f"\n  {Cor.AZUL}[ÚLTIMOS LOGINS]{Cor.RESET}")
    try:
        if sistema != "windows":
            proc = subprocess.run(["last", "-n", "15"], capture_output=True, text=True)
            for l in proc.stdout.splitlines()[:15]:
                print(f"  {l}")
            dados["ultimos_logins"] = proc.stdout.splitlines()[:15]
    except Exception as e:
        erro(f"Logins: {e}")

    return dados


# ──────────────────────────────────────────────
#  FERRAMENTA 4 — Detecção de Ficheiros Suspeitos
# ──────────────────────────────────────────────
EXTENSOES_PERIGOSAS = {
    ".exe", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse",
    ".wsf", ".hta", ".scr", ".pif", ".com", ".reg",
    ".dll", ".sys", ".drv", ".sh", ".py", ".pl",
}

ASSINATURAS_MALWARE = {
    b"MZ":             "PE Executável (Windows)",
    b"\x7fELF":        "ELF Executável (Linux)",
    b"PK\x03\x04":    "ZIP/JAR/APK/DOCX",
    b"\xd0\xcf\x11\xe0": "OLE/Office antigo (macro possível)",
    b"#!/bin/sh":      "Shell script",
    b"#!/usr/bin/env python": "Python script",
    b"powershell":     "PowerShell (minúsculas)",
    b"cmd.exe":        "CMD reference",
    b"<script":        "Script HTML/JS embutido",
    b"eval(base64":    "Base64 eval (ofuscação)",
    b"eval(gzinflate": "GZinflate eval (ofuscação PHP)",
}

STRINGS_SUSPEITAS_TEXTO = [
    "meterpreter", "mimikatz", "hashdump", "shell_exec",
    "base64_decode", "eval(", "exec(", "os.system",
    "subprocess.Popen", "socket.connect", "bind shell",
    "reverse shell", "nc -lvnp", "wget http", "curl http",
    "/dev/tcp/", "certutil -decode", "bitsadmin",
]


def analisar_ficheiro_suspeito(caminho: str) -> dict:
    """
    Analisa um ficheiro em busca de características de malware:
    assinatura de executável, strings suspeitas, entropia,
    extensões enganosas.
    """
    titulo(f"ANÁLISE DE FICHEIRO — {caminho}")
    resultado = {"caminho": caminho, "alertas": [], "classificacao": "LIMPO"}

    if not os.path.exists(caminho):
        erro(f"Ficheiro não encontrado: {caminho}")
        return resultado

    # Metadados
    s = os.stat(caminho)
    ok(f"Tamanho    : {s.st_size:,} bytes")
    ok(f"Modificado : {datetime.datetime.fromtimestamp(s.st_mtime).isoformat()}")

    # Hashes
    hashes = hash_ficheiro(caminho)
    ok(f"MD5        : {hashes.get('MD5', 'N/D')}")
    ok(f"SHA256     : {hashes.get('SHA256', 'N/D')}")

    ext = Path(caminho).suffix.lower()
    if ext in EXTENSOES_PERIGOSAS:
        warn(f"Extensão potencialmente perigosa: {ext}")
        resultado["alertas"].append(f"Extensão perigosa: {ext}")

    # Magic bytes
    with open(caminho, "rb") as f:
        cabecalho = f.read(512)
        conteudo_raw = f.read(1024 * 100)  # 100KB para análise

    print(f"\n  {Cor.AZUL}[ASSINATURA DE FICHEIRO]{Cor.RESET}")
    for assinatura, descricao in ASSINATURAS_MALWARE.items():
        if cabecalho.startswith(assinatura) or assinatura in cabecalho:
            warn(f"Assinatura: {descricao}")
            resultado["alertas"].append(f"Assinatura: {descricao}")

    # Strings suspeitas
    print(f"\n  {Cor.AZUL}[STRINGS SUSPEITAS]{Cor.RESET}")
    conteudo_texto = (cabecalho + conteudo_raw).decode(errors="ignore").lower()
    for s_sus in STRINGS_SUSPEITAS_TEXTO:
        if s_sus.lower() in conteudo_texto:
            alerta(f"String suspeita encontrada: '{s_sus}'")
            resultado["alertas"].append(f"String suspeita: {s_sus}")

    # Entropia de Shannon (alta entropia = possível cifrado/comprimido/ofuscado)
    if cabecalho:
        from math import log2
        freq = Counter(cabecalho)
        tamanho_cab = len(cabecalho)
        entropia = -sum((c/tamanho_cab) * log2(c/tamanho_cab)
                        for c in freq.values() if c > 0)
        ok(f"Entropia   : {entropia:.2f} bits/byte")
        if entropia > 7.2:
            warn(f"Entropia ALTA ({entropia:.2f}) — possível cifrado/comprimido/packed")
            resultado["alertas"].append(f"Entropia alta: {entropia:.2f}")

    # Classificação final
    n_alertas = len(resultado["alertas"])
    if n_alertas == 0:
        ok("Nenhum indicador de malware detectado.")
        resultado["classificacao"] = "LIMPO"
    elif n_alertas < 3:
        warn(f"{n_alertas} indicador(es) suspeito(s) detectado(s).")
        resultado["classificacao"] = "SUSPEITO"
    else:
        alerta(f"{n_alertas} indicadores de malware detectados!")
        resultado["classificacao"] = "POSSIVELMENTE MALICIOSO"

    return resultado


# ──────────────────────────────────────────────
#  FERRAMENTA 5 — Gerador de Relatório de Incidente
# ──────────────────────────────────────────────
def gerar_relatorio_incidente(titulo_inc: str, dados_colectados: dict,
                               severidade: str = "ALTA") -> str:
    """
    Gera relatório estruturado de incidente de segurança
    no formato DFIR pronto para entrega ao cliente.
    """
    ts = datetime.datetime.now()
    nome_ficheiro = f"AOFR_INCIDENTE_{ts.strftime('%Y%m%d_%H%M%S')}.txt"

    linhas = [
        "=" * 70,
        "            AOFR TECH — RELATÓRIO DE INCIDENTE DE SEGURANÇA",
        "         Atitude · Orientação · Força · Resultado",
        "=" * 70,
        f"",
        f"  TÍTULO       : {titulo_inc}",
        f"  SEVERIDADE   : {severidade}",
        f"  ANALISTA     : Alfredo Ociola Francisco Romano",
        f"  EMPRESA      : AOFR TECH",
        f"  DATA/HORA    : {ts.strftime('%d/%m/%Y %H:%M:%S')} UTC",
        f"  REFERÊNCIA   : AOFR-INC-{ts.strftime('%Y%m%d%H%M')}",
        f"",
        "─" * 70,
        "  SUMÁRIO EXECUTIVO",
        "─" * 70,
        f"  Incidente detectado e analisado pela equipa AOFR TECH.",
        f"  Severidade classificada como: {severidade}",
        f"",
        "─" * 70,
        "  EVIDÊNCIAS RECOLHIDAS",
        "─" * 70,
    ]

    for categoria, conteudo in dados_colectados.items():
        linhas.append(f"\n  [{categoria.upper()}]")
        if isinstance(conteudo, dict):
            for k, v in conteudo.items():
                linhas.append(f"    {k}: {str(v)[:120]}")
        elif isinstance(conteudo, list):
            for item in conteudo[:10]:
                linhas.append(f"    • {str(item)[:120]}")
        else:
            linhas.append(f"    {str(conteudo)[:200]}")

    linhas += [
        "",
        "─" * 70,
        "  RECOMENDAÇÕES",
        "─" * 70,
        "  1. Isolar sistemas comprometidos da rede de produção.",
        "  2. Preservar evidências (imagens de disco, logs, dumps de memória).",
        "  3. Revogar e rodar credenciais potencialmente expostas.",
        "  4. Notificar entidades reguladoras conforme legislação aplicável.",
        "  5. Implementar melhorias de controlo com base nas lacunas detectadas.",
        "  6. Realizar análise pós-incidente (post-mortem) em 72h.",
        "",
        "─" * 70,
        "  DECLARAÇÃO DE CONFIDENCIALIDADE",
        "─" * 70,
        "  Este relatório contém informação confidencial produzida pela AOFR TECH",
        "  para uso exclusivo do cliente autorizado. A reprodução ou partilha",
        "  não autorizada é estritamente proibida.",
        "",
        "=" * 70,
        f"  AOFR TECH — Atitude Orientação Força Resultado",
        f"  Alfredo Ociola Francisco Romano",
        f"  {ts.strftime('%d/%m/%Y')}",
        "=" * 70,
    ]

    with open(nome_ficheiro, "w", encoding="utf-8") as f:
        f.write("\n".join(linhas))

    ok(f"Relatório de incidente gerado: {nome_ficheiro}")
    return nome_ficheiro


# ──────────────────────────────────────────────
#  EXPORTAR JSON
# ──────────────────────────────────────────────
def exportar_json(dados: dict, nome: str = None):
    if not nome:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome = f"AOFR_DFIR_{ts}.json"
    relatorio = {
        "empresa": "AOFR TECH",
        "slogan": "Atitude Orientação Força Resultado",
        "autor": "Alfredo Ociola Francisco Romano",
        "modulo": "Forense & Resposta a Incidentes",
        "versao": "1.0.0",
        "gerado_em": datetime.datetime.now().isoformat(),
        "dados": dados,
    }
    with open(nome, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, indent=2, ensure_ascii=False, default=str)
    ok(f"JSON exportado: {nome}")


# ──────────────────────────────────────────────
#  MENU
# ──────────────────────────────────────────────
def menu():
    print(BANNER)
    print("  [1] Inventário Forense de Ficheiros (hash + timestamps)")
    print("  [2] Análise de Logs (detecção de IoCs)")
    print("  [3] Triagem do Sistema — Live Response")
    print("  [4] Análise de Ficheiro Suspeito")
    print("  [5] Gerar Relatório de Incidente")
    print("  [0] Sair")

    opcao = input(f"\n{Cor.CIANO}  AOFR >{Cor.RESET} ").strip()
    if opcao == "0":
        sys.exit(0)

    todos = {}

    if opcao == "1":
        d = input("  Directório a inventariar: ").strip()
        ext_raw = input("  Extensões a filtrar (ex: .py,.txt ou vazio para todas): ").strip()
        exts = [e.strip() for e in ext_raw.split(",")] if ext_raw else None
        todos["inventario"] = inventario_forense(d, exts)

    elif opcao == "2":
        log = input("  Caminho do ficheiro de log: ").strip()
        todos["analise_log"] = analisar_log(log)

    elif opcao == "3":
        todos["triagem"] = triagem_sistema()

    elif opcao == "4":
        f = input("  Caminho do ficheiro a analisar: ").strip()
        todos["ficheiro_suspeito"] = analisar_ficheiro_suspeito(f)

    elif opcao == "5":
        t = input("  Título do incidente: ").strip()
        sev = input("  Severidade (CRÍTICA/ALTA/MÉDIA/BAIXA) [ALTA]: ").strip() or "ALTA"
        ficheiro = gerar_relatorio_incidente(t, todos or {"nota": "Relatório manual"}, sev)
        print(f"\n  {Cor.VERDE}Relatório gerado: {ficheiro}{Cor.RESET}")
        return

    if todos:
        escolha = input("\n  Exportar como: [1] JSON  [2] Relatório TXT  [3] Ambos  [0] Não: ").strip()
        if escolha in ("1", "3"):
            exportar_json(todos)
        if escolha in ("2", "3"):
            titulo_inc = input("  Título do incidente para o relatório: ").strip()
            gerar_relatorio_incidente(titulo_inc, todos)

    print(f"\n  {Cor.VERDE}{Cor.NEGRITO}AOFR TECH — Atitude Orientação Força Resultado{Cor.RESET}\n")


if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        print(f"\n\n  {Cor.AMARELO}[!] Interrompido. AOFR TECH.{Cor.RESET}\n")
        sys.exit(0)
