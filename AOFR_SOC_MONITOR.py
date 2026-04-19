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
#   Módulo : CATEGORIA 6 — SOC & Monitoramento Contínuo
#   Versão : 1.0.0
#   Uso    : Exclusivo para ambientes autorizados / SOC legal
# ============================================================

import os
import re
import sys
import json
import time
import socket
import hashlib
import datetime
import threading
import subprocess
import ipaddress
from pathlib import Path
from collections import defaultdict, Counter, deque


BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║         A O F R   T E C H   —   C Y B E R S E C             ║
║      Atitude  ·  Orientação  ·  Força  ·  Resultado          ║
║──────────────────────────────────────────────────────────────║
║  Módulo  : SOC & Monitoramento Contínuo                      ║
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
    MAGENTA = "\033[95m"
    NEGRITO = "\033[1m"


def ok(msg):    print(f"  {Cor.VERDE}[+]{Cor.RESET} {msg}")
def info(msg):  print(f"  {Cor.AZUL}[*]{Cor.RESET} {msg}")
def warn(msg):  print(f"  {Cor.AMARELO}[!]{Cor.RESET} {msg}")
def erro(msg):  print(f"  {Cor.VERMELHO}[-]{Cor.RESET} {msg}")
def alerta(msg):print(f"  {Cor.VERMELHO}{Cor.NEGRITO}[ALERTA SOC]{Cor.RESET} {msg}")
def titulo(t):  print(f"\n{Cor.NEGRITO}{Cor.CIANO}{'─'*60}\n  {t}\n{'─'*60}{Cor.RESET}")


# ──────────────────────────────────────────────
#  FERRAMENTA 1 — Monitor de Log em Tempo Real (tail -f)
# ──────────────────────────────────────────────
REGRAS_SOC = [
    # (padrão_regex, severidade, descrição)
    (r"(?i)failed password for",                  "ALTA",   "Falha de autenticação SSH"),
    (r"(?i)authentication failure",               "ALTA",   "Falha de autenticação"),
    (r"(?i)invalid user\s+\w+",                   "ALTA",   "Utilizador inválido SSH"),
    (r"(?i)sudo:.*COMMAND",                       "MÉDIA",  "Comando sudo executado"),
    (r"(?i)(rootkit|exploit|shellcode|backdoor)",  "CRÍTICA","Keyword de ataque detectada"),
    (r"(?i)segfault|segmentation fault",          "ALTA",   "Falha de segmentação (possível exploit)"),
    (r"(?i)oom.killer|out of memory",             "MÉDIA",  "Sistema sem memória"),
    (r"(?i)(wget|curl)\s+https?://",              "ALTA",   "Download externo detectado"),
    (r"(?i)nc\s+-[le]",                           "CRÍTICA","Netcat listener detectado"),
    (r"(?i)/bin/sh|/bin/bash\s+-i",              "CRÍTICA","Shell interactivo suspeito"),
    (r"(?i)(chmod\s+[0-7]*7[0-7][0-7]|chmod\s+\+x)", "MÉDIA", "Ficheiro tornado executável"),
    (r"(?i)crontab\s+-[el]",                     "MÉDIA",  "Modificação de crontab"),
    (r"\b(4444|1337|31337|9001|5555)\b",          "ALTA",   "Porta associada a C2/backdoor"),
    (r"(?i)(union\s+select|or\s+1=1|drop\s+table)","ALTA", "Possível injecção SQL no log"),
    (r"(?i)<script[^>]*>",                        "ALTA",   "Possível XSS no log"),
]


class MonitorSOC:
    """Monitor de log em tempo real com detecção baseada em regras."""

    def __init__(self, caminho_log: str, alertas_max: int = 1000):
        self.caminho_log = caminho_log
        self.alertas = deque(maxlen=alertas_max)
        self.contadores = Counter()
        self.ativo = False
        self._lock = threading.Lock()

    def _classificar_linha(self, linha: str, num: int):
        for padrao, severidade, descricao in REGRAS_SOC:
            if re.search(padrao, linha):
                ts = datetime.datetime.now().strftime("%H:%M:%S")
                alerta_entry = {
                    "timestamp": ts,
                    "linha": num,
                    "severidade": severidade,
                    "regra": descricao,
                    "contexto": linha.strip()[:120],
                }
                with self._lock:
                    self.alertas.append(alerta_entry)
                    self.contadores[severidade] += 1

                cor = {
                    "CRÍTICA": Cor.VERMELHO + Cor.NEGRITO,
                    "ALTA":    Cor.VERMELHO,
                    "MÉDIA":   Cor.AMARELO,
                    "BAIXA":   Cor.AZUL,
                }.get(severidade, Cor.RESET)

                print(f"\n  [{ts}] {cor}[{severidade}]{Cor.RESET} {descricao}")
                print(f"  Linha {num}: {linha.strip()[:100]}")

    def monitorar(self, timeout: int = 300):
        """Monitoriza log continuamente por timeout segundos."""
        titulo(f"SOC MONITOR — {self.caminho_log}")
        warn(f"Monitorando por {timeout}s. Ctrl+C para parar.")
        info(f"Regras activas: {len(REGRAS_SOC)}")
        print(f"\n  {'─'*58}")

        if not os.path.exists(self.caminho_log):
            erro(f"Log não encontrado: {self.caminho_log}")
            return []

        self.ativo = True
        inicio = time.time()
        num_linha = 0

        try:
            with open(self.caminho_log, "r", encoding="utf-8", errors="ignore") as f:
                # Ir para o fim do ficheiro
                f.seek(0, 2)
                while self.ativo and (time.time() - inicio) < timeout:
                    linha = f.readline()
                    if linha:
                        num_linha += 1
                        self._classificar_linha(linha, num_linha)
                    else:
                        time.sleep(0.1)

        except KeyboardInterrupt:
            pass
        except Exception as e:
            erro(f"Erro no monitor: {e}")
        finally:
            self.ativo = False

        # Resumo
        print(f"\n  {'─'*58}")
        info(f"Monitor encerrado. {num_linha} linhas processadas.")
        print(f"\n  {'SEVERIDADE':12s} {'ALERTAS':8s}")
        for sev in ["CRÍTICA", "ALTA", "MÉDIA", "BAIXA"]:
            cnt = self.contadores.get(sev, 0)
            if cnt:
                warn(f"  {sev:12s} {cnt}")

        return list(self.alertas)


# ──────────────────────────────────────────────
#  FERRAMENTA 2 — IDS Simples (Intrusion Detection)
# ──────────────────────────────────────────────
class IDS_AOFR:
    """
    IDS leve baseado em análise de log de autenticação.
    Detecta brute-force, port scanning e comportamentos anómalos.
    """

    def __init__(self, limiar_brute: int = 5, janela_segundos: int = 60):
        self.limiar_brute = limiar_brute
        self.janela = janela_segundos
        self.tentativas = defaultdict(list)  # ip -> [timestamps]
        self.ips_bloqueados = set()
        self.alertas_gerados = []

    def _analisar_linha_auth(self, linha: str) -> dict | None:
        """Extrai IP e timestamp de uma linha de log de auth."""
        # Formato: Jan 15 10:23:45 hostname sshd[1234]: Failed password for root from 1.2.3.4
        m_ip = re.search(r'from\s+(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', linha)
        m_falha = re.search(r'(?i)(failed password|invalid user|authentication failure)', linha)
        m_sucesso = re.search(r'(?i)(accepted password|accepted publickey)', linha)

        if not m_ip:
            return None

        ip = m_ip.group(1)
        tipo = "falha" if m_falha else ("sucesso" if m_sucesso else None)
        if not tipo:
            return None

        return {"ip": ip, "tipo": tipo, "linha": linha.strip()[:100]}

    def processar_log(self, caminho_log: str) -> dict:
        """Analisa log de autenticação completo."""
        titulo(f"IDS — ANÁLISE DE BRUTE FORCE — {caminho_log}")

        if not os.path.exists(caminho_log):
            erro(f"Log não encontrado: {caminho_log}")
            return {}

        tentativas_por_ip = Counter()
        sucessos_por_ip = Counter()
        ips_suspeitos = set()

        with open(caminho_log, "r", encoding="utf-8", errors="ignore") as f:
            for linha in f:
                evento = self._analisar_linha_auth(linha)
                if not evento:
                    continue
                ip = evento["ip"]
                if evento["tipo"] == "falha":
                    tentativas_por_ip[ip] += 1
                    if tentativas_por_ip[ip] >= self.limiar_brute:
                        ips_suspeitos.add(ip)
                elif evento["tipo"] == "sucesso":
                    sucessos_por_ip[ip] += 1

        # Relatório
        print(f"\n  {Cor.AZUL}[TOP IPs COM FALHAS DE LOGIN]{Cor.RESET}")
        print(f"  {'IP':20s} {'FALHAS':8s} {'SUCESSOS':10s} {'STATUS':10s}")
        print(f"  {'─'*20} {'─'*8} {'─'*10} {'─'*10}")

        for ip, cnt in tentativas_por_ip.most_common(20):
            suc = sucessos_por_ip.get(ip, 0)
            eh_suspeito = ip in ips_suspeitos
            status = f"{Cor.VERMELHO}BRUTE{Cor.RESET}" if eh_suspeito else "normal"
            cor = Cor.VERMELHO if eh_suspeito else Cor.RESET
            print(f"  {cor}{ip:20s}{Cor.RESET} {cnt:8d} {suc:10d} {status}")

            if eh_suspeito:
                alerta(f"Brute force detectado de {ip} ({cnt} falhas, {suc} sucessos)")
                self.alertas_gerados.append({
                    "tipo": "BRUTE_FORCE",
                    "ip": ip,
                    "falhas": cnt,
                    "sucessos": suc,
                    "severidade": "CRÍTICA" if suc > 0 else "ALTA",
                })

        ok(f"IPs únicos com falhas: {len(tentativas_por_ip)}")
        warn(f"IPs suspeitos (brute force): {len(ips_suspeitos)}")
        if ips_suspeitos:
            warn(f"Sugestão de bloqueio: {', '.join(list(ips_suspeitos)[:5])}")

        return {
            "tentativas_por_ip": dict(tentativas_por_ip.most_common(50)),
            "ips_suspeitos": list(ips_suspeitos),
            "alertas": self.alertas_gerados,
        }


# ──────────────────────────────────────────────
#  FERRAMENTA 3 — Monitor de Integridade de Ficheiros (FIM)
# ──────────────────────────────────────────────
class FIM_Monitor:
    """
    File Integrity Monitor — detecta alterações, criações e
    eliminações de ficheiros em directorios críticos.
    Essencial para detecção de rootkits e alterações não autorizadas.
    """

    BASELINE_FILE = "aofr_fim_baseline.json"

    def __init__(self, diretorios: list):
        self.diretorios = diretorios
        self.baseline = {}
        self.alteracoes = []

    def _hash_ficheiro(self, caminho: str) -> str:
        try:
            h = hashlib.sha256()
            with open(caminho, "rb") as f:
                while True:
                    bloco = f.read(65536)
                    if not bloco:
                        break
                    h.update(bloco)
            return h.hexdigest()
        except Exception:
            return "ERRO"

    def _inventario_actual(self) -> dict:
        inventario = {}
        for d in self.diretorios:
            for f in Path(d).rglob("*"):
                if f.is_file():
                    try:
                        s = f.stat()
                        inventario[str(f)] = {
                            "sha256":    self._hash_ficheiro(str(f)),
                            "tamanho":   s.st_size,
                            "modificado": s.st_mtime,
                        }
                    except Exception:
                        pass
        return inventario

    def criar_baseline(self):
        """Cria snapshot inicial do estado dos ficheiros."""
        titulo(f"FIM — CRIAR BASELINE")
        info(f"Inventariando: {self.diretorios}")
        self.baseline = self._inventario_actual()
        with open(self.BASELINE_FILE, "w") as f:
            json.dump({
                "criado_em": datetime.datetime.now().isoformat(),
                "autor": "Alfredo Ociola Francisco Romano",
                "empresa": "AOFR TECH",
                "ficheiros": self.baseline,
            }, f, indent=2)
        ok(f"Baseline criada: {len(self.baseline)} ficheiros → {self.BASELINE_FILE}")

    def carregar_baseline(self):
        """Carrega baseline existente."""
        if not os.path.exists(self.BASELINE_FILE):
            erro(f"Baseline não encontrada: {self.BASELINE_FILE}")
            erro("Execute primeiro a opção 'Criar Baseline'.")
            return False
        with open(self.BASELINE_FILE, "r") as f:
            dados = json.load(f)
        self.baseline = dados.get("ficheiros", {})
        ok(f"Baseline carregada: {len(self.baseline)} ficheiros ({dados.get('criado_em','?')})")
        return True

    def verificar_integridade(self):
        """Compara estado actual com a baseline."""
        titulo("FIM — VERIFICAÇÃO DE INTEGRIDADE")
        if not self.baseline:
            if not self.carregar_baseline():
                return []

        actual = self._inventario_actual()
        self.alteracoes = []

        # Ficheiros modificados ou eliminados
        for caminho, meta_base in self.baseline.items():
            if caminho not in actual:
                alerta(f"ELIMINADO: {caminho}")
                self.alteracoes.append({"tipo": "ELIMINADO", "caminho": caminho})
            else:
                meta_act = actual[caminho]
                if meta_base["sha256"] != meta_act["sha256"]:
                    alerta(f"MODIFICADO: {caminho}")
                    warn(f"  SHA256 base : {meta_base['sha256'][:32]}...")
                    warn(f"  SHA256 actual: {meta_act['sha256'][:32]}...")
                    self.alteracoes.append({
                        "tipo": "MODIFICADO",
                        "caminho": caminho,
                        "hash_anterior": meta_base["sha256"],
                        "hash_actual": meta_act["sha256"],
                    })

        # Ficheiros novos
        for caminho in actual:
            if caminho not in self.baseline:
                warn(f"NOVO: {caminho}")
                self.alteracoes.append({"tipo": "NOVO", "caminho": caminho})

        if not self.alteracoes:
            ok("Integridade verificada — nenhuma alteração detectada.")
        else:
            alerta(f"TOTAL DE ALTERAÇÕES DETECTADAS: {len(self.alteracoes)}")

        return self.alteracoes


# ──────────────────────────────────────────────
#  FERRAMENTA 4 — Correlação de Eventos (SIEM lite)
# ──────────────────────────────────────────────
def correlacionar_eventos(ficheiros_log: list, janela_min: int = 5) -> list:
    """
    Correlaciona eventos de múltiplos logs para detectar
    padrões de ataque complexos (ex: scan → login → escalação).
    """
    titulo("CORRELAÇÃO DE EVENTOS — SIEM LITE")
    info(f"Logs a correlacionar: {len(ficheiros_log)}")
    info(f"Janela de correlação: {janela_min} minutos")

    eventos = []
    padroes_interesse = {
        "scan":         r'(?i)(nmap|scanner|port\s*scan|SYN.*flood)',
        "brute":        r'(?i)(failed password|authentication failure|invalid user)',
        "login_ok":     r'(?i)(accepted password|accepted publickey|logged in)',
        "escalacao":    r'(?i)(sudo:|su -|wheel|privilege)',
        "exfil":        r'(?i)(wget|curl|ftp|scp|rsync)\s+https?://',
        "persistencia": r'(?i)(crontab|rc\.local|\.bashrc|autorun|startup)',
        "lateral":      r'(?i)(ssh|psexec|winrm|rdp)\s+\d{1,3}\.\d{1,3}',
    }

    for ficheiro in ficheiros_log:
        if not os.path.exists(ficheiro):
            warn(f"Log não encontrado: {ficheiro}")
            continue
        fonte = os.path.basename(ficheiro)
        with open(ficheiro, "r", encoding="utf-8", errors="ignore") as f:
            for num, linha in enumerate(f, 1):
                for tipo, padrao in padroes_interesse.items():
                    if re.search(padrao, linha):
                        eventos.append({
                            "fonte": fonte,
                            "linha": num,
                            "tipo": tipo,
                            "texto": linha.strip()[:100],
                        })

    # Detectar cadeias de ataque
    print(f"\n  {Cor.AZUL}[CADEIAS DE ATAQUE DETECTADAS]{Cor.RESET}")
    tipos_detectados = {e["tipo"] for e in eventos}
    contagem_tipos = Counter(e["tipo"] for e in eventos)

    cadeia_completa = ["scan", "brute", "login_ok", "escalacao"]
    cadeia_encontrada = [t for t in cadeia_completa if t in tipos_detectados]

    if len(cadeia_encontrada) >= 3:
        alerta(f"CADEIA DE ATAQUE DETECTADA: {' → '.join(cadeia_encontrada)}")
        alerta("Possível comprometimento em curso ou recente!")
    elif len(cadeia_encontrada) >= 2:
        warn(f"Cadeia parcial detectada: {' → '.join(cadeia_encontrada)}")
    else:
        ok("Nenhuma cadeia de ataque completa detectada.")

    print(f"\n  {'TIPO':15s} {'OCORRÊNCIAS':12s}")
    for tipo, cnt in contagem_tipos.most_common():
        print(f"  {tipo:15s} {cnt}")

    info(f"Total de eventos correlacionados: {len(eventos)}")
    return eventos


# ──────────────────────────────────────────────
#  FERRAMENTA 5 — Dashboard SOC (terminal)
# ──────────────────────────────────────────────
def dashboard_soc(hosts_monitorar: list, log_auth: str = "/var/log/auth.log"):
    """
    Dashboard SOC em terminal: mostra estado de hosts,
    últimos alertas e métricas de segurança em tempo real.
    """
    titulo("DASHBOARD SOC — AOFR TECH")

    def limpar():
        os.system("cls" if os.name == "nt" else "clear")

    ciclo = 0
    try:
        while True:
            limpar()
            ts = datetime.datetime.now().strftime("%d/%m/%Y %H:%M:%S")
            print(f"""
{Cor.CIANO}{Cor.NEGRITO}╔══════════════════════════════════════════════════════════════╗
║         AOFR TECH — SOC DASHBOARD                           ║
║     Atitude · Orientação · Força · Resultado                 ║
║  Autor: Alfredo Ociola Francisco Romano     [{ts}]  ║
╚══════════════════════════════════════════════════════════════╝{Cor.RESET}
""")

            # ── Estado dos hosts ──
            print(f"  {Cor.NEGRITO}HOSTS MONITORIZADOS{Cor.RESET}")
            print(f"  {'HOST':35s} {'STATUS':8s} {'LATÊNCIA':10s}")
            print(f"  {'─'*35} {'─'*8} {'─'*10}")
            for hp in hosts_monitorar:
                host, porta = (hp.rsplit(":", 1) if ":" in hp else (hp, "80"))
                t0 = time.time()
                try:
                    with socket.create_connection((host, int(porta)), timeout=2):
                        lat = (time.time() - t0) * 1000
                        cor = Cor.VERDE if lat < 100 else Cor.AMARELO
                        print(f"  {hp:35s} {cor}UP{Cor.RESET}       {lat:6.1f}ms")
                except Exception:
                    print(f"  {hp:35s} {Cor.VERMELHO}DOWN{Cor.RESET}     --")

            # ── Últimas falhas de login ──
            print(f"\n  {Cor.NEGRITO}ÚLTIMAS FALHAS DE AUTENTICAÇÃO{Cor.RESET}")
            if os.path.exists(log_auth):
                try:
                    proc = subprocess.run(
                        ["grep", "-i", "failed\|invalid", log_auth],
                        capture_output=True, text=True, timeout=3
                    )
                    linhas = proc.stdout.splitlines()[-5:]
                    for l in linhas:
                        print(f"  {Cor.AMARELO}{l[:100]}{Cor.RESET}")
                    if not linhas:
                        ok("  Nenhuma falha recente registada.")
                except Exception:
                    info("  (log de auth não acessível)")
            else:
                info(f"  Log não encontrado: {log_auth}")

            # ── Métricas rápidas ──
            print(f"\n  {Cor.NEGRITO}SISTEMA{Cor.RESET}")
            try:
                import platform as pl
                print(f"  Sistema    : {pl.system()} {pl.release()}")
                print(f"  Hostname   : {pl.node()}")
            except Exception:
                pass

            # Conexões activas (rápido)
            try:
                proc = subprocess.run(
                    ["ss", "-s"] if os.name != "nt" else ["netstat", "-s"],
                    capture_output=True, text=True, timeout=2
                )
                for l in proc.stdout.splitlines()[:4]:
                    if l.strip():
                        print(f"  {l.strip()[:80]}")
            except Exception:
                pass

            ciclo += 1
            print(f"\n  {Cor.CIANO}Ciclo {ciclo} — Actualiza em 10s — Ctrl+C para sair{Cor.RESET}")
            time.sleep(10)

    except KeyboardInterrupt:
        print(f"\n\n  {Cor.AMARELO}Dashboard encerrado. AOFR TECH.{Cor.RESET}\n")


# ──────────────────────────────────────────────
#  EXPORTAR
# ──────────────────────────────────────────────
def exportar_json(dados: dict, nome: str = None):
    if not nome:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome = f"AOFR_SOC_{ts}.json"
    relatorio = {
        "empresa": "AOFR TECH",
        "slogan": "Atitude Orientação Força Resultado",
        "autor": "Alfredo Ociola Francisco Romano",
        "modulo": "SOC & Monitoramento Contínuo",
        "versao": "1.0.0",
        "gerado_em": datetime.datetime.now().isoformat(),
        "dados": dados,
    }
    with open(nome, "w", encoding="utf-8") as f:
        json.dump(relatorio, f, indent=2, ensure_ascii=False, default=str)
    ok(f"Relatório exportado: {nome}")


# ──────────────────────────────────────────────
#  MENU
# ──────────────────────────────────────────────
def menu():
    print(BANNER)
    print("  [1] Monitor de Log em Tempo Real (com regras SOC)")
    print("  [2] IDS — Detecção de Brute Force")
    print("  [3] FIM — Monitor de Integridade de Ficheiros")
    print("  [4] Correlação de Eventos (SIEM Lite)")
    print("  [5] Dashboard SOC (terminal)")
    print("  [0] Sair")

    opcao = input(f"\n{Cor.CIANO}  AOFR >{Cor.RESET} ").strip()
    if opcao == "0":
        sys.exit(0)

    todos = {}

    if opcao == "1":
        log = input("  Caminho do log a monitorar [/var/log/syslog]: ").strip() or "/var/log/syslog"
        t = int(input("  Timeout em segundos [120]: ").strip() or 120)
        monitor = MonitorSOC(log)
        todos["alertas"] = monitor.monitorar(timeout=t)

    elif opcao == "2":
        log = input("  Log de autenticação [/var/log/auth.log]: ").strip() or "/var/log/auth.log"
        limiar = int(input("  Limiar de tentativas para brute force [5]: ").strip() or 5)
        ids = IDS_AOFR(limiar_brute=limiar)
        todos["ids"] = ids.processar_log(log)

    elif opcao == "3":
        dirs_raw = input("  Directorios a monitorar (ex: /etc,/usr/bin): ").strip()
        dirs = [d.strip() for d in dirs_raw.split(",")] if dirs_raw else ["/etc"]
        fim = FIM_Monitor(dirs)
        acao = input("  [1] Criar baseline  [2] Verificar integridade: ").strip()
        if acao == "1":
            fim.criar_baseline()
        else:
            todos["fim"] = fim.verificar_integridade()

    elif opcao == "4":
        logs_raw = input("  Logs a correlacionar (separados por vírgula): ").strip()
        logs = [l.strip() for l in logs_raw.split(",")]
        janela = int(input("  Janela de correlação em minutos [5]: ").strip() or 5)
        todos["correlacao"] = correlacionar_eventos(logs, janela)

    elif opcao == "5":
        hosts_raw = input("  Hosts a monitorar (ex: 8.8.8.8:53,google.com:443): ").strip()
        hosts = [h.strip() for h in hosts_raw.split(",")] if hosts_raw else ["8.8.8.8:53"]
        log_auth = input("  Log de auth [/var/log/auth.log]: ").strip() or "/var/log/auth.log"
        dashboard_soc(hosts, log_auth)
        return

    if todos:
        if input("\n  Exportar relatório JSON? (s/n): ").strip().lower() == "s":
            exportar_json(todos)

    print(f"\n  {Cor.VERDE}{Cor.NEGRITO}AOFR TECH — Atitude Orientação Força Resultado{Cor.RESET}\n")


if __name__ == "__main__":
    try:
        menu()
    except KeyboardInterrupt:
        print(f"\n\n  {Cor.AMARELO}[!] Interrompido. AOFR TECH.{Cor.RESET}\n")
        sys.exit(0)
