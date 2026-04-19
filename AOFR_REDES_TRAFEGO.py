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
#   Módulo : CATEGORIA 4 — Redes & Tráfego
#   Versão : 1.0.0
#   Uso    : Exclusivo para ambientes autorizados / Pentest legal
# ============================================================

import socket
import struct
import sys
import json
import time
import datetime
import ipaddress
import threading
import subprocess
import platform
from collections import defaultdict, Counter


BANNER = r"""
╔══════════════════════════════════════════════════════════════╗
║         A O F R   T E C H   —   C Y B E R S E C             ║
║      Atitude  ·  Orientação  ·  Força  ·  Resultado          ║
║──────────────────────────────────────────────────────────────║
║  Módulo  : Redes & Tráfego                                   ║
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
#  FERRAMENTA 1 — Traceroute Python
# ──────────────────────────────────────────────
def traceroute(host: str, max_hops: int = 30, timeout: float = 2.0) -> list:
    """
    Implementação de traceroute via UDP/ICMP usando sockets raw.
    Mapeia o caminho de rede até o destino.
    Requer privilégios de root/administrador.
    """
    titulo(f"TRACEROUTE — {host}")
    hops = []

    try:
        dest_ip = socket.gethostbyname(host)
        ok(f"Destino: {dest_ip}")
    except Exception as e:
        erro(f"Não foi possível resolver {host}: {e}")
        return []

    # Fallback para sistema caso não haja raw socket
    sistema = platform.system().lower()
    cmd_tr = (["tracert", "-d", host] if sistema == "windows"
              else ["traceroute", "-n", "-m", str(max_hops), host])

    try:
        info(f"Executando traceroute via sistema ({sistema})...")
        proc = subprocess.run(cmd_tr, capture_output=True, text=True, timeout=30)
        linhas = proc.stdout.splitlines()

        print(f"\n  {'HOP':4s}  {'IP / HOST':42s}  {'LATÊNCIA':10s}")
        print(f"  {'─'*4}  {'─'*42}  {'─'*10}")

        hop_num = 0
        for linha in linhas:
            linha = linha.strip()
            if not linha:
                continue
            # Extrair IPs
            ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', linha)
            if ips:
                hop_num += 1
                ip = ips[0]
                # Latência
                tempos = re.findall(r'(\d+(?:\.\d+)?)\s*ms', linha)
                lat = f"{tempos[0]} ms" if tempos else "* * *"
                # Resolve hostname
                try:
                    nome = socket.gethostbyaddr(ip)[0][:38]
                except Exception:
                    nome = ip
                print(f"  {hop_num:4d}  {nome:42s}  {lat:10s}")
                hops.append({"hop": hop_num, "ip": ip, "hostname": nome, "latencia": lat})

    except FileNotFoundError:
        warn("Traceroute não disponível. Instale: sudo apt install traceroute")
    except subprocess.TimeoutExpired:
        warn("Traceroute timeout.")
    except Exception as e:
        erro(f"Erro: {e}")

    return hops


import re  # necessário para regex acima


# ──────────────────────────────────────────────
#  FERRAMENTA 2 — Sniffer de Pacotes (raw socket)
# ──────────────────────────────────────────────
PROTOCOLOS_IP = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP"}


def _parse_ip(dados: bytes) -> dict:
    """Analisa cabeçalho IP."""
    if len(dados) < 20:
        return {}
    ihl = (dados[0] & 0xF) * 4
    proto = dados[9]
    src = socket.inet_ntoa(dados[12:16])
    dst = socket.inet_ntoa(dados[16:20])
    payload = dados[ihl:]
    return {"src": src, "dst": dst, "proto": proto, "payload": payload, "ihl": ihl}


def _parse_tcp(payload: bytes) -> dict:
    """Analisa cabeçalho TCP."""
    if len(payload) < 20:
        return {}
    sport, dport = struct.unpack("!HH", payload[0:4])
    offset = ((payload[12] >> 4) * 4)
    flags = payload[13]
    f = {
        "FIN": bool(flags & 0x01), "SYN": bool(flags & 0x02),
        "RST": bool(flags & 0x04), "PSH": bool(flags & 0x08),
        "ACK": bool(flags & 0x10), "URG": bool(flags & 0x20),
    }
    flags_str = " ".join(k for k, v in f.items() if v)
    dados_tcp = payload[offset:offset+64].decode(errors="replace").replace("\n", "").replace("\r", "")
    return {"sport": sport, "dport": dport, "flags": flags_str, "dados": dados_tcp}


def _parse_udp(payload: bytes) -> dict:
    if len(payload) < 8:
        return {}
    sport, dport = struct.unpack("!HH", payload[0:4])
    dados = payload[8:72].decode(errors="replace")
    return {"sport": sport, "dport": dport, "dados": dados}


def sniffer(interface: str = None, contagem: int = 50, filtro_proto: str = None) -> list:
    """
    Captura e analisa pacotes raw de rede.
    Exibe src/dst IP, protocolo, portas e primeiros bytes do payload.
    Requer privilégios de root no Linux.
    """
    titulo("SNIFFER DE PACOTES — AOFR TECH")
    warn("Este módulo requer execução como root (Linux) ou Administrador (Windows).")
    warn("Use APENAS em redes próprias ou com autorização expressa.")

    capturados = []
    stats = Counter()

    try:
        # ETH_P_ALL = 0x0003 captura tudo
        sistema = platform.system().lower()
        if sistema == "windows":
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((socket.gethostbyname(socket.gethostname()), 0))
            s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        else:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0800))

        info(f"Capturando {contagem} pacotes. Ctrl+C para parar...")
        print(f"\n  {'PROTO':6s} {'ORIGEM':22s} {'DESTINO':22s} {'INFO'}")
        print(f"  {'─'*6} {'─'*22} {'─'*22} {'─'*20}")

        capturados_count = 0
        s.settimeout(1.0)

        while capturados_count < contagem:
            try:
                dados, _ = s.recvfrom(65535)
                # Em Linux AF_PACKET tem 14 bytes de Ethernet header
                offset_ip = 14 if sistema != "windows" else 0
                pkt = _parse_ip(dados[offset_ip:])
                if not pkt:
                    continue

                proto_nome = PROTOCOLOS_IP.get(pkt["proto"], str(pkt["proto"]))

                # Filtro por protocolo
                if filtro_proto and filtro_proto.upper() != proto_nome:
                    continue

                info_str = ""
                if pkt["proto"] == 6:
                    tcp = _parse_tcp(pkt["payload"])
                    if tcp:
                        info_str = f":{tcp.get('sport',0)} → :{tcp.get('dport',0)} [{tcp.get('flags','')}]"
                elif pkt["proto"] == 17:
                    udp = _parse_udp(pkt["payload"])
                    if udp:
                        info_str = f":{udp.get('sport',0)} → :{udp.get('dport',0)}"

                stats[proto_nome] += 1
                print(f"  {proto_nome:6s} {pkt['src']:22s} {pkt['dst']:22s} {info_str[:30]}")

                capturados.append({
                    "proto": proto_nome,
                    "src": pkt["src"],
                    "dst": pkt["dst"],
                    "info": info_str,
                })
                capturados_count += 1

            except socket.timeout:
                continue

        if sistema == "windows":
            s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        s.close()

    except PermissionError:
        erro("Permissão negada. Execute como root/Administrador.")
    except Exception as e:
        erro(f"Erro no sniffer: {e}")

    # Estatísticas
    if stats:
        print(f"\n  {Cor.AZUL}[ESTATÍSTICAS]{Cor.RESET}")
        for proto, cnt in stats.most_common():
            ok(f"  {proto:8s}: {cnt} pacotes")

    return capturados


# ──────────────────────────────────────────────
#  FERRAMENTA 3 — Análise de DNS (resolver, cache, poisoning check)
# ──────────────────────────────────────────────
SERVIDORES_DNS_PUBLICOS = {
    "Google Primary":    "8.8.8.8",
    "Google Secondary":  "8.8.4.4",
    "Cloudflare":        "1.1.1.1",
    "OpenDNS":           "208.67.222.222",
    "Quad9":             "9.9.9.9",
}


def _resolver_via_servidor(dominio: str, servidor: str, porta: int = 53) -> str | None:
    """Resolve domínio via servidor DNS específico (query manual UDP)."""
    try:
        # Construir query DNS tipo A manualmente
        tid = b'\xab\xcd'
        flags = b'\x01\x00'
        counts = b'\x00\x01\x00\x00\x00\x00\x00\x00'  # 1 pergunta
        # QNAME
        qname = b''
        for parte in dominio.split('.'):
            qname += bytes([len(parte)]) + parte.encode()
        qname += b'\x00'
        qtype  = b'\x00\x01'  # A
        qclass = b'\x00\x01'  # IN
        query = tid + flags + counts + qname + qtype + qclass

        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(3)
        s.sendto(query, (servidor, porta))
        resp, _ = s.recvfrom(512)
        s.close()

        # Extrair IPs da resposta (Answer section)
        # Contar respostas
        ancount = struct.unpack("!H", resp[6:8])[0]
        if ancount == 0:
            return None

        # Pular header (12) + question section
        pos = 12
        # Pular QNAME
        while resp[pos] != 0:
            if resp[pos] >= 0xC0:
                pos += 2
                break
            pos += resp[pos] + 1
        else:
            pos += 1
        pos += 4  # type + class

        # Ler primeira resposta
        if resp[pos] >= 0xC0:
            pos += 2
        else:
            while resp[pos] != 0:
                pos += resp[pos] + 1
            pos += 1
        pos += 2  # type
        pos += 2  # class
        pos += 4  # TTL
        rdlen = struct.unpack("!H", resp[pos:pos+2])[0]
        pos += 2
        if rdlen == 4:
            ip = ".".join(str(b) for b in resp[pos:pos+4])
            return ip
        return None
    except Exception:
        return None


def analise_dns(dominio: str) -> dict:
    """
    Verifica resolução DNS em múltiplos servidores para detectar
    inconsistências (possível DNS poisoning ou split-horizon).
    """
    titulo(f"ANÁLISE DNS — {dominio}")
    resultados = {}

    print(f"\n  {'SERVIDOR DNS':25s} {'IP':20s} {'NOME':15s} {'STATUS':10s}")
    print(f"  {'─'*25} {'─'*20} {'─'*15} {'─'*10}")

    ips_encontrados = set()
    for nome, servidor in SERVIDORES_DNS_PUBLICOS.items():
        ip = _resolver_via_servidor(dominio, servidor)
        if ip:
            ips_encontrados.add(ip)
            print(f"  {nome:25s} {ip:20s} {servidor:15s} {Cor.VERDE}OK{Cor.RESET}")
            resultados[nome] = ip
        else:
            print(f"  {nome:25s} {'FALHOU':20s} {servidor:15s} {Cor.VERMELHO}FALHA{Cor.RESET}")
            resultados[nome] = None

    # Detectar inconsistência
    ips_validos = {v for v in resultados.values() if v}
    if len(ips_validos) > 1:
        warn(f"INCONSISTÊNCIA DNS DETECTADA! IPs diferentes: {ips_validos}")
        warn("Possível DNS hijacking, split-horizon ou CDN com geo-routing.")
    elif len(ips_validos) == 1:
        ok(f"DNS consistente em todos os servidores → {list(ips_validos)[0]}")

    return resultados


# ──────────────────────────────────────────────
#  FERRAMENTA 4 — Mapeamento de Topologia de Rede
# ──────────────────────────────────────────────
def _obter_info_host(ip: str) -> dict:
    """Obtém hostname, portas abertas e MAC (se local) de um host."""
    info_host = {"ip": str(ip)}
    try:
        info_host["hostname"] = socket.gethostbyaddr(str(ip))[0]
    except Exception:
        info_host["hostname"] = "N/D"

    # Portas rápidas
    portas_abertas = []
    for p in [22, 80, 135, 139, 443, 445, 3389, 8080]:
        try:
            with socket.create_connection((str(ip), p), timeout=0.3):
                portas_abertas.append(p)
        except Exception:
            pass
    info_host["portas"] = portas_abertas
    return info_host


def mapear_rede(rede: str, workers: int = 50) -> list:
    """
    Mapeia topologia de rede local: descobre hosts, identifica
    serviços e gera visão geral da infraestrutura.
    """
    from concurrent.futures import ThreadPoolExecutor, as_completed
    titulo(f"MAPEAMENTO DE TOPOLOGIA — {rede}")

    try:
        net = ipaddress.ip_network(rede, strict=False)
        hosts = list(net.hosts())
    except ValueError as e:
        erro(f"Rede inválida: {e}")
        return []

    info(f"Descobrindo e mapeando {len(hosts)} hosts...")
    topologia = []

    def descobrir(ip):
        for p in [80, 443, 22, 445, 135]:
            try:
                with socket.create_connection((str(ip), p), timeout=0.4):
                    return _obter_info_host(str(ip))
            except Exception:
                continue
        return None

    with ThreadPoolExecutor(max_workers=workers) as ex:
        futuros = {ex.submit(descobrir, ip): ip for ip in hosts}
        for fut in as_completed(futuros):
            res = fut.result()
            if res:
                portas_str = ",".join(str(p) for p in res["portas"]) or "nenhuma detectada"
                ok(f"{res['ip']:18s} | {res['hostname']:35s} | Portas: {portas_str}")
                topologia.append(res)

    topologia.sort(key=lambda x: ipaddress.ip_address(x["ip"]))
    info(f"Hosts mapeados: {len(topologia)}")
    return topologia


# ──────────────────────────────────────────────
#  FERRAMENTA 5 — Monitor de Latência / Disponibilidade
# ──────────────────────────────────────────────
def monitorar_disponibilidade(hosts: list, intervalo: int = 5, ciclos: int = 10):
    """
    Monitoriza disponibilidade e latência de múltiplos hosts
    via TCP connect. Alerta quando host fica indisponível.
    """
    titulo("MONITOR DE DISPONIBILIDADE — AOFR TECH")
    info(f"Monitorando {len(hosts)} host(s) | Intervalo: {intervalo}s | Ciclos: {ciclos}")
    warn("Pressione Ctrl+C para parar.")

    status_anterior = {h: True for h in hosts}
    historico = defaultdict(list)

    try:
        for ciclo in range(1, ciclos + 1):
            ts = datetime.datetime.now().strftime("%H:%M:%S")
            print(f"\n  {Cor.CIANO}[{ts}] Ciclo {ciclo}/{ciclos}{Cor.RESET}")

            for host_porta in hosts:
                if ":" in host_porta:
                    host, porta = host_porta.rsplit(":", 1)
                    porta = int(porta)
                else:
                    host, porta = host_porta, 80

                inicio = time.time()
                try:
                    with socket.create_connection((host, porta), timeout=3):
                        latencia = (time.time() - inicio) * 1000
                        historico[host_porta].append(latencia)
                        media = sum(historico[host_porta]) / len(historico[host_porta])
                        cor = Cor.VERDE if latencia < 200 else Cor.AMARELO
                        print(f"  {cor}UP{Cor.RESET}   {host_porta:35s} {latencia:7.1f}ms  (média: {media:.1f}ms)")
                        if not status_anterior[host_porta]:
                            ok(f"Host RECUPERADO: {host_porta}")
                        status_anterior[host_porta] = True

                except Exception:
                    print(f"  {Cor.VERMELHO}DOWN{Cor.RESET} {host_porta:35s} TIMEOUT")
                    historico[host_porta].append(-1)
                    if status_anterior.get(host_porta, True):
                        warn(f"⚠ HOST INACTIVO: {host_porta}")
                    status_anterior[host_porta] = False

            if ciclo < ciclos:
                time.sleep(intervalo)

    except KeyboardInterrupt:
        print(f"\n  {Cor.AMARELO}[!] Monitor interrompido.{Cor.RESET}")

    # Resumo final
    print(f"\n  {Cor.NEGRITO}RESUMO DE DISPONIBILIDADE{Cor.RESET}")
    for host_porta, lats in historico.items():
        lats_validas = [l for l in lats if l >= 0]
        taxa = (len(lats_validas) / len(lats)) * 100 if lats else 0
        media = sum(lats_validas) / len(lats_validas) if lats_validas else 0
        cor = Cor.VERDE if taxa == 100 else (Cor.AMARELO if taxa >= 90 else Cor.VERMELHO)
        print(f"  {cor}{host_porta:35s}{Cor.RESET} Uptime: {taxa:.1f}% | Média: {media:.1f}ms")

    return dict(historico)


# ──────────────────────────────────────────────
#  EXPORTAR
# ──────────────────────────────────────────────
def exportar_relatorio(dados: dict, nome: str = None):
    if not nome:
        ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        nome = f"AOFR_REDE_{ts}.json"
    relatorio = {
        "empresa": "AOFR TECH",
        "slogan": "Atitude Orientação Força Resultado",
        "autor": "Alfredo Ociola Francisco Romano",
        "modulo": "Redes & Tráfego",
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
    print("  [1] Traceroute")
    print("  [2] Sniffer de Pacotes (requer root)")
    print("  [3] Análise DNS multi-servidor")
    print("  [4] Mapeamento de Topologia de Rede")
    print("  [5] Monitor de Disponibilidade / Latência")
    print("  [0] Sair")

    opcao = input(f"\n{Cor.CIANO}  AOFR >{Cor.RESET} ").strip()
    if opcao == "0":
        sys.exit(0)

    todos = {}

    if opcao == "1":
        host = input("  Host destino: ").strip()
        todos["traceroute"] = traceroute(host)

    elif opcao == "2":
        n = int(input("  Número de pacotes a capturar [50]: ").strip() or 50)
        f = input("  Filtrar protocolo (TCP/UDP/ICMP ou vazio): ").strip() or None
        todos["sniffer"] = sniffer(contagem=n, filtro_proto=f)

    elif opcao == "3":
        dom = input("  Domínio: ").strip()
        todos["dns"] = analise_dns(dom)

    elif opcao == "4":
        rede = input("  Rede CIDR (ex: 192.168.1.0/24): ").strip()
        todos["topologia"] = mapear_rede(rede)

    elif opcao == "5":
        entrada = input("  Hosts (ex: google.com:443,8.8.8.8:53): ").strip()
        hosts = [h.strip() for h in entrada.split(",")]
        intervalo = int(input("  Intervalo em segundos [5]: ").strip() or 5)
        ciclos = int(input("  Número de ciclos [10]: ").strip() or 10)
        todos["monitor"] = monitorar_disponibilidade(hosts, intervalo, ciclos)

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
