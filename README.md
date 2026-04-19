<div align="center">

```
╔══════════════════════════════════════════════════════════════════════╗
║           A O F R   T E C H   —   C Y B E R S E C U R I T Y          ║
║         Atitude  ·  Orientação  ·  Força  ·  Resultado               ║
║          Autor: Alfredo Ociola Francisco Romano                      ║
╚══════════════════════════════════════════════════════════════════════╝
```

# ⚔️ Arsenal Bélico de Cibersegurança

**Colecção profissional de scripts Python para profissionais e estudantes de Cibersegurança**

![Python](https://img.shields.io/badge/Python-3.8%2B-blue?style=for-the-badge&logo=python)
![Cibersegurança](https://img.shields.io/badge/Área-Cibersegurança-red?style=for-the-badge&logo=shield)
![Licença](https://img.shields.io/badge/Uso-Autorizado%20Apenas-yellow?style=for-the-badge)
![Versão](https://img.shields.io/badge/Versão-1.0.0-green?style=for-the-badge)
![Zero Deps](https://img.shields.io/badge/Dependências-Zero-brightgreen?style=for-the-badge)

</div>

## 📖 Sobre o Projecto

O **Arsenal Bélico de Cibersegurança da AOFR TECH** é uma colecção de **6 módulos Python** desenvolvidos de raiz para profissionais, auditores e estudantes de cibersegurança. Todos os scripts funcionam com a **biblioteca padrão do Python 3.8+**, sem necessidade de instalar dependências externas.

Cada módulo foi concebido para cobrir uma fase distinta do ciclo de segurança ofensiva e defensiva, desde o reconhecimento inicial até à resposta a incidentes e monitoramento contínuo SOC.

## 📦 Módulos Disponíveis

| # | Ficheiro | Categoria | Ferramentas |
|---|----------|-----------|-------------|
| 1 | `AOFR_RECON_OSINT.py` | 🔍 Reconhecimento & OSINT | DNS Lookup · WHOIS · Subdomínios · Fingerprint HTTP · SSL/TLS |
| 2 | `AOFR_SCAN_ENUMERACAO.py` | 📡 Varredura & Enumeração | Port Scan · Host Discovery · Dir Enum · Banner Grabbing |
| 3 | `AOFR_VULN_ANALISE.py` | 🐛 Análise de Vulnerabilidades | Headers HTTP · SQLi · XSS · Credenciais Padrão · SSL Audit |
| 4 | `AOFR_REDES_TRAFEGO.py` | 🌐 Redes & Tráfego | Traceroute · Sniffer · DNS Analysis · Topologia · Uptime Monitor |
| 5 | `AOFR_FORENSE_DFIR.py` | 🔬 Forense & DFIR | Hashing Forense · Análise de Logs · Live Response · Relatório DFIR |
| 6 | `AOFR_SOC_MONITOR.py` | 🖥️ SOC & Monitoramento | Log Monitor · IDS Brute Force · FIM · SIEM Lite · Dashboard SOC |

## 🔍 Detalhe dos Módulos

<details>
<summary><strong>📌 Módulo 1 — Reconhecimento & OSINT</strong></summary>

```
Ficheiro: AOFR_RECON_OSINT.py
```

| Ferramenta | Descrição |
|------------|-----------|
| DNS Lookup completo | Registos A, AAAA, MX, NS, TXT, CNAME, SOA |
| WHOIS de domínio | Via raw socket na porta 43 |
| Enumeração de Subdomínios | Brute-force DNS com 60+ entradas |
| Fingerprint HTTP | Headers de tecnologia e segurança |
| Análise SSL/TLS | Validade, SANs, emissor |

</details>

<details>
<summary><strong>📌 Módulo 2 — Varredura & Enumeração</strong></summary>

```
Ficheiro: AOFR_SCAN_ENUMERACAO.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Port Scan TCP | Banner grabbing com top 1000+ portas |
| Host Discovery | Sub-rede CIDR sem ICMP, via TCP |
| Enumeração de Directórios Web | 80+ caminhos críticos |
| Banner Grabbing | Multi-protocolo: FTP, SSH, SMTP, HTTP |

</details>

<details>
<summary><strong>📌 Módulo 3 — Análise de Vulnerabilidades</strong></summary>

```
Ficheiro: AOFR_VULN_ANALISE.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Auditoria de Headers HTTP | 7 headers de segurança |
| Detecção de SQLi | 14 payloads com detecção por erro |
| Detecção de XSS Reflectido | 10 payloads com análise de reflexo |
| Credenciais Padrão FTP | Dicionário com 13 pares |
| Auditoria SSL/TLS avançada | Cifras, protocolos, expiração |

</details>

<details>
<summary><strong>📌 Módulo 4 — Redes & Tráfego</strong></summary>

```
Ficheiro: AOFR_REDES_TRAFEGO.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Traceroute Python | Suporte Win/Linux via sistema |
| Sniffer de Pacotes Raw | TCP/UDP/ICMP com parsing manual |
| Análise DNS multi-servidor | Detecção de hijacking/poisoning |
| Mapeamento de Topologia | Hosts + portas + hostnames |
| Monitor de Disponibilidade | Uptime + alertas de latência |

> ⚠️ O Sniffer requer privilégios de root/Administrador

</details>

<details>
<summary><strong>📌 Módulo 5 — Forense & DFIR</strong></summary>

```
Ficheiro: AOFR_FORENSE_DFIR.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Inventário Forense | MD5 + SHA1 + SHA256 + SHA512 + timestamps |
| Análise de Logs | Detecção de 14 padrões de IoCs |
| Triagem do Sistema (Live Response) | Processos, conexões, utilizadores, logins |
| Análise de Ficheiro Suspeito | Magic bytes, entropia, strings maliciosas |
| Gerador de Relatório DFIR | Formato profissional de incidente |

</details>

<details>
<summary><strong>📌 Módulo 6 — SOC & Monitoramento Contínuo</strong></summary>

```
Ficheiro: AOFR_SOC_MONITOR.py
```

| Ferramenta | Descrição |
|------------|-----------|
| Monitor de Log em Tempo Real | 15 regras SOC com alertas por severidade |
| IDS — Detecção de Brute Force | Análise de auth.log com limiar configurável |
| FIM — Monitor de Integridade | Baseline SHA256, detecção de alterações |
| Correlação de Eventos SIEM Lite | Cadeia scan→brute→login→escalação→exfil |
| Dashboard SOC em Terminal | Hosts, alertas, métricas em tempo real |

</details>

## 🚀 Como Usar

### Pré-requisitos
- Python 3.8 ou superior
- Sem dependências externas — apenas biblioteca padrão

### Instalação

```bash
# Clonar o repositório
git clone https://github.com/SEU_USUARIO/Arsenal_Belico_Cyberseguranca.git

# Entrar na pasta
cd Arsenal_Belico_Cyberseguranca
```

### Execução (Windows)

```bash
python AOFR_RECON_OSINT.py
python AOFR_SCAN_ENUMERACAO.py
python AOFR_VULN_ANALISE.py
python AOFR_REDES_TRAFEGO.py
python AOFR_FORENSE_DFIR.py
python AOFR_SOC_MONITOR.py
```

### Execução (Linux / macOS)

```bash
# Tornar executáveis
chmod +x AOFR_*.py

# Executar módulos normais
python3 AOFR_RECON_OSINT.py
python3 AOFR_SCAN_ENUMERACAO.py
python3 AOFR_VULN_ANALISE.py
python3 AOFR_FORENSE_DFIR.py
python3 AOFR_SOC_MONITOR.py

# Módulos que requerem root
sudo python3 AOFR_REDES_TRAFEGO.py    # Sniffer de pacotes
sudo python3 AOFR_SOC_MONITOR.py      # Alguns monitores de sistema
```

## 📁 Estrutura do Repositório

```
Arsenal_Belico_Cybersegurança/
│
├── README.md                    # Este ficheiro
├── AOFR_INDICE_MESTRE.txt       # Índice completo do arsenal
│
├── AOFR_RECON_OSINT.py          # Módulo 1 — Reconhecimento & OSINT
├── AOFR_SCAN_ENUMERACAO.py      # Módulo 2 — Varredura & Enumeração
├── AOFR_VULN_ANALISE.py         # Módulo 3 — Análise de Vulnerabilidades
├── AOFR_REDES_TRAFEGO.py        # Módulo 4 — Redes & Tráfego
├── AOFR_FORENSE_DFIR.py         # Módulo 5 — Forense & DFIR
└── AOFR_SOC_MONITOR.py          # Módulo 6 — SOC & Monitoramento
```

## ⚠️ Aviso Legal

> **LEITURA OBRIGATÓRIA ANTES DE UTILIZAR QUALQUER SCRIPT**

Todos os scripts deste repositório são de uso **EXCLUSIVO** em:

- ✅ Testes de penetração com **autorização escrita** do proprietário do sistema
- ✅ Auditoria de sistemas e infraestrutura **própria**
- ✅ Ambientes de **laboratório e formação controlada**
- ✅ Resposta a incidentes em sistemas **sob gestão própria**

O uso não autorizado contra sistemas de terceiros constitui **crime informático** nos termos da legislação aplicável em Angola e internacionalmente, incluindo a **Budapest Convention on Cybercrime**.

A **AOFR TECH** e o autor **Alfredo Ociola Francisco Romano** declaram **zero responsabilidade** por uso indevido destes scripts.

## 👤 Autor

**Alfredo Ociola Francisco Romano**
🏢 AOFR TECH — *Atitude · Orientação · Força · Resultado*


<div align="center">

**© 2025 Alfredo Ociola Francisco Romano — AOFR TECH**

*"Atitude · Orientação · Força · Resultado"*

</div>
