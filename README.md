# Detecção e Mitigação Automatizada de Ataques DDoS em SDN

Trabalho final de **Redes de Computadores II** — Universidade Federal do Ceará
Alunos: Emmanuel Sampaio e Matheus Simão · Professora: Atslands Rocha

Relatório: [`relatorio/main.pdf`](relatorio/main.pdf)

Controlador SDN (Ryu / os-ken, OpenFlow 1.3) que detecta e bloqueia
automaticamente ataques DDoS em uma rede emulada no Mininet. Três métodos de
detecção são comparados:

| Modo       | Como detecta                                                                 | Bom contra                     |
|------------|------------------------------------------------------------------------------|--------------------------------|
| `limiar`   | pacotes/s recebidos na porta de acesso acima de 600 por 2 janelas de 1 s     | inundações volumétricas        |
| `entropia` | queda da entropia de Shannon dos IPs de destino dos novos fluxos (packet-in) | ataques com origem forjada     |
| `hibrido`  | limiar + teste de assimetria (tx/rx < 0,2) **ou** entropia                   | ambos, sem bloquear picos TCP legítimos |

Ao detectar, o controlador instala uma regra de descarte na porta de acesso do
atacante e a libera quando o tráfego para (5 janelas abaixo de 50 pps).

## Estrutura

```
controller/ddos_controller.py   aplicação Ryu/os-ken (encaminhamento, monitoramento, detecção, mitigação)
controller/detectors.py         lógica de detecção, independente do Ryu
topology/topology.py            topologia Mininet (s1 núcleo; s2, s3 borda; 4 clientes, 2 atacantes, 2 servidores)
experiments/run_experiment.py   executa uma rodada (controlador + rede + tráfego + ataque)
experiments/run_all.py          executa a matriz completa: 4 cenários x 4 modos x N repetições
experiments/probe.py            sonda de novas conexões TCP
experiments/analyze.py          métricas por rodada, resumo, figuras e tabelas LaTeX
tests/test_detectors.py         testes unitários (pytest)
results/raw/                    dados brutos de cada rodada
results/metrics.csv             métricas por rodada
results/summary.csv             média e desvio padrão por cenário x modo
results/figures/                figuras (PDF e PNG)
relatorio/                      relatório em LaTeX (main.tex)
```

## Como reproduzir

Testado em Ubuntu 24.04 (também deve funcionar no 22.04), como root.

```bash
# 1. dependências
sudo apt install mininet openvswitch-switch iperf3 hping3 ethtool \
     python3-pandas python3-matplotlib python3-pytest
python3 -m venv ~/osken && ~/osken/bin/pip install os-ken

# 2. testes unitários dos detectores
python3 -m pytest tests

# 3. uma rodada (~75 s). Modos: none | limiar | entropia | hibrido
#    Cenários: baseline | udp_flood | syn_spoof | flash_crowd
sudo CONTROLLER_CMD=~/osken/bin/osken-manager \
     python3 experiments/run_experiment.py --scenario udp_flood --mode hibrido

# 4. matriz completa (48 rodadas, ~1 h) e análise
sudo CONTROLLER_CMD=~/osken/bin/osken-manager python3 experiments/run_all.py --reps 3
python3 experiments/analyze.py
```

Observações:

* O **Ryu** original não é mais mantido e só instala com Python ≤ 3.9. O
  **os-ken** é o fork mantido pela OpenStack, com a mesma API; o controlador
  importa qualquer um dos dois. Para usar o Ryu:
  `CONTROLLER_CMD=ryu-manager`.
* Por padrão os switches usam o datapath **em espaço de usuário** do Open
  vSwitch, que funciona em containers e VMs sem o módulo de kernel. Com o
  módulo disponível, use `--kernel` em `run_experiment.py`.
* Os parâmetros do controlador são variáveis de ambiente (`DDOS_TH_PPS`,
  `DDOS_H_MIN`, `DDOS_ASYM` etc.); a lista completa está no início de
  `controller/ddos_controller.py`.

## Rodar manualmente (demonstração ao vivo)

```bash
# terminal 1: controlador
DDOS_MODE=hibrido DDOS_LOG=/tmp/ddos.jsonl ~/osken/bin/osken-manager controller/ddos_controller.py

# terminal 2: rede + CLI do Mininet
sudo python3 topology/topology.py
mininet> srv1 iperf3 -s &
mininet> h1 iperf3 -c 10.0.0.100 -t 60 -b 4M &
mininet> a1 hping3 --udp -s 4000 -k -p 9 -d 1000 -i u1000 10.0.0.100 &

# terminal 3: eventos do controlador (bloqueios aparecem como "block")
tail -f /tmp/ddos.jsonl | grep -v '"stats"'
```
