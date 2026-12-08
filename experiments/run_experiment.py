#!/usr/bin/env python3
"""
Executa UMA rodada do experimento: sobe o controlador, cria a rede no
Mininet, gera trafego legitimo, dispara o cenario e coleta as medicoes.

Uso (como root):
    sudo python3 experiments/run_experiment.py --mode hibrido \
        --scenario udp_flood --rep 1

Modos:     none | limiar | entropia | hibrido
Cenarios:  baseline | udp_flood | syn_spoof | flash_crowd

Linha do tempo padrao (s):  0 ..... 15 ===== ataque / pico ===== 45 ..... 60

Papeis dos hosts:
    h1  cliente legitimo medido: iperf3 TCP a 4 Mbit/s -> srv1 (vitima)
    h2  ping a cada 200 ms -> srv1 (latencia e perda)
    h3  trafego de fundo: iperf3 2 Mbit/s -> srv2
        no flash_crowd, tambem uma transferencia em massa -> srv1
    h4  sonda de novas conexoes TCP -> srv1 (2 por segundo)
    a1, a2  atacantes
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "topology"))

from mininet.clean import cleanup  # noqa: E402
from mininet.log import setLogLevel  # noqa: E402

from topology import (ATTACKERS, LEGIT, SERVERS, VICTIM, build_net,  # noqa: E402
                      disable_offload, port_map)

CONTROLLER_APP = os.path.join(ROOT, "controller", "ddos_controller.py")
PROBE = os.path.join(ROOT, "experiments", "probe.py")


def controller_cmd():
    """Usa CONTROLLER_CMD, se definido; senao procura osken-manager ou
    ryu-manager no PATH."""
    if os.environ.get("CONTROLLER_CMD"):
        return os.environ["CONTROLLER_CMD"].split()
    for exe in ("osken-manager", "ryu-manager"):
        path = shutil.which(exe)
        if path:
            return [path]
    sys.exit("osken-manager/ryu-manager nao encontrado. Defina CONTROLLER_CMD.")


class CpuSampler(threading.Thread):
    """Amostra o uso de CPU (%) de um processo a cada segundo via /proc."""

    def __init__(self, pid, path):
        super().__init__(daemon=True)
        self.pid, self.path, self.running = pid, path, True
        self.hz = os.sysconf(os.sysconf_names["SC_CLK_TCK"])

    def _ticks(self):
        with open("/proc/%d/stat" % self.pid) as f:
            parts = f.read().rsplit(")", 1)[1].split()
        return int(parts[11]) + int(parts[12])  # utime + stime

    def run(self):
        with open(self.path, "w") as out:
            out.write("t,cpu_percent\n")
            try:
                last_t, last = time.time(), self._ticks()
                while self.running:
                    time.sleep(1.0)
                    now, cur = time.time(), self._ticks()
                    pct = 100.0 * (cur - last) / self.hz / (now - last_t)
                    out.write("%.3f,%.1f\n" % (now, pct))
                    out.flush()
                    last_t, last = now, cur
            except (FileNotFoundError, ProcessLookupError):
                pass


def wait_switches(log_path, n, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with open(log_path) as f:
                ups = {json.loads(line)["dpid"] for line in f
                       if '"switch_up"' in line}
            if len(ups) >= n:
                return True
        except FileNotFoundError:
            pass
        time.sleep(0.5)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", default="hibrido",
                    choices=["none", "limiar", "entropia", "hibrido"])
    ap.add_argument("--scenario", default="udp_flood",
                    choices=["baseline", "udp_flood", "syn_spoof",
                             "flash_crowd"])
    ap.add_argument("--rep", type=int, default=1)
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--attack-start", type=int, default=15)
    ap.add_argument("--attack-len", type=int, default=30)
    ap.add_argument("--udp-pps", type=int, default=1000,
                    help="pacotes/s de cada atacante no UDP flood")
    ap.add_argument("--syn-pps", type=int, default=500,
                    help="pacotes/s de cada atacante no SYN flood forjado")
    ap.add_argument("--kernel", action="store_true",
                    help="usar o datapath de kernel do OVS (padrao: userspace)")
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "raw"))
    args = ap.parse_args()

    run_id = "%s__%s__r%d" % (args.scenario, args.mode, args.rep)
    out = os.path.join(args.out, run_id)
    os.makedirs(out, exist_ok=True)
    for f in os.listdir(out):
        os.remove(os.path.join(out, f))

    setLogLevel("warning")
    cleanup()

    # 1. Controlador
    env = dict(os.environ, DDOS_MODE=args.mode,
               DDOS_LOG=os.path.join(out, "controller_events.jsonl"),
               PYTHONWARNINGS="ignore")
    ctl_log = open(os.path.join(out, "controller.log"), "w")
    ctl = subprocess.Popen(controller_cmd() + ["--ofp-tcp-listen-port", "6653",
                                               CONTROLLER_APP],
                           env=env, stdout=ctl_log, stderr=subprocess.STDOUT)
    time.sleep(3)

    # 2. Rede
    net = build_net(userspace=not args.kernel)
    net.start()
    disable_offload(net)
    if not wait_switches(env["DDOS_LOG"], 3):
        print("ERRO: switches nao conectaram ao controlador")
    net.pingAll(timeout=1)
    time.sleep(2)

    h = {n: net.get(n) for n in list(LEGIT) + list(ATTACKERS) + list(SERVERS)}
    procs, attack = [], []

    def popen(host, cmd, fname=None):
        stdout = open(os.path.join(out, fname), "w") if fname \
            else subprocess.DEVNULL
        return host.popen(cmd, stdout=stdout, stderr=subprocess.DEVNULL,
                          shell=True)

    # 3. Servidores
    procs.append(popen(h["srv1"], "iperf3 -s -p 5201"))
    procs.append(popen(h["srv1"], "iperf3 -s -p 5202"))
    procs.append(popen(h["srv2"], "iperf3 -s -p 5202"))
    procs.append(popen(h["srv1"], "python3 %s server --port 5203" % PROBE))
    time.sleep(1.5)

    D = args.duration
    t0 = time.time()
    cpu = CpuSampler(ctl.pid, os.path.join(out, "controller_cpu.csv"))
    cpu.start()

    # 4. Trafego legitimo
    procs.append(popen(h["h1"], "iperf3 -c %s -p 5201 -t %d -b 4M -i 1 -J"
                       % (VICTIM, D), "iperf_h1.json"))
    procs.append(popen(h["h2"], "ping -D -i 0.2 -w %d %s" % (D, VICTIM),
                       "ping_h2.txt"))
    procs.append(popen(h["h3"], "iperf3 -c %s -p 5202 -t %d -b 2M"
                       % (SERVERS["srv2"], D)))
    procs.append(popen(h["h4"], "python3 %s client --host %s --port 5203 "
                       "--interval 0.5 --duration %d" % (PROBE, VICTIM, D),
                       "probe_h4.csv"))

    # 5. Ataque ou pico legitimo
    time.sleep(max(0, t0 + args.attack_start - time.time()))
    attack_start = time.time()
    L = args.attack_len
    if args.scenario == "udp_flood":
        # porta de origem fixa (-k): um unico fluxo volumoso por atacante
        gap = int(1e6 / args.udp_pps)
        for a in ATTACKERS:
            attack.append(popen(h[a], "hping3 --udp -s 4000 -k -p 9 -d 1000 "
                                "-i u%d %s" % (gap, VICTIM)))
    elif args.scenario == "syn_spoof":
        # IP de origem aleatorio: cada pacote e um fluxo novo
        gap = int(1e6 / args.syn_pps)
        for a in ATTACKERS:
            attack.append(popen(h[a], "hping3 -S -p 80 --rand-source -i u%d %s"
                                % (gap, VICTIM)))
    elif args.scenario == "flash_crowd":
        # pico legitimo: h3 inicia uma transferencia em massa para a vitima
        attack.append(popen(h["h3"], "iperf3 -c %s -p 5202 -t %d -i 1 -J"
                            % (VICTIM, L), "iperf_h3_flash.json"))
    time.sleep(max(0, attack_start + L - time.time()))
    for p in attack:
        if p.poll() is None:
            p.send_signal(signal.SIGINT)
    attack_end = time.time()

    # 6. Fim da rodada
    time.sleep(max(0, t0 + D + 3 - time.time()))
    cpu.running = False
    meta = {
        "run_id": run_id, "mode": args.mode, "scenario": args.scenario,
        "rep": args.rep, "t0": t0, "duration": D,
        "attack_start": attack_start, "attack_end": attack_end,
        "udp_pps": args.udp_pps, "syn_pps": args.syn_pps,
        "port_map": port_map(net), "legit": LEGIT, "attackers": ATTACKERS,
        "servers": SERVERS, "victim": VICTIM,
    }
    with open(os.path.join(out, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)

    for p in procs + attack:
        if p.poll() is None:
            p.kill()
    net.stop()
    ctl.send_signal(signal.SIGINT)
    try:
        ctl.wait(5)
    except subprocess.TimeoutExpired:
        ctl.kill()
    cleanup()
    print("ok", run_id)


if __name__ == "__main__":
    main()
