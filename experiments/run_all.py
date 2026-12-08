#!/usr/bin/env python3
"""Executa a matriz completa de experimentos (cenario x modo x repeticoes).

    sudo python3 experiments/run_all.py --reps 3

Cada rodada e um processo separado (run_experiment.py), o que garante que
um Mininet travado nao contamine as rodadas seguintes.
"""
import argparse
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# (cenario, modos avaliados)
MODES = ["none", "limiar", "entropia", "hibrido"]
MATRIX = [
    ("baseline", MODES),      # sem ataque: verifica falsos positivos
    ("udp_flood", MODES),     # ataque volumetrico (plano de dados)
    ("syn_spoof", MODES),     # SYN flood forjado (plano de controle)
    ("flash_crowd", MODES),   # pico legitimo: nao deve ser bloqueado
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--duration", type=int, default=60)
    ap.add_argument("--out", default=os.path.join(ROOT, "results", "raw"))
    args = ap.parse_args()

    runs = [(sc, mode, r) for sc, modes in MATRIX for mode in modes
            for r in range(1, args.reps + 1)]
    print("Total de rodadas: %d (estimativa ~%d min)"
          % (len(runs), len(runs) * (args.duration + 12) // 60))

    for i, (sc, mode, r) in enumerate(runs, 1):
        print("[%d/%d] %s / %s / rep %d" % (i, len(runs), sc, mode, r))
        cmd = [sys.executable, os.path.join(ROOT, "experiments",
                                            "run_experiment.py"),
               "--scenario", sc, "--mode", mode, "--rep", str(r),
               "--duration", str(args.duration), "--out", args.out]
        t = time.time()
        rc = subprocess.call(cmd)
        print("    rc=%d  %.0fs" % (rc, time.time() - t))
        subprocess.call(["mn", "-c"], stdout=subprocess.DEVNULL,
                        stderr=subprocess.DEVNULL)
        time.sleep(1)
    print("Concluido. Dados em", args.out)


if __name__ == "__main__":
    main()
