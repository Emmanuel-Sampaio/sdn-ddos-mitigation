#!/usr/bin/env python3
"""
Analise dos experimentos: le results/raw/<rodada>/, calcula as metricas de
cada rodada, agrega por (cenario, modo) e gera figuras e tabelas.

    python3 experiments/analyze.py            # usa results/raw
    python3 experiments/analyze.py --raw DIR --out DIR

Saidas:
    results/metrics.csv           uma linha por rodada
    results/summary.csv           media e desvio padrao por cenario x modo
    results/figures/*.pdf|png     figuras usadas no relatorio
    results/tables/*.tex          tabelas LaTeX usadas no relatorio
"""
import argparse
import glob
import json
import os
import re
import statistics as st

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

MODES = ["none", "limiar", "entropia", "hibrido"]
MODE_LABEL = {"none": "Sem mitigação", "limiar": "Limiar",
              "entropia": "Entropia", "hibrido": "Híbrido"}
# paleta categorica de referencia (ordem fixa); cinza neutro = sem mitigacao
MODE_COLOR = {"none": "#8c8c8c", "limiar": "#257de0",
              "entropia": "#f47230", "hibrido": "#00b894"}
SCEN_LABEL = {"baseline": "Sem ataque", "udp_flood": "UDP flood",
              "syn_spoof": "SYN flood forjado",
              "flash_crowd": "Pico legítimo"}
SCENARIOS = ["baseline", "udp_flood", "syn_spoof", "flash_crowd"]


# --------------------------------------------------------------- leitura
def load_events(path):
    ev = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                ev.append(json.loads(line))
    return ev


def iperf_series(path, t0, duration):
    """Serie por segundo (t relativo a t0, Mbit/s). Segundos sem dados
    depois do inicio contam como 0 (cliente travou ou conexao caiu).
    Retorna None se o arquivo nao existir/estiver vazio."""
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        return None
    try:
        d = json.load(open(path))
    except json.JSONDecodeError:
        return None
    try:
        start = d["start"]["timestamp"]["timesecs"]
    except KeyError:
        return None
    s = {}
    for it in d.get("intervals", []):
        end = start + it["sum"]["end"] - t0
        s[int(round(end))] = it["sum"]["bits_per_second"] / 1e6
    return s


def ping_series(path, t0):
    """Lista (t_envio_rel, rtt_ms ou None) a partir de `ping -D -i 0.2`."""
    sent_interval = 0.2
    replies = {}
    first = None
    for line in open(path):
        m = re.match(r"\[(\d+\.\d+)\].*icmp_seq=(\d+).*time=([\d.]+) ms", line)
        if m:
            ts, seq, rtt = float(m.group(1)), int(m.group(2)), float(m.group(3))
            replies[seq] = (ts, rtt)
            if first is None:
                first = ts - rtt / 1000 - (seq - 1) * sent_interval
    if first is None:
        return []
    last_seq = int((t0 + 60 - first) / sent_interval) + 1
    out = []
    for seq in range(1, last_seq + 1):
        t_send = first + (seq - 1) * sent_interval - t0
        rtt = replies.get(seq, (None, None))[1]
        out.append((t_send, rtt))
    return out


def probe_series(path, t0):
    df = pd.read_csv(path)
    df["t"] = df["t"] - t0
    return df


# --------------------------------------------------------- metricas por rodada
def mean_in(series, lo, hi):
    vals = [v for t, v in series.items() if lo < t <= hi]
    return float(np.mean(vals)) if vals else np.nan


def analyze_run(d):
    meta = json.load(open(os.path.join(d, "meta.json")))
    t0, D = meta["t0"], meta["duration"]
    a_s, a_e = meta["attack_start"] - t0, meta["attack_end"] - t0
    pmap = meta["port_map"]
    attackers = set(meta["attackers"])
    ev = load_events(os.path.join(d, "controller_events.jsonl"))
    r = dict(run=meta["run_id"], scenario=meta["scenario"], mode=meta["mode"],
             rep=meta["rep"])

    # vazao do cliente legitimo h1 (iperf3 TCP a 4 Mbit/s)
    s = iperf_series(os.path.join(d, "iperf_h1.json"), t0, D)
    if s is None:
        r.update(thr_before=np.nan, thr_during=np.nan, thr_after=np.nan,
                 iperf_ok=0)
    else:
        full = {t: s.get(t, 0.0) for t in range(1, D + 1)}
        r.update(thr_before=mean_in(full, 5, a_s),
                 thr_during=mean_in(full, a_s, a_e),
                 thr_after=mean_in(full, a_e + 3, D - 1), iperf_ok=1)

    # ping h2 -> vitima
    pings = ping_series(os.path.join(d, "ping_h2.txt"), t0)
    dur = [(t, rtt) for t, rtt in pings if a_s < t <= a_e]
    if dur:
        lost = sum(1 for _, rtt in dur if rtt is None)
        rtts = [rtt for _, rtt in dur if rtt is not None]
        r.update(ping_loss=100.0 * lost / len(dur),
                 ping_rtt=float(np.median(rtts)) if rtts else np.nan)
    else:
        r.update(ping_loss=np.nan, ping_rtt=np.nan)

    # sonda de novas conexoes (h4)
    pr = probe_series(os.path.join(d, "probe_h4.csv"), t0)
    w = pr[(pr.t > a_s) & (pr.t <= a_e)]
    r.update(probe_ok=100.0 * w.ok.mean() if len(w) else np.nan,
             probe_ms=float(w[w.ok == 1].connect_ms.median())
             if (w.ok == 1).any() else np.nan)

    # controlador: bloqueios, deteccao e carga
    blocks = [e for e in ev if e["type"] == "block"]
    unblocks = [e for e in ev if e["type"] == "unblock"]
    attack_blocks = [e for e in blocks if pmap.get(e["port"]) in attackers
                     and e["t"] - t0 >= a_s - 1]
    legit_blocks = [e for e in blocks if pmap.get(e["port"]) not in attackers]
    first = {}
    for e in attack_blocks:
        first.setdefault(pmap[e["port"]], e["t"] - t0 - a_s)
    has_attack = meta["scenario"] in ("udp_flood", "syn_spoof")
    r["detected"] = int(len(first) == len(attackers)) if has_attack else np.nan
    r["t_detect"] = min(first.values()) if first else np.nan
    r["t_all"] = max(first.values()) if len(first) == len(attackers) else np.nan
    r["detect_method"] = ",".join(sorted({e["method"] for e in attack_blocks}))
    r["fp_blocks"] = len(legit_blocks)
    # tempo total (s) em que portas legitimas ficaram bloqueadas
    fp_time = 0.0
    for b in legit_blocks:
        u = [x for x in unblocks if x["port"] == b["port"] and x["t"] > b["t"]]
        end = min(x["t"] for x in u) if u else t0 + D
        fp_time += end - b["t"]
    r["fp_seconds"] = fp_time
    r["fp_hosts"] = ",".join(sorted({pmap.get(b["port"], b["port"])
                                     for b in legit_blocks}))

    stats = [e for e in ev if e["type"] == "stats"
             and a_s < e["t"] - t0 <= a_e]
    r["pktin_rate"] = float(np.mean([e["pktin"] for e in stats])) \
        if stats else np.nan
    cpu = pd.read_csv(os.path.join(d, "controller_cpu.csv"))
    cpu["t"] -= t0
    cw = cpu[(cpu.t > a_s) & (cpu.t <= a_e)]
    r["cpu"] = float(cw.cpu_percent.mean()) if len(cw) else np.nan

    # flash crowd: vazao obtida pelo host legitimo em pico (h3)
    f = iperf_series(os.path.join(d, "iperf_h3_flash.json"), t0, D)
    if f is not None:
        fw = {t: f.get(t, 0.0) for t in range(int(a_s) + 1, int(a_e) + 1)}
        r["h3_flash_thr"] = float(np.mean(list(fw.values())))
    else:
        r["h3_flash_thr"] = np.nan
    return r


# ------------------------------------------------------------ series temporais
def timeseries(d):
    """Series por segundo de uma rodada, para as figuras."""
    meta = json.load(open(os.path.join(d, "meta.json")))
    t0, D = meta["t0"], meta["duration"]
    out = {"meta": meta, "a_s": meta["attack_start"] - t0,
           "a_e": meta["attack_end"] - t0}
    s = iperf_series(os.path.join(d, "iperf_h1.json"), t0, D)
    out["thr"] = None if s is None else \
        pd.Series({t: s.get(t, 0.0) for t in range(1, D + 1)})
    f = iperf_series(os.path.join(d, "iperf_h3_flash.json"), t0, D)
    out["h3"] = None if f is None else pd.Series(f)
    ev = [e for e in load_events(os.path.join(d, "controller_events.jsonl"))
          if e["type"] == "stats"]
    inv = {v: k for k, v in meta["port_map"].items()}
    rows = []
    for e in ev:
        t = e["t"] - t0
        if t < 0 or t > D + 1:
            continue
        row = {"t": round(t), "pktin": e["pktin"],
               "pktin_edge": e["pktin_edge"], "entropy": e["entropy"]}
        for host in ("a1", "h3", "h1"):
            port = inv.get(host)
            row["rx_" + host] = e["rx"].get(port, 0.0)
            row["tx_" + host] = e["tx"].get(port, 0.0)
        rows.append(row)
    out["ctl"] = pd.DataFrame(rows).groupby("t").mean()
    cpu = pd.read_csv(os.path.join(d, "controller_cpu.csv"))
    cpu["t"] = (cpu["t"] - t0).round()
    out["cpu"] = cpu.groupby("t").cpu_percent.mean()
    pr = probe_series(os.path.join(d, "probe_h4.csv"), t0)
    pr["t"] = pr["t"].round()
    out["probe"] = pr
    return out


def mean_series(series_list):
    series_list = [s for s in series_list if s is not None]
    if not series_list:
        return None
    return pd.concat(series_list, axis=1).mean(axis=1).sort_index()


# ------------------------------------------------------------------- figuras
def style():
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 9,
        "axes.spines.top": False, "axes.spines.right": False,
        "axes.edgecolor": "#666666", "axes.labelcolor": "#191919",
        "xtick.color": "#666666", "ytick.color": "#666666",
        "axes.grid": True, "grid.color": "#e6e6e6", "grid.linewidth": 0.6,
        "legend.frameon": False, "lines.linewidth": 1.6,
        "savefig.bbox": "tight", "savefig.dpi": 200,
    })


def shade(ax, a_s, a_e, label=True):
    if a_s is None or a_e is None:
        return
    ax.axvspan(a_s, a_e, color="#ec4647", alpha=0.07, lw=0)
    if label:
        ax.text((a_s + a_e) / 2, 0.98, "ataque", transform=ax.get_xaxis_transform(),
                ha="center", va="top", fontsize=8, color="#666666")


def save(fig, figdir, name):
    fig.savefig(os.path.join(figdir, name + ".pdf"))
    fig.savefig(os.path.join(figdir, name + ".png"))
    plt.close(fig)


def fig_throughput(ts, figdir, scenario, name, title):
    fig, ax = plt.subplots(figsize=(6.4, 2.8))
    a_s = a_e = None
    for mode in MODES:
        runs = ts.get((scenario, mode), [])
        m = mean_series([r["thr"] for r in runs])
        if m is None:
            continue
        a_s = np.mean([r["a_s"] for r in runs])
        a_e = np.mean([r["a_e"] for r in runs])
        ax.plot(m.index, m.values, color=MODE_COLOR[mode],
                label=MODE_LABEL[mode])
    shade(ax, a_s, a_e)
    ax.set_xlabel("Tempo (s)")
    ax.set_ylabel("Vazão de h1 (Mbit/s)")
    ax.set_title(title, fontsize=9, loc="left")
    ax.set_xlim(0, 60)
    ax.set_ylim(bottom=0)
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    save(fig, figdir, name)


def fig_syn_control_plane(ts, figdir):
    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.6), sharex=True)
    a_s = a_e = None
    for mode in MODES:
        runs = ts.get(("syn_spoof", mode), [])
        if not runs:
            continue
        a_s = np.mean([r["a_s"] for r in runs])
        a_e = np.mean([r["a_e"] for r in runs])
        pk = mean_series([r["ctl"]["pktin"] for r in runs])
        cpu = mean_series([r["cpu"] for r in runs])
        axes[0].plot(pk.index, pk.values, color=MODE_COLOR[mode],
                     label=MODE_LABEL[mode])
        axes[1].plot(cpu.index, cpu.values, color=MODE_COLOR[mode],
                     label=MODE_LABEL[mode])
    for ax in axes:
        shade(ax, a_s, a_e)
        ax.set_xlabel("Tempo (s)")
        ax.set_xlim(0, 60)
        ax.set_ylim(bottom=0)
    axes[0].set_ylabel("Packet-in por segundo")
    axes[1].set_ylabel("CPU do controlador (%)")
    axes[0].set_title("(a) Mensagens packet-in", fontsize=9, loc="left")
    axes[1].set_title("(b) Uso de CPU do controlador", fontsize=9, loc="left")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, ncol=4, loc="lower center",
               bbox_to_anchor=(0.5, -0.08))
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    save(fig, figdir, "fig_syn_plano_controle")


def fig_new_flows(ts, figdir, n_min):
    """Packet-in recebidos nas portas de acesso por janela (fluxos novos),
    por cenario, sem mitigacao. O detector por entropia so avalia janelas
    com pelo menos n_min packet-in."""
    fig, ax = plt.subplots(figsize=(6.4, 2.6))
    order = [("baseline", "#8c8c8c"), ("udp_flood", "#257de0"),
             ("flash_crowd", "#00b894"), ("syn_spoof", "#f47230")]
    a_s = a_e = None
    for scen, color in order:
        runs = ts.get((scen, "none"), [])
        if not runs:
            continue
        a_s = np.mean([r["a_s"] for r in runs])
        a_e = np.mean([r["a_e"] for r in runs])
        m = mean_series([r["ctl"]["pktin_edge"] for r in runs])
        m = m[(m.index >= 1) & (m.index <= 60)]
        ax.plot(m.index, m.values, color=color, label=SCEN_LABEL[scen])
    ax.set_yscale("symlog", linthresh=1)
    ax.axhline(n_min, color="#191919", lw=1, ls="--")
    ax.text(1, n_min * 1.25, "$N_{min}$ = %d" % n_min, fontsize=8,
            color="#191919", va="bottom")
    shade(ax, a_s, a_e)
    ax.set_xlim(0, 60)
    ax.set_ylim(0, 5000)
    ax.set_xlabel("Tempo (s)")
    ax.set_ylabel("Fluxos novos por janela")
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    save(fig, figdir, "fig_fluxos_novos")


def fig_port_rates(ts, figdir, th):
    """Taxa recebida na porta do atacante (UDP flood) e do host legitimo em
    pico (flash crowd), com o limiar; e a razao tx/rx correspondente."""
    fig, axes = plt.subplots(1, 2, figsize=(6.6, 2.6), sharex=True)
    cases = [("udp_flood", "a1", "#ec4647", "a1 (UDP flood)"),
             ("flash_crowd", "h3", "#257de0", "h3 (pico legítimo)")]
    a_s = a_e = None
    for scen, host, color, label in cases:
        runs = ts.get((scen, "none"), [])
        if not runs:
            continue
        a_s = np.mean([r["a_s"] for r in runs])
        a_e = np.mean([r["a_e"] for r in runs])
        rx = mean_series([r["ctl"]["rx_" + host] for r in runs])
        tx = mean_series([r["ctl"]["tx_" + host] for r in runs])
        axes[0].plot(rx.index, rx.values, color=color, label=label)
        ratio = (tx / rx.where(rx > 50)).clip(upper=1.0)
        axes[1].plot(ratio.index, ratio.values, color=color, label=label)
    axes[0].axhline(th, color="#191919", lw=1, ls="--")
    axes[0].text(1, th + 15, "limiar = %d pps" % th, fontsize=8, va="bottom")
    axes[1].axhline(0.2, color="#191919", lw=1, ls="--")
    axes[1].text(1, 0.22, "tx/rx = 0,2", fontsize=8, va="bottom")
    for ax in axes:
        shade(ax, a_s, a_e)
        ax.set_xlim(0, 60)
        ax.set_ylim(bottom=0)
        ax.set_xlabel("Tempo (s)")
    axes[0].set_ylabel("Pacotes/s recebidos na porta")
    axes[1].set_ylabel("Razão tx/rx da porta")
    axes[0].set_title("(a) Taxa na porta de acesso", fontsize=9, loc="left")
    axes[1].set_title("(b) Assimetria do tráfego", fontsize=9, loc="left")
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, ncol=2, loc="lower center",
               bbox_to_anchor=(0.5, -0.08))
    fig.tight_layout(rect=(0, 0.06, 1, 1))
    save(fig, figdir, "fig_taxa_assimetria")


def fig_flash(ts, figdir):
    fig, ax = plt.subplots(figsize=(6.4, 2.6))
    a_s = a_e = None
    for mode in MODES:
        runs = ts.get(("flash_crowd", mode), [])
        m = mean_series([r["h3"] for r in runs])
        if m is None:
            continue
        a_s = np.mean([r["a_s"] for r in runs])
        a_e = np.mean([r["a_e"] for r in runs])
        idx = range(int(a_s) + 1, int(a_e) + 1)
        m = m.reindex(idx).fillna(0.0)
        ax.plot(m.index, m.values, color=MODE_COLOR[mode],
                label=MODE_LABEL[mode])
    if a_s is None:
        plt.close(fig)
        return
    shade(ax, a_s, a_e, label=False)
    ax.set_xlim(a_s - 2, a_e + 2)
    ax.set_ylim(bottom=0)
    ax.set_xlabel("Tempo (s)")
    ax.set_ylabel("Vazão de h3 (Mbit/s)")
    ax.legend(ncol=4, loc="upper center", bbox_to_anchor=(0.5, -0.22))
    save(fig, figdir, "fig_pico_legitimo")


def fig_detection(summary, figdir):
    fig, ax = plt.subplots(figsize=(5.2, 2.5))
    scen = ["udp_flood", "syn_spoof"]
    modes = ["limiar", "entropia", "hibrido"]
    w = 0.26
    for i, mode in enumerate(modes):
        xs, ys, es = [], [], []
        for j, sc in enumerate(scen):
            row = summary[(summary.scenario == sc) & (summary["mode"] == mode)]
            x = j + (i - 1) * w
            if row.empty or row.iloc[0]["detected_mean"] == 0:
                ax.text(x, 0.15, "não\ndetectou", ha="center", va="bottom",
                        fontsize=7, color="#666666")
                continue
            xs.append(x)
            ys.append(row.iloc[0]["t_detect_mean"])
            es.append(row.iloc[0]["t_detect_std"])
        ax.bar(xs, ys, width=w - 0.04, color=MODE_COLOR[mode],
               label=MODE_LABEL[mode], yerr=es, capsize=2,
               error_kw=dict(lw=0.8, ecolor="#191919"))
        for x, y in zip(xs, ys):
            ax.text(x, y + 0.25, "%.1f s" % y, ha="center", fontsize=7)
    ax.set_xticks(range(len(scen)))
    ax.set_xticklabels([SCEN_LABEL[s] for s in scen])
    ax.set_ylabel("Tempo até o bloqueio (s)")
    ax.set_ylim(0, max(5, ax.get_ylim()[1] + 0.5))
    ax.grid(axis="x", visible=False)
    ax.legend(ncol=3, loc="upper center", bbox_to_anchor=(0.5, -0.15))
    save(fig, figdir, "fig_tempo_deteccao")


# -------------------------------------------------------------------- tabelas
def fmt(m, s, nd=1, pct=False):
    if pd.isna(m):
        return "--"
    suf = "\\%" if pct else ""
    def num(x):  # virgula decimal (padrao brasileiro)
        return ("%." + str(nd) + "f") % x
    if pd.isna(s) or s == 0:
        out = num(m) + suf
    else:
        out = num(m) + " $\\pm$ " + num(s) + suf
    return out.replace(".", "{,}")


def write_tables(summary, tabdir):
    def row_of(sc, mode):
        r = summary[(summary.scenario == sc) & (summary["mode"] == mode)]
        return None if r.empty else r.iloc[0]

    # Tabela 1: efeito sobre o trafego legitimo
    lines = []
    for sc in SCENARIOS:
        first = True
        for mode in MODES:
            r = row_of(sc, mode)
            if r is None:
                continue
            lines.append(" & ".join([
                ("\\multirow{4}{*}{%s}" % SCEN_LABEL[sc]) if first else "",
                MODE_LABEL[mode],
                fmt(r.thr_during_mean, r.thr_during_std, 2),
                fmt(r.ping_loss_mean, r.ping_loss_std, 1),
                fmt(r.ping_rtt_mean, r.ping_rtt_std, 1),
                fmt(r.probe_ok_mean, r.probe_ok_std, 0),
                fmt(r.probe_ms_mean, r.probe_ms_std, 1),
            ]) + " \\\\")
            first = False
        lines.append("\\midrule")
    lines = lines[:-1]
    with open(os.path.join(tabdir, "tab_trafego.tex"), "w") as f:
        f.write("\n".join(lines) + "\n")

    # Tabela 2: deteccao, falsos positivos e custo
    lines = []
    for sc in SCENARIOS:
        first = True
        for mode in MODES:
            r = row_of(sc, mode)
            if r is None:
                continue
            det = "--" if pd.isna(r.detected_mean) else \
                "%d/%d" % (round(r.detected_mean * r.n), r.n)
            lines.append(" & ".join([
                ("\\multirow{4}{*}{%s}" % SCEN_LABEL[sc]) if first else "",
                MODE_LABEL[mode], det,
                fmt(r.t_detect_mean, r.t_detect_std, 2),
                fmt(r.fp_blocks_mean, r.fp_blocks_std, 1),
                fmt(r.fp_seconds_mean, r.fp_seconds_std, 1),
                fmt(r.pktin_rate_mean, r.pktin_rate_std, 0),
                fmt(r.cpu_mean, r.cpu_std, 0),
            ]) + " \\\\")
            first = False
        lines.append("\\midrule")
    lines = lines[:-1]
    with open(os.path.join(tabdir, "tab_deteccao.tex"), "w") as f:
        f.write("\n".join(lines) + "\n")


# ----------------------------------------------------------------------- main
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default=os.path.join(ROOT, "results", "raw"))
    ap.add_argument("--out", default=os.path.join(ROOT, "results"))
    ap.add_argument("--th-pps", type=float, default=600)
    ap.add_argument("--n-min", type=int, default=100)
    args = ap.parse_args()
    figdir = os.path.join(args.out, "figures")
    tabdir = os.path.join(args.out, "tables")
    os.makedirs(figdir, exist_ok=True)
    os.makedirs(tabdir, exist_ok=True)

    dirs = sorted(d for d in glob.glob(os.path.join(args.raw, "*"))
                  if os.path.exists(os.path.join(d, "meta.json")))
    rows, ts = [], {}
    for d in dirs:
        r = analyze_run(d)
        rows.append(r)
        ts.setdefault((r["scenario"], r["mode"]), []).append(timeseries(d))
    df = pd.DataFrame(rows)
    df.to_csv(os.path.join(args.out, "metrics.csv"), index=False)

    num = ["thr_before", "thr_during", "thr_after", "ping_loss", "ping_rtt",
           "probe_ok", "probe_ms", "detected", "t_detect", "t_all",
           "fp_blocks", "fp_seconds", "pktin_rate", "cpu", "h3_flash_thr",
           "iperf_ok"]
    g = df.groupby(["scenario", "mode"])
    summary = g[num].agg(["mean", "std"])
    summary.columns = ["%s_%s" % c for c in summary.columns]
    summary["n"] = g.size()
    summary = summary.reset_index()
    summary.to_csv(os.path.join(args.out, "summary.csv"), index=False)

    style()
    fig_throughput(ts, figdir, "udp_flood", "fig_udp_vazao",
                   "Vazão do cliente legítimo h1 durante o UDP flood")
    fig_throughput(ts, figdir, "syn_spoof", "fig_syn_vazao",
                   "Vazão do cliente legítimo h1 durante o SYN flood forjado")
    fig_syn_control_plane(ts, figdir)
    fig_new_flows(ts, figdir, args.n_min)
    fig_port_rates(ts, figdir, int(args.th_pps))
    fig_flash(ts, figdir)
    fig_detection(summary, figdir)
    write_tables(summary, tabdir)

    pd.set_option("display.width", 220)
    cols = ["scenario", "mode", "n", "detected_mean", "t_detect_mean",
            "t_detect_std", "fp_blocks_mean", "fp_seconds_mean",
            "thr_before_mean", "thr_during_mean", "thr_after_mean",
            "ping_loss_mean", "ping_rtt_mean", "probe_ok_mean",
            "probe_ms_mean", "pktin_rate_mean", "cpu_mean",
            "h3_flash_thr_mean", "iperf_ok_mean"]
    print(summary[cols].round(2).to_string(index=False))


if __name__ == "__main__":
    main()
