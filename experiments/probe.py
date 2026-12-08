#!/usr/bin/env python3
"""
Sonda de novas conexoes TCP.

Mede a disponibilidade do servico para clientes NOVOS: a cada intervalo o
cliente abre uma conexao TCP nova (porta de origem nova = fluxo novo = um
packet-in no controlador) e registra quanto tempo o handshake levou. Assim a
sonda capta tanto o congestionamento do enlace (UDP flood) quanto a
sobrecarga do plano de controle (SYN flood com origem forjada).

    servidor:  python3 probe.py server --port 5203
    cliente:   python3 probe.py client --host 10.0.0.100 --port 5203 \
                   --interval 0.5 --duration 60 > probe.csv

Saida do cliente (CSV): t,ok,connect_ms
"""
import argparse
import socket
import sys
import time


def server(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(128)
    while True:
        conn, _ = s.accept()
        conn.close()


def client(host, port, interval, duration, timeout):
    print("t,ok,connect_ms", flush=True)
    end = time.time() + duration
    while time.time() < end:
        t = time.time()
        ok, ms = 0, ""
        try:
            with socket.create_connection((host, port), timeout=timeout):
                ok, ms = 1, "%.2f" % ((time.time() - t) * 1000)
        except OSError:
            pass
        print("%.3f,%d,%s" % (t, ok, ms), flush=True)
        time.sleep(max(0.0, t + interval - time.time()))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("role", choices=["server", "client"])
    ap.add_argument("--host", default="10.0.0.100")
    ap.add_argument("--port", type=int, default=5203)
    ap.add_argument("--interval", type=float, default=0.5)
    ap.add_argument("--duration", type=float, default=60)
    ap.add_argument("--timeout", type=float, default=2.0)
    a = ap.parse_args()
    if a.role == "server":
        server(a.port)
    else:
        client(a.host, a.port, a.interval, a.duration, a.timeout)
    sys.exit(0)
