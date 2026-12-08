"""
Controlador SDN para deteccao e mitigacao automatica de DDoS.

Aplicacao para o framework Ryu (ou para o os-ken, o fork do Ryu mantido pela
OpenStack, que tem a mesma API). Funciona com os dois:

    osken-manager controller/ddos_controller.py      # os-ken
    ryu-manager   controller/ddos_controller.py      # Ryu

O que o controlador faz:

* Encaminhamento reativo: cada fluxo novo (5-tupla IP) gera um packet-in; o
  controlador aprende em que porta esta cada MAC e instala uma regra
  especifica para o fluxo (idle_timeout curto).
* Monitoramento: a cada janela (1 s) pede as estatisticas de porta de todos
  os switches e calcula, para cada porta de acesso, os pacotes/s recebidos
  (rx) e enviados (tx). Tambem conta os packet-in da janela por destino.
* Deteccao: conforme DDOS_MODE (none | limiar | entropia | hibrido), usando
  as classes de detectors.py.
* Mitigacao: instala na porta de acesso de origem uma regra de descarte de
  prioridade maxima. A porta e liberada quando o trafego que chega nela fica
  abaixo de DDOS_RELEASE_PPS por DDOS_RELEASE_WIN janelas seguidas.
* Registro: todos os eventos vao para um arquivo JSONL (DDOS_LOG), usado
  depois na analise dos experimentos.

Parametros (variaveis de ambiente, com o valor padrao):
    DDOS_MODE=hibrido       none | limiar | entropia | hibrido
    DDOS_LOG=ddos_events.jsonl
    DDOS_INTERVAL=1.0       janela de monitoramento (s)
    DDOS_TH_PPS=600         limiar de pacotes/s por porta
    DDOS_K=2                janelas consecutivas para confirmar o alarme
    DDOS_ASYM=0.2           razao tx/rx maxima para considerar a porta atacante
    DDOS_H_MIN=1.0          entropia minima (bits) dos destinos
    DDOS_MIN_PKTIN=100      packet-in minimos na janela para avaliar entropia
    DDOS_RELEASE_PPS=50     taxa abaixo da qual a porta bloqueada esta "calma"
    DDOS_RELEASE_WIN=5      janelas calmas seguidas para liberar a porta
    DDOS_IDLE=10            idle_timeout (s) das regras de encaminhamento
    DDOS_EDGE=2:1,3:1       switches de borda e respectivas portas de uplink
"""

import json
import os
import sys
import time
from collections import Counter, defaultdict

try:  # os-ken (fork mantido do Ryu)
    from os_ken.base import app_manager
    from os_ken.controller import ofp_event
    from os_ken.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                           MAIN_DISPATCHER, set_ev_cls)
    from os_ken.lib import hub
    from os_ken.lib.packet import ether_types, ethernet, ipv4, packet, tcp, udp
    from os_ken.ofproto import ofproto_v1_3
    BaseApp = app_manager.OSKenApp
except ImportError:  # Ryu original
    from ryu.base import app_manager
    from ryu.controller import ofp_event
    from ryu.controller.handler import (CONFIG_DISPATCHER, DEAD_DISPATCHER,
                                        MAIN_DISPATCHER, set_ev_cls)
    from ryu.lib import hub
    from ryu.lib.packet import ether_types, ethernet, ipv4, packet, tcp, udp
    from ryu.ofproto import ofproto_v1_3
    BaseApp = app_manager.RyuApp

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from detectors import (EntropyDetector, ThresholdDetector,  # noqa: E402
                       is_asymmetric, suspicious_ports)

PRIO_MISS = 0
PRIO_FWD = 10
PRIO_BLOCK = 1000


def _env(name, default, cast=float):
    return cast(os.environ.get(name, default))


def _parse_edge(spec):
    """'2:1,3:1' -> {2: {1}, 3: {1}} (dpid de borda -> portas de uplink)."""
    edge = {}
    for item in spec.split(","):
        dpid, port = item.split(":")
        edge.setdefault(int(dpid), set()).add(int(port))
    return edge


class DDoSController(BaseApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mode = os.environ.get("DDOS_MODE", "hibrido")
        self.interval = _env("DDOS_INTERVAL", 1.0)
        self.asym = _env("DDOS_ASYM", 0.2)
        self.release_pps = _env("DDOS_RELEASE_PPS", 50)
        self.release_win = _env("DDOS_RELEASE_WIN", 5, int)
        self.idle = _env("DDOS_IDLE", 10, int)
        self.edge = _parse_edge(os.environ.get("DDOS_EDGE", "2:1,3:1"))

        self.thr = ThresholdDetector(_env("DDOS_TH_PPS", 600),
                                     _env("DDOS_K", 2, int))
        self.ent = EntropyDetector(_env("DDOS_H_MIN", 1.0),
                                   _env("DDOS_MIN_PKTIN", 100, int),
                                   _env("DDOS_K", 2, int))

        self.datapaths = {}
        self.mac_to_port = defaultdict(dict)
        self.prev_ports = {}            # (dpid, porta) -> (t, rx, tx)
        self.rx_pps = {}                # (dpid, porta) -> pps
        self.tx_pps = {}
        self.blocked = {}               # (dpid, porta) -> instante do bloqueio
        self.calm = Counter()           # janelas calmas por porta bloqueada

        # contadores da janela atual
        self.win_pktin = 0
        self.win_flowmods = 0
        self.win_dst = Counter()
        self.win_port_dst = Counter()

        self.log_file = open(os.environ.get("DDOS_LOG", "ddos_events.jsonl"),
                             "w", buffering=1)
        self.log("start", mode=self.mode, th_pps=self.thr.threshold_pps,
                 h_min=self.ent.entropy_min, k=self.thr.consecutive,
                 asym=self.asym, interval=self.interval)
        self.monitor_thread = hub.spawn(self._monitor)

    # ------------------------------------------------------------ utilitarios
    def log(self, kind, **fields):
        fields["t"] = time.time()
        fields["type"] = kind
        self.log_file.write(json.dumps(fields) + "\n")

    def is_access_port(self, dpid, port):
        return dpid in self.edge and port not in self.edge[dpid] \
            and port < 0xff00  # ignora a porta LOCAL

    def add_flow(self, dp, priority, match, actions, idle=0, hard=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=priority,
                                      match=match, instructions=inst,
                                      idle_timeout=idle, hard_timeout=hard))
        self.win_flowmods += 1

    # ------------------------------------------------------- ciclo de switches
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_features(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        # regra table-miss: pacotes sem regra vao inteiros ao controlador
        self.add_flow(dp, PRIO_MISS, parser.OFPMatch(),
                      [parser.OFPActionOutput(ofp.OFPP_CONTROLLER,
                                              ofp.OFPCML_NO_BUFFER)])

    @set_ev_cls(ofp_event.EventOFPStateChange,
                [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def on_state(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER and dp.id not in self.datapaths:
            self.datapaths[dp.id] = dp
            self.log("switch_up", dpid=dp.id)
        elif ev.state == DEAD_DISPATCHER and dp.id in self.datapaths:
            del self.datapaths[dp.id]
            self.log("switch_down", dpid=dp.id)

    # ------------------------------------------------- encaminhamento reativo
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)
        if eth is None or eth.ethertype == ether_types.ETH_TYPE_LLDP:
            return
        self.win_pktin += 1

        self.mac_to_port[dp.id][eth.src] = in_port
        out_port = self.mac_to_port[dp.id].get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]

        ip = pkt.get_protocol(ipv4.ipv4)
        if ip is not None:
            if self.is_access_port(dp.id, in_port):
                self.win_dst[ip.dst] += 1
                self.win_port_dst[(dp.id, in_port, ip.dst)] += 1
            if out_port != ofp.OFPP_FLOOD:
                fields = dict(in_port=in_port,
                              eth_type=ether_types.ETH_TYPE_IP,
                              ipv4_src=ip.src, ipv4_dst=ip.dst,
                              ip_proto=ip.proto)
                l4 = pkt.get_protocol(tcp.tcp)
                if l4 is not None:
                    fields.update(tcp_src=l4.src_port, tcp_dst=l4.dst_port)
                else:
                    l4 = pkt.get_protocol(udp.udp)
                    if l4 is not None:
                        fields.update(udp_src=l4.src_port,
                                      udp_dst=l4.dst_port)
                self.add_flow(dp, PRIO_FWD, parser.OFPMatch(**fields),
                              actions, idle=self.idle)

        dp.send_msg(parser.OFPPacketOut(datapath=dp,
                                        buffer_id=ofp.OFP_NO_BUFFER,
                                        in_port=in_port, actions=actions,
                                        data=msg.data))

    # ------------------------------------------------------------ monitoramento
    def _monitor(self):
        while True:
            for dp in list(self.datapaths.values()):
                parser = dp.ofproto_parser
                dp.send_msg(parser.OFPPortStatsRequest(dp, 0,
                                                       dp.ofproto.OFPP_ANY))
            hub.sleep(self.interval)
            try:
                self._evaluate()
            except Exception as exc:  # nunca derrubar o laco de monitoramento
                self.log("error", where="evaluate", msg=repr(exc))

    @set_ev_cls(ofp_event.EventOFPPortStatsReply, MAIN_DISPATCHER)
    def on_port_stats(self, ev):
        dpid = ev.msg.datapath.id
        now = time.time()
        for st in ev.msg.body:
            key = (dpid, st.port_no)
            if not self.is_access_port(dpid, st.port_no):
                continue
            prev = self.prev_ports.get(key)
            self.prev_ports[key] = (now, st.rx_packets, st.tx_packets)
            if prev is None:
                continue
            dt = now - prev[0]
            if dt <= 0:
                continue
            self.rx_pps[key] = (st.rx_packets - prev[1]) / dt
            self.tx_pps[key] = (st.tx_packets - prev[2]) / dt

    # ------------------------------------------------------------- deteccao
    def _evaluate(self):
        rx = dict(self.rx_pps)
        tx = dict(self.tx_pps)
        dst_counts = self.win_dst
        port_dst = self.win_port_dst
        # entropia e calculada em todos os modos (para fins de analise)
        h, ent_alarm, victim = self.ent.update(dst_counts)
        candidates = self.thr.update(rx)

        self.log("stats",
                 pktin=self.win_pktin, pktin_edge=sum(dst_counts.values()),
                 flowmods=self.win_flowmods, entropy=h,
                 rx={"%d:%d" % k: round(v, 1) for k, v in rx.items()},
                 tx={"%d:%d" % k: round(v, 1) for k, v in tx.items()},
                 blocked=["%d:%d" % k for k in self.blocked])

        self.win_pktin = 0
        self.win_flowmods = 0
        self.win_dst = Counter()
        self.win_port_dst = Counter()

        to_block = {}
        if self.mode in ("limiar", "hibrido"):
            for key in candidates:
                if key in self.blocked:
                    continue
                if self.mode == "hibrido" and not is_asymmetric(
                        rx.get(key, 0), tx.get(key, 0), self.asym):
                    self.log("alarm_ignored", port="%d:%d" % key,
                             method="limiar", rx=rx.get(key), tx=tx.get(key),
                             reason="trafego bidirecional")
                    continue
                to_block[key] = dict(method="limiar", rx=rx.get(key),
                                     tx=tx.get(key))
        if self.mode in ("entropia", "hibrido") and ent_alarm:
            for key in suspicious_ports(port_dst, victim):
                if key not in self.blocked and key not in to_block:
                    to_block[key] = dict(method="entropia", entropy=h,
                                         victim=victim)

        for key, info in to_block.items():
            self._block(key, **info)
        self._maybe_release(rx)

    # ------------------------------------------------------------- mitigacao
    def _block(self, key, **info):
        dpid, port = key
        dp = self.datapaths.get(dpid)
        if dp is None:
            return
        parser = dp.ofproto_parser
        # lista de acoes vazia = descartar
        self.add_flow(dp, PRIO_BLOCK, parser.OFPMatch(in_port=port), [])
        self.blocked[key] = time.time()
        self.calm[key] = 0
        self.log("block", port="%d:%d" % key, **info)

    def _maybe_release(self, rx):
        for key in list(self.blocked):
            if rx.get(key, 0.0) < self.release_pps:
                self.calm[key] += 1
            else:
                self.calm[key] = 0
            if self.calm[key] >= self.release_win:
                self._unblock(key)

    def _unblock(self, key):
        dpid, port = key
        dp = self.datapaths.get(dpid)
        if dp is not None:
            ofp, parser = dp.ofproto, dp.ofproto_parser
            dp.send_msg(parser.OFPFlowMod(
                datapath=dp, command=ofp.OFPFC_DELETE_STRICT,
                priority=PRIO_BLOCK, match=parser.OFPMatch(in_port=port),
                out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY))
        since = self.blocked.pop(key)
        self.calm.pop(key, None)
        self.thr.forget(key)
        self.log("unblock", port="%d:%d" % key,
                 blocked_for=round(time.time() - since, 2))
