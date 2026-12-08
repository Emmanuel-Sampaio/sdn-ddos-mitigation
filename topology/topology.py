r"""
Topologia do experimento (Mininet).

                       +---------- s1 (nucleo, dpid 1) ----------+
                       |            |            |               |
                     srv1         srv2          s2 (borda)      s3 (borda)
                 10.0.0.100    10.0.0.101     / |  \          / |  \
                   (vitima)                 h1  h2  a1      h3  h4  a2

* h1..h4: clientes legitimos (10.0.0.1-4)
* a1, a2: atacantes (10.0.0.11-12)
* Enlaces de host: 10 Mbit/s; enlaces entre switches: 100 Mbit/s.
* Nos switches de borda a porta 1 e sempre o enlace com o nucleo.

Uso isolado (abre a CLI do Mininet, com o controlador ja rodando):
    sudo python3 topology/topology.py
"""

from functools import partial

from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel
from mininet.net import Mininet
from mininet.node import OVSSwitch, RemoteController
from mininet.topo import Topo

HOST_BW = 10
CORE_BW = 100

LEGIT = {"h1": "10.0.0.1", "h2": "10.0.0.2", "h3": "10.0.0.3", "h4": "10.0.0.4"}
ATTACKERS = {"a1": "10.0.0.11", "a2": "10.0.0.12"}
SERVERS = {"srv1": "10.0.0.100", "srv2": "10.0.0.101"}
VICTIM = SERVERS["srv1"]


class DDoSTopo(Topo):
    def build(self):
        s1 = self.addSwitch("s1", dpid="0000000000000001")
        s2 = self.addSwitch("s2", dpid="0000000000000002")
        s3 = self.addSwitch("s3", dpid="0000000000000003")

        # Enlaces de borda primeiro, garantindo porta 1 = uplink
        self.addLink(s2, s1, port1=1, bw=CORE_BW)
        self.addLink(s3, s1, port1=1, bw=CORE_BW)

        def host(name, ip, idx):
            return self.addHost(name, ip=ip + "/24",
                                mac="00:00:00:00:00:%02x" % idx)

        for i, (name, ip) in enumerate(SERVERS.items()):
            self.addLink(host(name, ip, 0x60 + i), s1, bw=HOST_BW)

        layout = {s2: ["h1", "h2", "a1"], s3: ["h3", "h4", "a2"]}
        allh = {**LEGIT, **ATTACKERS}
        for sw, names in layout.items():
            for name in names:
                idx = int(allh[name].split(".")[-1])
                self.addLink(host(name, allh[name], idx), sw, bw=HOST_BW)


def build_net(controller_port=6653, userspace=True):
    """Cria a rede. userspace=True usa o datapath em espaco de usuario do
    Open vSwitch (necessario em ambientes sem o modulo de kernel do OVS,
    como containers e algumas VMs)."""
    switch = partial(OVSSwitch, protocols="OpenFlow13",
                     datapath="user" if userspace else "kernel")
    ctrl = partial(RemoteController, ip="127.0.0.1", port=controller_port)
    return Mininet(topo=DDoSTopo(), switch=switch, controller=ctrl,
                   link=TCLink, autoSetMacs=False, build=True)


def disable_offload(net):
    """Desativa o offload de checksum nas interfaces. Necessario com o
    datapath em espaco de usuario do OVS: sem isso, pacotes TCP chegam com
    checksum invalido e as conexoes nao se estabelecem."""
    for node in net.hosts + net.switches:
        for intf in node.intfList():
            if intf.name != "lo":
                node.cmd("ethtool -K %s tx off rx off >/dev/null 2>&1" % intf.name)


def port_map(net):
    """Mapeia (dpid, porta) -> nome do host conectado nas bordas."""
    mapping = {}
    for sw in net.switches:
        dpid = int(sw.dpid, 16)
        for intf in sw.intfList():
            if intf.link is None:
                continue
            other = intf.link.intf1 if intf.link.intf2 == intf else intf.link.intf2
            if other.node in net.hosts:
                mapping["%d:%d" % (dpid, sw.ports[intf])] = other.node.name
    return mapping


if __name__ == "__main__":
    import sys
    setLogLevel("info")
    net = build_net(userspace="--kernel" not in sys.argv)
    net.start()
    disable_offload(net)
    CLI(net)
    net.stop()
