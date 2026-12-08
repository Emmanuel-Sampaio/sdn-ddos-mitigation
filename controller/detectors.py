"""
Logica de deteccao de ataques DDoS usada pelo controlador SDN.

Este modulo e independente do Ryu/os-ken: contem apenas a matematica da
deteccao, o que permite testa-la isoladamente (ver tests/test_detectors.py).

Tres metodos sao oferecidos:

1. Limiar (ThresholdDetector)
   Observa a taxa de pacotes por segundo (pps) RECEBIDOS em cada porta de
   acesso dos switches de borda, obtida das estatisticas de porta do OpenFlow
   (OFPPortStats). Uma porta e marcada como origem de ataque quando excede o
   limiar por K janelas consecutivas. E simples e rapido, mas nao distingue
   um ataque de um pico legitimo de trafego.

2. Entropia (EntropyDetector)
   Calcula a entropia de Shannon da distribuicao de IPs de destino dos NOVOS
   fluxos (mensagens packet-in) em cada janela. Em um ataque com IPs de origem
   forjados, cada pacote abre um fluxo novo e todos apontam para a mesma
   vitima: o numero de packet-in dispara e a entropia dos destinos cai perto
   de zero. So ha avaliacao quando a janela tem um volume minimo de packet-in,
   o que evita alarmes com o trafego normal (que gera poucos fluxos novos).

3. Hibrido
   Combina os dois anteriores e acrescenta ao limiar um teste de assimetria:
   uma porta so e considerada atacante se, alem de exceder o limiar, quase
   nao receber pacotes de volta (tx/rx baixo). Trafego TCP legitimo, mesmo
   intenso, e bidirecional (o destino devolve ACKs), enquanto uma inundacao
   e unidirecional. Isso reduz os falsos positivos em picos legitimos.
"""

import math
from collections import Counter


def shannon_entropy(counts):
    """Entropia de Shannon, em bits, de uma distribuicao de contagens.

    counts: dict {elemento: quantidade}. Retorna 0.0 se vazia ou com um
    unico elemento."""
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    h = 0.0
    for c in counts.values():
        if c > 0:
            p = c / total
            h -= p * math.log2(p)
    return h


class ThresholdDetector:
    """Deteccao por limiar fixo de pacotes por segundo por porta."""

    def __init__(self, threshold_pps=600.0, consecutive=2):
        self.threshold_pps = float(threshold_pps)
        self.consecutive = int(consecutive)
        self._streak = Counter()

    def update(self, rates):
        """rates: {porta: pps} da janela atual.

        Devolve o conjunto de portas acima do limiar ha `consecutive`
        janelas seguidas."""
        flagged = set()
        for key in list(self._streak):
            if rates.get(key, 0.0) <= self.threshold_pps:
                del self._streak[key]
        for key, pps in rates.items():
            if pps > self.threshold_pps:
                self._streak[key] += 1
                if self._streak[key] >= self.consecutive:
                    flagged.add(key)
        return flagged

    def forget(self, key):
        self._streak.pop(key, None)


class EntropyDetector:
    """Deteccao pela queda da entropia dos destinos dos novos fluxos."""

    def __init__(self, entropy_min=1.0, min_samples=100, consecutive=2):
        self.entropy_min = float(entropy_min)
        self.min_samples = int(min_samples)
        self.consecutive = int(consecutive)
        self._streak = 0

    def update(self, dst_counts):
        """dst_counts: {ip_destino: numero de packet-in na janela}.

        Retorna (entropia, alarme, vitima). A entropia e None quando a
        janela tem menos de `min_samples` packet-in; nesse caso a contagem
        de janelas consecutivas e zerada."""
        total = sum(dst_counts.values())
        if total < self.min_samples:
            self._streak = 0
            return None, False, None
        h = shannon_entropy(dst_counts)
        if h < self.entropy_min:
            self._streak += 1
        else:
            self._streak = 0
        alarm = self._streak >= self.consecutive
        victim = Counter(dst_counts).most_common(1)[0][0] if alarm else None
        return h, alarm, victim


def is_asymmetric(rx_pps, tx_pps, max_ratio=0.2):
    """True se a porta recebe muito mais do que devolve (tx/rx < max_ratio).

    rx_pps: pacotes/s que o host envia para a rede (entrando no switch);
    tx_pps: pacotes/s que a rede devolve ao host."""
    if rx_pps <= 0:
        return False
    return (tx_pps / rx_pps) < max_ratio


def suspicious_ports(port_dst_counts, victim, min_share=0.2):
    """Portas de borda que originam ao menos `min_share` dos packet-in
    destinados a vitima.

    port_dst_counts: {(dpid, porta, ip_destino): numero de packet-in}."""
    to_victim = Counter()
    for (dpid, port, dst), c in port_dst_counts.items():
        if dst == victim:
            to_victim[(dpid, port)] += c
    total = sum(to_victim.values())
    if total == 0:
        return []
    return sorted(k for k, c in to_victim.items() if c / total >= min_share)
