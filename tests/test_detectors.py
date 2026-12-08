import math
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "controller"))

from detectors import (EntropyDetector, ThresholdDetector, shannon_entropy,
                       suspicious_ports)


def test_entropy_uniform():
    assert math.isclose(shannon_entropy({"a": 5, "b": 5, "c": 5, "d": 5}), 2.0)


def test_entropy_single_and_empty():
    assert shannon_entropy({"a": 10}) == 0.0
    assert shannon_entropy({}) == 0.0


def test_threshold_needs_consecutive_windows():
    det = ThresholdDetector(threshold_pps=100, consecutive=2)
    assert det.update({"10.0.0.11": 500}) == set()
    assert det.update({"10.0.0.11": 500}) == {"10.0.0.11"}


def test_threshold_resets_streak():
    det = ThresholdDetector(threshold_pps=100, consecutive=2)
    det.update({"x": 500})
    det.update({"x": 50})
    assert det.update({"x": 500}) == set()


def test_entropy_detector_ignores_small_windows():
    det = EntropyDetector(entropy_min=1.0, min_samples=30, consecutive=1)
    h, alarm, _ = det.update({"10.0.0.100": 5})
    assert h is None and alarm is False


def test_entropy_detector_alarm_and_victim():
    det = EntropyDetector(entropy_min=1.0, min_samples=30, consecutive=2)
    attack = {"10.0.0.100": 500, "10.0.0.101": 3}
    _, alarm1, _ = det.update(attack)
    h, alarm2, victim = det.update(attack)
    assert not alarm1 and alarm2
    assert victim == "10.0.0.100"
    assert h < 1.0


def test_entropy_detector_normal_traffic():
    det = EntropyDetector(entropy_min=1.0, min_samples=30, consecutive=1)
    normal = {f"10.0.0.{i}": 10 for i in range(1, 7)}
    h, alarm, _ = det.update(normal)
    assert h > 2.0 and not alarm


def test_suspicious_ports():
    counts = {(2, 4, "10.0.0.100"): 900, (3, 4, "10.0.0.100"): 850,
              (2, 2, "10.0.0.100"): 3, (2, 2, "10.0.0.101"): 50}
    assert suspicious_ports(counts, "10.0.0.100") == [(2, 4), (3, 4)]


def test_asymmetry_flood_vs_tcp():
    from detectors import is_asymmetric
    assert is_asymmetric(1000, 2)          # inundacao: quase nada volta
    assert not is_asymmetric(860, 430)     # TCP: ACKs voltam
    assert not is_asymmetric(0, 0)
