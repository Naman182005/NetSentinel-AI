import pytest

from core.feature_extractor import LIVE_FEATURES, extract_features
from core.flow_manager import FlowManager
from core.packet_analyzer import guess_app_protocol, make_record


def tcp(ts, src, dst, sport, dport, size, flags=""):
    return make_record(ts, src, dst, "TCP", size, sport, dport, flags)


def test_make_record_reads_tcp_flags():
    record = tcp(1.0, "10.0.0.1", "10.0.0.2", 5000, 443, 60, "SA")
    assert record["tcp_flags"] == ["SYN", "ACK"]
    assert record["app_protocol"] == "HTTPS"


def test_app_protocol_guess():
    assert guess_app_protocol("UDP", 40000, 53) == "DNS"
    assert guess_app_protocol("TCP", 40000, 80) == "HTTP"
    assert guess_app_protocol("ICMP", 0, 0) == "ICMP"


def test_flow_aggregates_both_directions():
    manager = FlowManager()
    manager.update(tcp(10.0, "10.0.0.1", "10.0.0.2", 5000, 80, 60, "S"))
    manager.update(tcp(10.1, "10.0.0.2", "10.0.0.1", 80, 5000, 100, "SA"))
    flow, _ = manager.update(tcp(10.2, "10.0.0.1", "10.0.0.2", 5000, 80, 200, "A"))
    assert manager.active_count() == 1
    features = extract_features(flow)
    assert features["total_packets"] == 3
    assert features["fwd_packets"] == 2
    assert features["bwd_packets"] == 1
    assert features["total_bytes"] == 360
    assert features["min_packet_size"] == 60
    assert features["max_packet_size"] == 200
    assert features["syn_count"] == 2
    assert features["ack_count"] == 2
    assert features["protocol"] == 6
    assert features["flow_duration"] == pytest.approx(0.2, abs=0.001)


def test_feature_names_match_live_schema():
    manager = FlowManager()
    flow, _ = manager.update(tcp(1.0, "10.0.0.1", "10.0.0.2", 5000, 80, 60, "S"))
    assert list(extract_features(flow).keys()) == LIVE_FEATURES


def test_idle_flows_expire():
    manager = FlowManager(flow_timeout=30)
    manager.update(tcp(100.0, "10.0.0.1", "10.0.0.2", 5000, 80, 60))
    assert manager.expire(110.0) == []
    expired = manager.expire(200.0)
    assert len(expired) == 1
    assert manager.active_count() == 0


def test_flow_table_is_bounded():
    manager = FlowManager(max_flows=100)
    for i in range(500):
        manager.update(tcp(1000.0 + i * 0.01, "10.0.0.1", "10.0.0.2", 10000 + i, 80, 60))
    assert manager.active_count() <= 100
    assert manager.evicted >= 400


def test_scapy_packet_parsing():
    scapy_all = pytest.importorskip("scapy.all")
    from core.packet_analyzer import parse_packet

    packet = scapy_all.IP(src="10.0.0.1", dst="10.0.0.2") / scapy_all.TCP(sport=5000, dport=443, flags="S") / scapy_all.Raw(b"secret")
    record = parse_packet(packet)
    assert record["dst_port"] == 443
    assert "SYN" in record["tcp_flags"]
    assert "secret" not in str(record)
