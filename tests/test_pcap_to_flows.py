"""Kiểm thử trích đặc trưng PCAP bằng file PCAP tổng hợp có đáp án tính tay."""
import math
import socket

import pytest

dpkt = pytest.importorskip("dpkt")

from src.pcap_to_flows import COLUMNS, extract_flows, to_model_columns  # noqa: E402

T0 = 1_700_000_000.0   # giây
C, S, D = "10.0.0.1", "10.0.0.2", "10.0.0.3"


def _ip(src, dst, proto, l4):
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4)
    ip.len = 20 + len(bytes(l4))
    eth = dpkt.ethernet.Ethernet(src=b"\0" * 6, dst=b"\0" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)


def tcp(src, dst, sp, dp, flags, payload=b"", win=8192):
    return _ip(src, dst, 6, dpkt.tcp.TCP(sport=sp, dport=dp, flags=flags, win=win, data=payload))


def udp(src, dst, sp, dp, payload=b""):
    u = dpkt.udp.UDP(sport=sp, dport=dp, data=payload)
    u.ulen = 8 + len(payload)
    return _ip(src, dst, 17, u)


@pytest.fixture(scope="module")
def flows(tmp_path_factory):
    us = lambda x: T0 + x / 1e6
    SYN, ACK, PSH, FIN = 0x02, 0x10, 0x08, 0x01
    pk = [
        # Flow A: bắt tay, 1 gói dữ liệu mỗi chiều, FIN từ client ở gói thứ 7
        (us(0), tcp(C, S, 1234, 80, SYN, win=8192)),
        (us(1000), tcp(S, C, 80, 1234, SYN | ACK, win=29200)),
        (us(2000), tcp(C, S, 1234, 80, ACK)),
        (us(3000), tcp(C, S, 1234, 80, PSH | ACK, b"x" * 100)),
        (us(4000), tcp(S, C, 80, 1234, ACK)),
        (us(5000), tcp(S, C, 80, 1234, PSH | ACK, b"y" * 200)),
        (us(6000), tcp(C, S, 1234, 80, FIN | ACK)),
        # sau FIN: flow mới, chiều forward là server
        (us(7000), tcp(S, C, 80, 1234, FIN | ACK)),
        (us(8000), tcp(C, S, 1234, 80, ACK)),
        # Flow UDP (DNS), không đóng, xuất ở cuối file
        (us(10_000), udp(C, D, 5353, 53, b"q" * 40)),
        (us(11_000), udp(D, C, 53, 5353, b"r" * 100)),
        # Flow timeout: 2 gói, gói thứ 3 đến sau 130 giây
        (us(20_000), tcp("10.0.0.4", "10.0.0.5", 4000, 22, ACK)),
        (us(1_020_000), tcp("10.0.0.5", "10.0.0.4", 22, 4000, ACK)),
        (us(130_000_000), tcp("10.0.0.4", "10.0.0.5", 4000, 22, ACK)),
        # Gói ICMP phải bị bỏ qua
        (us(131_000_000), _ip("10.0.0.1", "10.0.0.9", 1, dpkt.icmp.ICMP(type=8, code=0, data=dpkt.icmp.ICMP.Echo(id=1, seq=1, data=b"abcd")))),
    ]
    p = tmp_path_factory.mktemp("pcap") / "t.pcap"
    with open(p, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, b in pk:
            w.writepkt(b, ts=ts)
    return extract_flows(p)


def row(df, ip, sport):
    r = df[(df["Source IP"] == ip) & (df["Source Port"] == sport)]
    assert len(r) == 1, f"mong 1 flow, có {len(r)}"
    return r.iloc[0]


def test_columns_and_flow_count(flows):
    assert list(flows.columns) == COLUMNS
    assert len(flows) == 4          # A1, A2, UDP, flow timeout (gói đơn lẻ cuối bị bỏ, ICMP bị bỏ)


def test_tcp_flow_basic_counts(flows):
    r = row(flows, C, 1234).copy()
    assert r["Flow ID"] == "10.0.0.1-10.0.0.2-1234-80-6"
    assert (r["Total Fwd Packets"], r["Total Backward Packets"]) == (4, 3)
    assert (r["Total Length of Fwd Packets"], r["Total Length of Bwd Packets"]) == (100, 200)
    assert r["Flow Duration"] == 6000


def test_tcp_flow_length_stats(flows):
    r = row(flows, C, 1234)
    assert (r["Fwd Packet Length Max"], r["Fwd Packet Length Min"], r["Fwd Packet Length Mean"]) == (100, 0, 25)
    assert r["Fwd Packet Length Std"] == pytest.approx(50.0)                 # std mẫu (n-1)
    assert r["Bwd Packet Length Mean"] == pytest.approx(200 / 3)
    assert r["Bwd Packet Length Std"] == pytest.approx(math.sqrt(40000 / 3))
    assert r["Packet Length Variance"] == pytest.approx(r["Packet Length Std"] ** 2)
    assert (r["Min Packet Length"], r["Max Packet Length"]) == (0, 200)


def test_tcp_flow_rates_and_iat(flows):
    r = row(flows, C, 1234)
    assert r["Flow Bytes/s"] == pytest.approx(300 / 0.006)
    assert r["Flow Packets/s"] == pytest.approx(7 / 0.006)
    assert (r["Flow IAT Mean"], r["Flow IAT Std"], r["Flow IAT Max"], r["Flow IAT Min"]) == (1000, 0, 1000, 1000)
    assert (r["Fwd IAT Total"], r["Fwd IAT Mean"], r["Fwd IAT Max"], r["Fwd IAT Min"]) == (6000, 2000, 3000, 1000)
    assert (r["Bwd IAT Total"], r["Bwd IAT Max"], r["Bwd IAT Min"]) == (4000, 3000, 1000)


def test_tcp_flow_flags_headers_windows(flows):
    r = row(flows, C, 1234)
    assert (r["FIN Flag Count"], r["SYN Flag Count"], r["PSH Flag Count"], r["ACK Flag Count"]) == (1, 1, 1, 1)
    assert (r["Fwd PSH Flags"], r["Bwd PSH Flags"], r["Bwd URG Flags"]) == (1, 0, 0)
    assert (r["Fwd Header Length"], r["Bwd Header Length"], r["Fwd Header Length.1"]) == (80, 60, 80)
    assert (r["Init_Win_bytes_forward"], r["Init_Win_bytes_backward"]) == (8192, 29200)
    assert (r["act_data_pkt_fwd"], r["min_seg_size_forward"]) == (1, 20)
    assert r["Down/Up Ratio"] == 0 and r["Average Packet Size"] == pytest.approx(300 / 7)
    assert (r["Subflow Fwd Packets"], r["Subflow Fwd Bytes"], r["Subflow Bwd Bytes"]) == (4, 100, 200)
    assert r["Fwd Avg Bytes/Bulk"] == 0 and r["Bwd Avg Bulk Rate"] == 0


def test_fin_ends_flow_and_next_packets_form_new_flow(flows):
    r = row(flows, S, 80)           # flow mới sau FIN: forward = server
    assert r["Total Fwd Packets"] == 1 and r["Total Backward Packets"] == 1
    assert r["Flow Duration"] == 1000


def test_udp_flow(flows):
    r = row(flows, C, 5353)
    assert r["Protocol"] == 17 and (r["Total Fwd Packets"], r["Total Backward Packets"]) == (1, 1)
    assert (r["Total Length of Fwd Packets"], r["Total Length of Bwd Packets"]) == (40, 100)
    assert (r["Init_Win_bytes_forward"], r["Init_Win_bytes_backward"]) == (-1, -1)
    assert r["Fwd Header Length"] == 8 and r["SYN Flag Count"] == 0


def test_timeout_splits_flow_and_drops_single_packet(flows):
    r = flows[flows["Source IP"] == "10.0.0.4"]
    assert len(r) == 1                       # flow cũ 2 gói; gói thứ 3 mở flow mới 1 gói bị bỏ
    assert r.iloc[0]["Total Fwd Packets"] == 1 and r.iloc[0]["Total Backward Packets"] == 1
    assert r.iloc[0]["Flow Duration"] == 1_000_000
    assert r.iloc[0]["Idle Max"] > 0         # timeout: Idle = timeout - thời gian hoạt động


def test_icmp_ignored(flows):
    assert not (flows["Destination IP"] == "10.0.0.9").any()


def test_zero_duration_gives_inf_like_dataset(tmp_path):
    p = tmp_path / "z.pcap"
    with open(p, "wb") as f:
        w = dpkt.pcap.Writer(f)
        w.writepkt(tcp(C, S, 1, 2, 0x10, b"a" * 10), ts=T0)
        w.writepkt(tcp(S, C, 2, 1, 0x10, b"b" * 10), ts=T0)          # cùng thời điểm -> duration = 0
    r = extract_flows(p).iloc[0]
    assert r["Flow Duration"] == 0 and math.isinf(r["Flow Bytes/s"]) and math.isinf(r["Flow Packets/s"])


def test_count_flags_option(tmp_path):
    p = tmp_path / "c.pcap"
    with open(p, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for i in range(3):
            w.writepkt(tcp(C, S, 1, 2, 0x18, b"a"), ts=T0 + i)         # PSH|ACK
    assert extract_flows(p).iloc[0]["PSH Flag Count"] == 1
    assert extract_flows(p, binary_flags=False).iloc[0]["PSH Flag Count"] == 3


def test_to_model_columns_ignores_spacing_and_case(flows):
    df, missing = to_model_columns(flows.rename(columns={"Bwd IAT Mean": "BwdIAT Mean"}),
                                   ["Bwd IAT Mean", "Flow Duration", "Khong Co"])
    assert "Bwd IAT Mean" in df.columns and missing == ["Khong Co"]
