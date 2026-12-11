"""Trích đặc trưng flow kiểu CICFlowMeter (bộ CIC-IDS2017) từ file PCAP / PCAPNG.

LƯU Ý QUAN TRỌNG
    Đây là bản cài đặt lại theo mô tả hành vi của CICFlowMeter-V3, KHÔNG phải chính CICFlowMeter.
    Chưa được đối chiếu với PCAP gốc của CIC-IDS2017, nên một số đặc trưng có thể lệch so với CSV
    gốc. Hãy chạy `--compare` với CSV gốc trên một đoạn PCAP của dataset trước khi tin kết quả mô hình
    trên dữ liệu trích bằng hàm này.

Quy ước (theo CICFlowMeter-V3):
    - Flow hai chiều theo 5-tuple, chiều "forward" là chiều của gói đầu tiên của flow.
    - Flow kết thúc khi (a) quá 120 giây kể từ gói đầu (timeout) hoặc (b) gặp gói TCP có cờ FIN đầu tiên,
      theo CHIỀU BẤT KỲ. Các gói FIN-ACK/ACK sau đó sẽ tạo thành flow mới rất ngắn (đặc điểm đã biết).
    - CICFlowMeter gốc bỏ flow chỉ có 1 gói khi timeout/cuối file. Ở đây MẶC ĐỊNH GIỮ LẠI các flow đó
      (keep_single_packet_flows=True) để không mất dấu vết quét cổng; đặt False để giống bản gốc.
    - Độ dài gói = độ dài payload tầng 4 (không tính header). Header length = header TCP (UDP: 8 byte).
    - Thời gian tính bằng micro giây. Các cột tốc độ tính với thời lượng tối thiểu min_duration_us (mặc định 1)
      để flow có duration = 0 không ra Infinity/NaN; đặt min_duration_us=0 để giống dataset gốc.
    - Chỉ xử lý IPv4 + TCP/UDP. Các gói khác bị bỏ qua.
    - Các đặc trưng Bulk và Bwd PSH/URG luôn bằng 0 (hằng số trong dataset gốc).

Dùng:
    from src.pcap_to_flows import extract_flows
    df = extract_flows("capture.pcap")

    python -m src.pcap_to_flows capture.pcap --out flows.csv
    python -m src.pcap_to_flows capture.pcap --out flows.csv --compare ref.csv   # đối chiếu CSV gốc
"""
from __future__ import annotations

import argparse
import math
import socket
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd

FLOW_TIMEOUT_US = 120_000_000
ACTIVITY_TIMEOUT_US = 5_000_000
SUBFLOW_GAP_US = 1_000_000

# Tên và thứ tự cột giống file CSV TrafficLabelling của CIC-IDS2017 (không gồm Label)
COLUMNS = [
    "Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp",
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
    "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
    "Flow Bytes/s", "Flow Packets/s",
    "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
    "Fwd Header Length", "Bwd Header Length", "Fwd Packets/s", "Bwd Packets/s",
    "Min Packet Length", "Max Packet Length", "Packet Length Mean", "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count", "SYN Flag Count", "RST Flag Count", "PSH Flag Count", "ACK Flag Count",
    "URG Flag Count", "CWE Flag Count", "ECE Flag Count",
    "Down/Up Ratio", "Average Packet Size", "Avg Fwd Segment Size", "Avg Bwd Segment Size",
    "Fwd Header Length.1",
    "Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets", "Subflow Fwd Bytes", "Subflow Bwd Packets", "Subflow Bwd Bytes",
    "Init_Win_bytes_forward", "Init_Win_bytes_backward", "act_data_pkt_fwd", "min_seg_size_forward",
    "Active Mean", "Active Std", "Active Max", "Active Min",
    "Idle Mean", "Idle Std", "Idle Max", "Idle Min",
]
assert len(COLUMNS) == 84

# cờ TCP
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80


class Stat:
    """Thống kê tăng dần (Welford). std/variance là mẫu (n-1), giống Apache Commons Math."""
    __slots__ = ("n", "sum", "mean", "m2", "min", "max")

    def __init__(self):
        self.n, self.sum, self.mean, self.m2 = 0, 0.0, 0.0, 0.0
        self.min, self.max = math.inf, -math.inf

    def add(self, x):
        self.n += 1
        self.sum += x
        d = x - self.mean
        self.mean += d / self.n
        self.m2 += d * (x - self.mean)
        if x < self.min:
            self.min = x
        if x > self.max:
            self.max = x

    def var(self):
        return self.m2 / (self.n - 1) if self.n > 1 else 0.0

    def std(self):
        return math.sqrt(self.var())

    def tup(self):
        """(mean, std, max, min), 0 khi chưa có giá trị."""
        if self.n == 0:
            return 0.0, 0.0, 0.0, 0.0
        return self.mean, self.std(), self.max, self.min


def _div(a, b):
    """Chia kiểu Java double: x/0 = Infinity, 0/0 = NaN."""
    if b:
        return a / b
    return math.inf if a else math.nan


class Flow:
    __slots__ = ("src", "sport", "dst", "dport", "proto", "start", "last_seen",
                 "act_start", "act_end", "sf_last", "sf_count", "fwd_len", "bwd_len", "all_len",
                 "flow_iat", "fwd_iat", "bwd_iat", "fwd_last", "bwd_last", "fwd_hdr", "bwd_hdr",
                 "act_data", "min_seg", "win_fwd", "win_bwd", "flags", "fpsh", "furg", "active", "idle")

    def __init__(self, src, sport, dst, dport, proto):
        self.src, self.sport, self.dst, self.dport, self.proto = src, sport, dst, dport, proto
        self.start = self.last_seen = self.act_start = self.act_end = self.sf_last = 0
        self.sf_count = 1
        self.fwd_len, self.bwd_len, self.all_len = Stat(), Stat(), Stat()
        self.flow_iat, self.fwd_iat, self.bwd_iat = Stat(), Stat(), Stat()
        self.fwd_last = self.bwd_last = None
        self.fwd_hdr = self.bwd_hdr = 0
        self.act_data = 0
        self.min_seg = None
        self.win_fwd = self.win_bwd = -1
        self.flags = [0] * 8            # FIN SYN RST PSH ACK URG CWR ECE
        self.fpsh = self.furg = 0
        self.active, self.idle = Stat(), Stat()

    # ---- cập nhật khi có gói mới ----
    def update_active_idle(self, ts, threshold):
        if ts - self.act_end > threshold:
            if self.act_end - self.act_start > 0:
                self.active.add(self.act_end - self.act_start)
            self.idle.add(ts - self.act_end)
            self.act_start = self.act_end = ts
        else:
            self.act_end = ts

    def add(self, pkt, first=False):
        ts, src, sport, _dst, _dport, proto, plen, hlen, flags, win = pkt
        if first:
            self.start = self.last_seen = self.act_start = self.act_end = self.sf_last = ts
        else:
            if ts - self.sf_last > SUBFLOW_GAP_US:
                self.sf_count += 1
            self.sf_last = ts
            self.flow_iat.add(ts - self.last_seen)
            self.last_seen = ts

        self.all_len.add(plen)
        if src == self.src and sport == self.sport:                     # chiều forward
            self.fwd_len.add(plen)
            if plen >= 1:
                self.act_data += 1
            self.fwd_hdr += hlen
            if self.fwd_last is not None:
                self.fwd_iat.add(ts - self.fwd_last)
            self.fwd_last = ts
            self.min_seg = hlen if self.min_seg is None else min(self.min_seg, hlen)
            if self.win_fwd == -1 and proto == 6:
                self.win_fwd = win
            if flags & PSH:
                self.fpsh += 1
            if flags & URG:
                self.furg += 1
        else:                                                           # chiều backward
            self.bwd_len.add(plen)
            self.bwd_hdr += hlen
            if self.bwd_last is not None:
                self.bwd_iat.add(ts - self.bwd_last)
            self.bwd_last = ts
            if self.win_bwd == -1 and proto == 6:
                self.win_bwd = win
        if proto == 6:
            for i, bit in enumerate((FIN, SYN, RST, PSH, ACK, URG, CWR, ECE)):
                if flags & bit:
                    self.flags[i] += 1

    def packets(self):
        return self.fwd_len.n + self.bwd_len.n

    def finalize(self, is_capture_end, flow_timeout):
        """Chốt Active/Idle khi flow kết thúc do timeout hoặc hết file (không áp dụng cho FIN)."""
        if self.act_end - self.act_start > 0:
            self.active.add(self.act_end - self.act_start)
        if not is_capture_end:
            rest = flow_timeout - (self.act_end - self.start)
            if rest > 0:
                self.idle.add(rest)

    # ---- xuất một dòng đặc trưng ----
    def row(self, binary_flags=True, min_duration_us=0):
        fl, bl, al = self.fwd_len, self.bwd_len, self.all_len
        nf, nb = fl.n, bl.n
        npk = nf + nb
        dur = self.last_seen - self.start
        secs = max(dur, min_duration_us) / 1e6
        tot_bytes = fl.sum + bl.sum
        cap = (lambda x: min(x, 1)) if binary_flags else (lambda x: x)
        f = [cap(x) for x in self.flags]
        fiat, bfiat = self.fwd_iat, self.bwd_iat
        fm, fs, fx, fn = fl.tup()
        bm, bs, bx, bn = bl.tup()
        sfc = max(self.sf_count, 1)
        ts_str = datetime.fromtimestamp(self.start / 1e6, tz=timezone.utc).strftime("%d/%m/%Y %H:%M:%S")
        a_m, a_s, a_x, a_n = self.active.tup()
        i_m, i_s, i_x, i_n = self.idle.tup()
        fi = self.flow_iat.tup()
        return [
            f"{socket.inet_ntoa(self.src)}-{socket.inet_ntoa(self.dst)}-{self.sport}-{self.dport}-{self.proto}",
            socket.inet_ntoa(self.src), self.sport, socket.inet_ntoa(self.dst), self.dport, self.proto, ts_str,
            dur, nf, nb, fl.sum, bl.sum,
            fx, fn, fm, fs, bx, bn, bm, bs,
            _div(tot_bytes, secs), _div(npk, secs),
            fi[0], fi[1], fi[2], fi[3],
            fiat.sum, *fiat.tup(),
            bfiat.sum, *bfiat.tup(),
            cap(self.fpsh), 0, cap(self.furg), 0,
            self.fwd_hdr, self.bwd_hdr, _div(nf, secs), _div(nb, secs),
            al.min if al.n else 0.0, al.max if al.n else 0.0, al.mean if al.n else 0.0, al.std(), al.var(),
            f[0], f[1], f[2], f[3], f[4], f[5], f[6], f[7],
            (nb // nf) if nf else 0, (al.sum / npk) if npk else 0.0, fm, bm,
            self.fwd_hdr,
            0, 0, 0, 0, 0, 0,
            nf / sfc, fl.sum / sfc, nb / sfc, bl.sum / sfc,
            self.win_fwd, self.win_bwd, self.act_data, self.min_seg if self.min_seg is not None else 0,
            a_m, a_s, a_x, a_n, i_m, i_s, i_x, i_n,
        ]


# ---------------------------------------------------------------- đọc gói tin
def _open_reader(fobj):
    import dpkt
    magic = fobj.read(4)
    fobj.seek(0)
    if magic == b"\x0a\x0d\x0d\x0a":
        return dpkt.pcapng.Reader(fobj)
    return dpkt.pcap.Reader(fobj)


def _l3(buf, linktype):
    import dpkt
    if linktype == 1:
        return dpkt.ethernet.Ethernet(buf).data
    if linktype == 113:
        return dpkt.sll.SLL(buf).data
    if linktype in (12, 14, 101):
        return dpkt.ip.IP(buf)
    if linktype == 0:
        return dpkt.loopback.Loopback(buf).data
    raise ValueError(f"Chưa hỗ trợ link type {linktype}")


def _parse(buf, linktype, ts_us, include_udp):
    """Trả về (ts, src, sport, dst, dport, proto, payload, header, flags, win) hoặc None."""
    import dpkt
    ip = _l3(buf, linktype)
    if not isinstance(ip, dpkt.ip.IP):
        return None
    frag = ip.offset if hasattr(ip, "offset") else (ip.off & dpkt.ip.IP_OFFMASK)   # dpkt cũ dùng ip.off
    if frag:                                                                     # bỏ mảnh phân mảnh không phải đầu
        return None
    l4 = ip.data
    if isinstance(l4, dpkt.tcp.TCP):
        hlen = l4.off * 4
        plen = ip.len - ip.hl * 4 - hlen if ip.len else len(l4.data)
        return (ts_us, ip.src, l4.sport, ip.dst, l4.dport, 6, max(plen, 0), hlen, l4.flags, l4.win)
    if include_udp and isinstance(l4, dpkt.udp.UDP):
        plen = ip.len - ip.hl * 4 - 8 if ip.len else len(l4.data)
        return (ts_us, ip.src, l4.sport, ip.dst, l4.dport, 17, max(plen, 0), 8, 0, 0)
    return None


def extract_flows(path, *, flow_timeout_us=FLOW_TIMEOUT_US, activity_timeout_us=ACTIVITY_TIMEOUT_US,
                  include_udp=True, binary_flags=True, keep_single_packet_flows=True, min_duration_us=1,
                  max_packets=None, progress=None) -> pd.DataFrame:
    """Đọc PCAP/PCAPNG và trả DataFrame (mỗi dòng một flow) với 84 cột như CIC-IDS2017 (không có Label).

    binary_flags: True = các cột *Flag Count và Fwd PSH/URG Flags chỉ nhận 0/1 (có cờ trong flow hay không).
                  False = đếm số gói có cờ. Kiểm tra trên CSV gốc của bạn xem cột nào đúng.
    keep_single_packet_flows: True (mặc định) = giữ cả luồng chỉ có 1 gói, vd SYN quét cổng không được trả lời.
                  False = bỏ chúng như CICFlowMeter gốc (số luồng bị bỏ ghi ở df.attrs).
    min_duration_us: thời lượng tối thiểu (micro giây) dùng để tính các cột tốc độ (Flow Bytes/s, Flow Packets/s,
                  Fwd/Bwd Packets/s). Luồng có Flow Duration = 0 vốn cho Infinity/NaN và bị mô hình loại
                  (INVALID). Mặc định 1 để chúng có giá trị hữu hạn. Đặt 0 để giống dataset gốc.
                  Cột Flow Duration vẫn giữ giá trị thật.
    progress: hàm tùy chọn progress(so_goi, so_flow_da_xuat), được gọi mỗi 200.000 gói.
    """
    flows: dict = {}
    rows: list = []
    n_pkts = n_used = n_skip = n_single = 0

    def emit(fl, via):
        fl_row_min = min_duration_us
        if via == "timeout":
            fl.finalize(False, flow_timeout_us)
        elif via == "end":
            fl.finalize(True, flow_timeout_us)
        rows.append(fl.row(binary_flags, fl_row_min))

    with open(path, "rb") as f:
        reader = _open_reader(f)
        linktype = reader.datalink()
        for ts, buf in reader:
            if max_packets and n_pkts >= max_packets:
                break
            n_pkts += 1
            if progress and n_pkts % 200_000 == 0:
                progress(n_pkts, len(rows))
            try:
                pkt = _parse(buf, linktype, int(round(ts * 1e6)), include_udp)
            except ValueError:
                raise
            except Exception:
                n_skip += 1
                continue
            if pkt is None:
                continue
            n_used += 1
            t, src, sport, dst, dport, proto = pkt[:6]
            a, b = (src, sport), (dst, dport)
            key = (a, b, proto) if a <= b else (b, a, proto)
            fl = flows.get(key)

            if fl is None:                                   # flow mới
                fl = Flow(src, sport, dst, dport, proto)
                fl.add(pkt, first=True)
                flows[key] = fl
                continue

            if t - fl.start > flow_timeout_us:               # hết hạn: xuất flow cũ, mở flow mới cùng hướng
                if fl.packets() > 1 or keep_single_packet_flows:
                    emit(fl, "timeout")
                else:
                    n_single += 1
                nf = Flow(fl.src, fl.sport, fl.dst, fl.dport, proto)
                nf.add(pkt, first=True)
                flows[key] = nf
            elif proto == 6 and pkt[8] & FIN:                # gói FIN đầu tiên: kết thúc flow
                fl.add(pkt)
                emit(fl, "fin")
                del flows[key]
            else:
                fl.update_active_idle(t, activity_timeout_us)
                fl.add(pkt)

    for fl in flows.values():                                # hết file
        if fl.packets() > 1 or keep_single_packet_flows:
            emit(fl, "end")
        else:
            n_single += 1

    df = pd.DataFrame(rows, columns=COLUMNS)
    df.attrs.update(packets_read=n_pkts, packets_used=n_used, packets_unparsed=n_skip,
                    single_packet_flows_dropped=n_single)
    return df


# ---------------------------------------------------------------- nối với mô hình
def _norm(s: str) -> str:
    return "".join(ch for ch in str(s).lower() if ch.isalnum())


def to_model_columns(df: pd.DataFrame, required) -> tuple[pd.DataFrame, list]:
    """Đổi tên cột cho khớp tên mà mô hình yêu cầu (bỏ qua khoảng trắng/chữ hoa, vd 'BwdIAT Mean').
    Trả về (df đã đổi tên, danh sách cột bắt buộc còn thiếu)."""
    want = {_norm(c): c for c in required}
    rename = {c: want[_norm(c)] for c in df.columns if _norm(c) in want and want[_norm(c)] != c}
    out = df.rename(columns=rename)
    return out, [c for c in required if c not in out.columns]


def compare_with_reference(extracted: pd.DataFrame, ref_csv, tol=1e-6) -> pd.DataFrame:
    """Đối chiếu với CSV gốc của CIC-IDS2017 cho cùng đoạn PCAP.
    Ghép theo Flow ID và thứ tự xuất hiện của flow trong mỗi Flow ID."""
    ref = pd.read_csv(ref_csv, encoding="latin-1", low_memory=False)
    ref.columns = ref.columns.str.strip()
    ref = ref.dropna(how="all")
    ex = extracted.copy()
    for d in (ex, ref):
        d["_k"] = d.groupby("Flow ID").cumcount()
    m = ex.merge(ref, on=["Flow ID", "_k"], suffixes=("_x", "_r"))
    rows = []
    for c in COLUMNS:
        if c in ("Flow ID", "Source IP", "Destination IP", "Timestamp") or f"{c}_x" not in m.columns:
            continue
        a = pd.to_numeric(m[f"{c}_x"], errors="coerce").to_numpy(dtype=float)
        b = pd.to_numeric(m[f"{c}_r"], errors="coerce").to_numpy(dtype=float)
        ok = np.isclose(a, b, rtol=tol, atol=1e-9, equal_nan=True)
        fin = np.isfinite(a) & np.isfinite(b)
        rel = np.abs(a[fin] - b[fin]) / np.maximum(np.abs(b[fin]), 1e-9)
        rows.append({"feature": c, "match_rate": ok.mean(), "median_rel_err": float(np.median(rel)) if fin.any() else np.nan})
    res = pd.DataFrame(rows).sort_values("match_rate").reset_index(drop=True)
    res.attrs.update(n_extracted=len(ex), n_reference=len(ref), n_matched=len(m))
    return res


# ---------------------------------------------------------------- dòng lệnh
def main():
    ap = argparse.ArgumentParser(description="Trích đặc trưng flow kiểu CICFlowMeter từ PCAP/PCAPNG")
    ap.add_argument("pcap")
    ap.add_argument("--out", default=None, help="đường dẫn CSV đầu ra")
    ap.add_argument("--compare", default=None, help="CSV gốc CIC-IDS2017 của cùng đoạn PCAP để đối chiếu")
    ap.add_argument("--no-udp", action="store_true")
    ap.add_argument("--count-flags", action="store_true", help="đếm số gói có cờ thay vì 0/1")
    ap.add_argument("--drop-single-packet", action="store_true",
                    help="bỏ luồng chỉ có 1 gói (giống CICFlowMeter gốc; mặc định là giữ lại)")
    ap.add_argument("--min-duration-us", type=int, default=1,
                    help="thời lượng tối thiểu để tính các cột tốc độ; 0 = giống dataset gốc (Infinity/NaN)")
    ap.add_argument("--max-packets", type=int, default=None)
    ap.add_argument("--flow-timeout", type=float, default=120.0, help="giây")
    args = ap.parse_args()

    t0 = time.time()
    prog = lambda n, f: print(f"  ... {n:,} gói, {f:,} flow", file=sys.stderr)
    df = extract_flows(args.pcap, flow_timeout_us=int(args.flow_timeout * 1e6), include_udp=not args.no_udp,
                       binary_flags=not args.count_flags, max_packets=args.max_packets, progress=prog,
                       keep_single_packet_flows=not args.drop_single_packet, min_duration_us=args.min_duration_us)
    a = df.attrs
    print(f"{a['packets_read']:,} gói đọc, {a['packets_used']:,} gói TCP/UDP IPv4 dùng được, "
          f"{a['packets_unparsed']:,} gói lỗi -> {len(df):,} flow ({time.time() - t0:.1f} giây)")
    if a["single_packet_flows_dropped"]:
        print(f"[!] Đã bỏ {a['single_packet_flows_dropped']:,} luồng chỉ có 1 gói (giống CICFlowMeter). "
              "Nếu là quét cổng bị tường lửa chặn thì phần quét nằm ở đây.")
    if args.out:
        out = Path(args.out)
        if out.is_dir() or args.out.endswith(("/", "\\")):      # --out là thư mục: tự đặt tên file
            out = out / f"{Path(args.pcap).stem}_flows.csv"
        out.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(out, index=False)
        print(f"Đã lưu -> {out}")
        if "raw" in out.parent.parts:
            print("[!] Bạn đang ghi CSV vào thư mục raw: load_raw.py sẽ gộp file này vào dữ liệu huấn luyện. "
                  "Nên lưu ở outputs/.")
    if args.compare:
        res = compare_with_reference(df, args.compare)
        r = res.attrs
        print(f"\nĐối chiếu: {r['n_matched']:,} flow ghép được "
              f"(trích {r['n_extracted']:,}, gốc {r['n_reference']:,})")
        pd.set_option("display.width", 160)
        print(res.round(4).to_string(index=False))


if __name__ == "__main__":
    main()
