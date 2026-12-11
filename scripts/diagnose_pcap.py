"""Chẩn đoán vì sao một file PCAP (vd quét cổng bằng nmap) bị dự đoán là Benign.

So sánh các luồng trích từ PCAP với luồng PortScan và Benign trong dữ liệu huấn luyện:
  A. Mô hình cho ra gì (điểm tầng 1 so với ngưỡng, nhãn tầng 2)
  B. Đặc trưng nào của luồng bạn KHÁC với PortScan huấn luyện (nghi do trích đặc trưng hoặc kiểu quét khác)

Chạy từ thư mục gốc:   python scripts/diagnose_pcap.py data/raw/scan.pcap
"""
import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.pcap_to_flows import _norm, extract_flows, to_model_columns
from src.predict import NIDSPredictor
from src.utils.config import path

pd.set_option("display.width", 200)
pd.set_option("display.max_columns", None)
NON_FEATURE = {"flow id", "source ip", "destination ip", "timestamp", "source port"}
KEY = ["Total Fwd Packets", "Total Backward Packets", "Flow Duration", "Fwd Header Length", "Bwd Header Length",
       "Init_Win_bytes_forward", "Init_Win_bytes_backward", "min_seg_size_forward", "act_data_pkt_fwd",
       "Total Length of Fwd Packets", "SYN Flag Count", "RST Flag Count", "ACK Flag Count", "FIN Flag Count",
       "PSH Flag Count", "Destination Port"]


def section(t):
    print("\n" + "=" * 8 + " " + t + " " + "=" * 8)


def in_range(u: pd.Series, ref: pd.Series) -> float:
    r = ref.replace([np.inf, -np.inf], np.nan).dropna()
    u = u.replace([np.inf, -np.inf], np.nan).dropna()
    if len(r) == 0 or len(u) == 0:
        return np.nan
    lo, hi = r.quantile([0.05, 0.95])
    return float(((u >= lo) & (u <= hi)).mean())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--head", type=int, default=5, help="số luồng in ra để xem tận mắt")
    args = ap.parse_args()

    flows = extract_flows(args.pcap)
    a = flows.attrs
    print(f"{a['packets_read']:,} gói đọc, {a['packets_used']:,} gói TCP/UDP IPv4 -> {len(flows):,} luồng")
    if flows.empty:
        sys.exit("Không có luồng nào.")
    pred = NIDSPredictor()
    flows, missing = to_model_columns(flows, pred.required)
    if missing:
        sys.exit(f"Thiếu cột: {missing[:8]}")

    # ------------------------------------------------------------ A. mô hình cho ra gì
    section("A. Mô hình cho ra gì")
    res = pred.predict(flows)
    print(res["prediction"].value_counts().to_string())
    v = res[res["valid"]]
    if len(v):
        thr = pred.threshold
        q = v["s1_score"].quantile([0.05, 0.25, 0.5, 0.75, 0.95]).round(3).to_dict()
        print(f"\nNgưỡng tầng 1: {thr:.3f} | điểm tầng 1 (phân vị 5/25/50/75/95%): {list(q.values())}")
        n1 = int((v["s1_score"] > thr).sum())
        print(f"Tầng 1 báo Attack: {n1:,}/{len(v):,} luồng. Sau tầng 2 còn bị báo tấn công: {int(v['is_attack'].sum()):,}")
        if n1 == 0:
            print("-> Điểm tầng 1 nằm hoàn toàn dưới ngưỡng: đặc trưng của luồng giống Benign, tầng 2 chưa được dùng đến.")
        elif int(v["is_attack"].sum()) < n1:
            print("-> Tầng 1 có báo nhưng tầng 2 sửa về BENIGN.")
    print(f"Dòng không hợp lệ (NaN/Inf): {int((~res['valid']).sum()):,}")

    # ------------------------------------------------------------ B. so với dữ liệu huấn luyện
    section("B. Luồng của bạn so với PortScan / Benign trong dữ liệu huấn luyện")
    rp = path("data/interim/relabeled.parquet")
    ref_names = {_norm(c): c for c in pq.read_schema(rp).names}
    cols = [c for c in flows.columns if _norm(c) not in NON_FEATURE and _norm(c) in ref_names]
    ref_cols = [ref_names[_norm(c)] for c in cols]
    ref = pd.read_parquet(rp, columns=ref_cols + ["label_multi"],
                          filters=[("label_multi", "in", ["PortScan", "BENIGN"])])
    ps = ref[ref["label_multi"] == "PortScan"].drop(columns="label_multi")
    bn = ref[ref["label_multi"] == "BENIGN"].drop(columns="label_multi")
    bn = bn.sample(min(len(bn), 200_000), random_state=0)
    u = flows[cols].copy()
    u.columns = ref_cols
    print(f"Luồng của bạn: {len(u):,} | PortScan huấn luyện: {len(ps):,} | Benign huấn luyện (mẫu): {len(bn):,}")

    rows = []
    for c in ref_cols:
        rows.append({"feature": c, "bạn (trung vị)": u[c].replace([np.inf, -np.inf], np.nan).median(),
                     "PortScan (trung vị)": ps[c].median(), "Benign (trung vị)": bn[c].median(),
                     "trong khoảng PortScan": in_range(u[c], ps[c]), "trong khoảng Benign": in_range(u[c], bn[c])})
    t = pd.DataFrame(rows)

    key_norm = {_norm(k) for k in KEY}
    print("\nCác đặc trưng chính:")
    print(t[t["feature"].map(_norm).isin(key_norm)].round(3).to_string(index=False))
    print("\n15 đặc trưng LỆCH NHẤT so với PortScan huấn luyện (tỷ lệ luồng của bạn nằm trong khoảng 5-95% của PortScan):")
    print(t.sort_values("trong khoảng PortScan").head(15).round(3).to_string(index=False))
    mean_ps, mean_bn = t["trong khoảng PortScan"].mean(), t["trong khoảng Benign"].mean()
    print(f"\nTrung bình tỷ lệ nằm trong khoảng: PortScan {mean_ps:.2f} | Benign {mean_bn:.2f} "
          "(gần 1 = luồng của bạn giống nhóm đó)")

    section("Một vài luồng đầu tiên (để xem tận mắt)")
    show = [c for c in KEY if c in flows.columns]
    print(flows[["Source IP", "Destination IP"] + show].head(args.head).to_string(index=False))


if __name__ == "__main__":
    main()
