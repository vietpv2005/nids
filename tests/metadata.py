"""Dựng flow từ PCAP bằng thư viện cicflowmeter (pip install cicflowmeter)
rồi đổi tên cột về đúng 84 cột của CIC-IDS2017 (không có Label).

Dùng:
    python pcap_to_cic.py capture.pcap --out flows_cic.csv
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

# tên cột CIC-IDS2017  ->  tên cột do thư viện cicflowmeter xuất
MAP = {
    "Source IP": "src_ip", "Source Port": "src_port",
    "Destination IP": "dst_ip", "Destination Port": "dst_port",
    "Protocol": "protocol", "Timestamp": "timestamp",
    "Flow Duration": "flow_duration",
    "Total Fwd Packets": "tot_fwd_pkts", "Total Backward Packets": "tot_bwd_pkts",
    "Total Length of Fwd Packets": "totlen_fwd_pkts", "Total Length of Bwd Packets": "totlen_bwd_pkts",
    "Fwd Packet Length Max": "fwd_pkt_len_max", "Fwd Packet Length Min": "fwd_pkt_len_min",
    "Fwd Packet Length Mean": "fwd_pkt_len_mean", "Fwd Packet Length Std": "fwd_pkt_len_std",
    "Bwd Packet Length Max": "bwd_pkt_len_max", "Bwd Packet Length Min": "bwd_pkt_len_min",
    "Bwd Packet Length Mean": "bwd_pkt_len_mean", "Bwd Packet Length Std": "bwd_pkt_len_std",
    "Flow Bytes/s": "flow_byts_s", "Flow Packets/s": "flow_pkts_s",
    "Flow IAT Mean": "flow_iat_mean", "Flow IAT Std": "flow_iat_std",
    "Flow IAT Max": "flow_iat_max", "Flow IAT Min": "flow_iat_min",
    "Fwd IAT Total": "fwd_iat_tot", "Fwd IAT Mean": "fwd_iat_mean", "Fwd IAT Std": "fwd_iat_std",
    "Fwd IAT Max": "fwd_iat_max", "Fwd IAT Min": "fwd_iat_min",
    "Bwd IAT Total": "bwd_iat_tot", "Bwd IAT Mean": "bwd_iat_mean", "Bwd IAT Std": "bwd_iat_std",
    "Bwd IAT Max": "bwd_iat_max", "Bwd IAT Min": "bwd_iat_min",
    "Fwd PSH Flags": "fwd_psh_flags", "Bwd PSH Flags": "bwd_psh_flags",
    "Fwd URG Flags": "fwd_urg_flags", "Bwd URG Flags": "bwd_urg_flags",
    "Fwd Header Length": "fwd_header_len", "Bwd Header Length": "bwd_header_len",
    "Fwd Packets/s": "fwd_pkts_s", "Bwd Packets/s": "bwd_pkts_s",
    "Min Packet Length": "pkt_len_min", "Max Packet Length": "pkt_len_max",
    "Packet Length Mean": "pkt_len_mean", "Packet Length Std": "pkt_len_std",
    "Packet Length Variance": "pkt_len_var",
    "FIN Flag Count": "fin_flag_cnt", "SYN Flag Count": "syn_flag_cnt",
    "RST Flag Count": "rst_flag_cnt", "PSH Flag Count": "psh_flag_cnt",
    "ACK Flag Count": "ack_flag_cnt", "URG Flag Count": "urg_flag_cnt",
    "CWE Flag Count": "cwr_flag_count", "ECE Flag Count": "ece_flag_cnt",
    "Down/Up Ratio": "down_up_ratio", "Average Packet Size": "pkt_size_avg",
    "Avg Fwd Segment Size": "fwd_seg_size_avg", "Avg Bwd Segment Size": "bwd_seg_size_avg",
    "Fwd Header Length.1": "fwd_header_len",
    "Fwd Avg Bytes/Bulk": "fwd_byts_b_avg", "Fwd Avg Packets/Bulk": "fwd_pkts_b_avg",
    "Fwd Avg Bulk Rate": "fwd_blk_rate_avg",
    "Bwd Avg Bytes/Bulk": "bwd_byts_b_avg", "Bwd Avg Packets/Bulk": "bwd_pkts_b_avg",
    "Bwd Avg Bulk Rate": "bwd_blk_rate_avg",
    "Subflow Fwd Packets": "subflow_fwd_pkts", "Subflow Fwd Bytes": "subflow_fwd_byts",
    "Subflow Bwd Packets": "subflow_bwd_pkts", "Subflow Bwd Bytes": "subflow_bwd_byts",
    "Init_Win_bytes_forward": "init_fwd_win_byts", "Init_Win_bytes_backward": "init_bwd_win_byts",
    "act_data_pkt_fwd": "fwd_act_data_pkts", "min_seg_size_forward": "fwd_seg_size_min",
    "Active Mean": "active_mean", "Active Std": "active_std",
    "Active Max": "active_max", "Active Min": "active_min",
    "Idle Mean": "idle_mean", "Idle Std": "idle_std", "Idle Max": "idle_max", "Idle Min": "idle_min",
}

ORDER = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol",
         "Timestamp"] + [k for k in MAP if k not in
                         ("Source IP", "Source Port", "Destination IP", "Destination Port",
                          "Protocol", "Timestamp")]


def run_cicflowmeter(pcap: str, csv_out: str):
    exe = shutil.which("cicflowmeter")
    cmd = [exe] if exe else [sys.executable, "-m", "cicflowmeter.sniffer"]
    cmd += ["-f", pcap, "-c", csv_out]
    print("Chạy:", " ".join(cmd))
    subprocess.run(cmd, check=True)


def convert(raw: pd.DataFrame) -> pd.DataFrame:
    raw = raw.copy()
    raw.columns = raw.columns.str.strip()
    missing = [k for k, v in MAP.items() if v not in raw.columns]
    if missing:
        print("[!] Cột thư viện không xuất ra (sẽ điền 0):", missing)
        print("    Cột thực tế của bản cicflowmeter bạn cài:", list(raw.columns))
    out = pd.DataFrame(index=raw.index)
    for cic, lib in MAP.items():
        out[cic] = raw[lib] if lib in raw.columns else 0
    out["Flow ID"] = (out["Source IP"].astype(str) + "-" + out["Destination IP"].astype(str) + "-"
                      + out["Source Port"].astype(str) + "-" + out["Destination Port"].astype(str)
                      + "-" + out["Protocol"].astype(str))
    out = out[ORDER]
    out = out.replace([np.inf, -np.inf], np.nan)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("pcap")
    ap.add_argument("--out", default="flows_cic.csv")
    ap.add_argument("--keep-raw", default=None, help="lưu CSV gốc của thư viện để kiểm tra")
    a = ap.parse_args()

    with tempfile.TemporaryDirectory() as td:
        raw_csv = a.keep_raw or str(Path(td) / "raw.csv")
        run_cicflowmeter(a.pcap, raw_csv)
        raw = pd.read_csv(raw_csv)

    df = convert(raw)
    df.to_csv(a.out, index=False)
    print(f"{len(df):,} flow, {df.shape[1]} cột -> {a.out}")
    print("Flow Duration min/median/max:", df["Flow Duration"].min(),
          df["Flow Duration"].median(), df["Flow Duration"].max(),
          "(CIC-IDS2017 dùng micro giây — kiểm tra đơn vị!)")


if __name__ == "__main__":
    main()