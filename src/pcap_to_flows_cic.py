"""Dựng luồng từ PCAP bằng thư viện `cicflowmeter` (pip install cicflowmeter),
đổi tên cột về đúng chuẩn CIC-IDS2017 để dùng chung pipeline với pcap_to_flows.py.

CHƯA đối chiếu với CICFlowMeter gốc / CSV gốc CIC-IDS2017. Tên cột do thư viện xuất ra
có thể khác nhau giữa các phiên bản; cột nào thiếu sẽ được điền 0 và báo trong
info["missing_lib_columns"] để bạn biết mà không tin nhầm số 0 là giá trị thật.

Dùng trong code:
    from src.pcap_to_flows_cic import extract_flows_cicflowmeter
    df, info = extract_flows_cicflowmeter("capture.pcap")
    # df có cùng quy ước cột như pcap_to_flows.extract_flows() (không có Label),
    # nên dùng tiếp được với pcap_to_flows.to_model_columns(df, predictor.required)
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd

# cột CIC-IDS2017  ->  tên cột do thư viện cicflowmeter (bản phổ biến trên PyPI) xuất ra.
# Nếu bản bạn cài khác, sửa lại các giá trị bên phải cho khớp (in ra từ info["missing_lib_columns"]
# và cột thực tế của raw CSV để biết cần sửa gì).
_MAP = {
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
_ID_COLS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Destination Port", "Protocol", "Timestamp"]
_ORDER = _ID_COLS + [k for k in _MAP if k not in _ID_COLS]


def _run_cli(pcap: Path, csv_out: Path) -> None:
    exe = shutil.which("cicflowmeter")
    cmd = [exe] if exe else [sys.executable, "-m", "cicflowmeter.sniffer"]
    cmd += ["-f", str(pcap), "-c", str(csv_out)]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError(f"Lệnh `{' '.join(cmd)}` lỗi (mã {r.returncode}):\n{r.stderr[-2000:]}")


def extract_flows_cicflowmeter(path) -> tuple[pd.DataFrame, dict]:
    """Chạy cicflowmeter trên file PCAP, trả (DataFrame 83 cột CIC-IDS2017 không có Label, info).

    info gồm: n_flows, missing_lib_columns (tên cột thư viện không có, đã bị điền 0), builder.
    Không có packets_read/packets_used như bộ tự cài vì thư viện không trả số đó.
    """
    path = Path(path)
    with tempfile.TemporaryDirectory() as td:
        raw_csv = Path(td) / "raw.csv"
        _run_cli(path, raw_csv)
        if not raw_csv.exists():
            raise RuntimeError("cicflowmeter chạy xong nhưng không thấy CSV đầu ra.")
        raw = pd.read_csv(raw_csv)

    raw.columns = raw.columns.str.strip()
    missing = [lib for lib in _MAP.values() if lib not in raw.columns]

    out = pd.DataFrame(index=raw.index)
    for cic, lib in _MAP.items():
        out[cic] = raw[lib] if lib in raw.columns else 0
    out["Flow ID"] = (out["Source IP"].astype(str) + "-" + out["Destination IP"].astype(str) + "-"
                      + out["Source Port"].astype(str) + "-" + out["Destination Port"].astype(str)
                      + "-" + out["Protocol"].astype(str))
    out = out[_ORDER].replace([np.inf, -np.inf], np.nan)

    info = {
        "packets_read": None, "packets_used": None, "packets_unparsed": None,
        "single_packet_flows_dropped": None,
        "n_flows": len(out), "missing_lib_columns": missing, "builder": "cicflowmeter",
    }
    out.attrs.update(info)
    return out, info
