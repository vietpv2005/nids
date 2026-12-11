# """Dashboard Streamlit cho NIDS 2 tầng (SVM) trên CIC-IDS2017.

# Chạy từ thư mục gốc dự án:   streamlit run dashboard/app.py

# Trang "Dashboard" có 3 cấp, bấm nút để đi sâu dần:
#     Tổng quan  ->  Các kiểu tấn công  ->  Chi tiết một kiểu tấn công
# """
# from __future__ import annotations

# import html
# import json
# import sys
# import tempfile
# import time
# from pathlib import Path

# ROOT = Path(__file__).resolve().parents[1]
# if str(ROOT) not in sys.path:
#     sys.path.insert(0, str(ROOT))

# import altair as alt
# import matplotlib

# matplotlib.use("Agg")
# import matplotlib.pyplot as plt
# import numpy as np
# import pandas as pd
# import streamlit as st
# from sklearn.metrics import confusion_matrix

# from src.predict import (BENIGN, INVALID, InputError, MissingColumnsError,
#                          NIDSPredictor)

# try:                                             # PCAP là tùy chọn: thiếu module thì chỉ nhận CSV
#     from src.pcap_to_flows import extract_flows, to_model_columns
#     PCAP_MODULE = True
# except ImportError:
#     PCAP_MODULE = False

# st.set_page_config(page_title="NIDS Dashboard", page_icon="🛡️", layout="wide")

# TABLES = ROOT / "reports" / "tables"
# DEMO_DIR = ROOT / "data" / "demo"
# TEST_TAG, FLAT_TAG = "two_stage_test_final_v1", "flat_test_final_v1"
# CHUNK = 100_000
# PCAP_EXT = (".pcap", ".pcapng")
# PCAP_MAX_MB = 200          # giới hạn dung lượng PCAP tải lên (đổi nếu cần)
# PCAP_NOTE = ("Dữ liệu này được trích đặc trưng tự động từ PCAP bằng bộ trích tự cài đặt, **chưa đối chiếu với CICFlowMeter gốc**. Kết quả chỉ mang tính tham khảo. File PCAP không có nhãn thật nên không có số độ chính xác.")
# BOT_NOTE = ("Nhãn **Bot** kém tin cậy: trên tập test precision khoảng 0,61 và recall khoảng 0,65. "
#             "Nên xem là cảnh báo cần kiểm tra thêm.")

# PALETTE = {
#     "BENIGN": "#22c55e", "Benign": "#22c55e", "Attack": "#ef4444", "Không hợp lệ": "#94a3b8",
#     "Bot": "#a855f7", "DDoS": "#ef4444", "DoS GoldenEye": "#f97316", "DoS Hulk": "#dc2626",
#     "DoS Slowhttptest": "#f59e0b", "DoS slowloris": "#eab308", "FTP-Patator": "#3b82f6",
#     "PortScan": "#06b6d4", "SSH-Patator": "#6366f1", "Web Attack": "#ec4899",
#     "Rare Attack": "#14b8a6", "Unknown Attack": "#64748b", INVALID: "#94a3b8",
# }

# st.markdown("""<style>
# .kpi{background:rgba(128,128,128,.10);border-radius:10px;padding:14px 18px;margin-bottom:8px;
#      border-left:6px solid #3b82f6}
# .kpi-t{font-size:.85rem;opacity:.75}
# .kpi-v{font-size:1.9rem;font-weight:700;line-height:1.25}
# .kpi-s{font-size:.8rem;opacity:.65;min-height:1.1em}
# </style>""", unsafe_allow_html=True)


# # ============================================================ tiện ích chung
# def vi_int(x) -> str:
#     return f"{int(x):,}".replace(",", ".")


# def vi_pct(x: float, nd: int = 1) -> str:
#     return f"{x * 100:.{nd}f}%".replace(".", ",")


# def kpi(title, value, sub="", color="#3b82f6"):
#     st.markdown(
#         f'<div class="kpi" style="border-left-color:{color}">'
#         f'<div class="kpi-t">{html.escape(str(title))}</div>'
#         f'<div class="kpi-v">{html.escape(str(value))}</div>'
#         f'<div class="kpi-s">{html.escape(str(sub))}</div></div>', unsafe_allow_html=True)


# def gauge(label: str, value: float):
#     st.progress(float(min(max(value, 0.0), 1.0)), text=f"{label}: {vi_pct(value)}")


# def go(view: str, cls: str | None = None):
#     st.session_state["nav"] = (view, cls)


# def color_scale(cats) -> alt.Scale:
#     cats = list(dict.fromkeys(cats))
#     return alt.Scale(domain=cats, range=[PALETTE.get(c, "#3b82f6") for c in cats])


# def load_json(rel: str):
#     p = ROOT / rel
#     return json.load(open(p, encoding="utf-8")) if p.exists() else None


# def load_table(name: str, **kw):
#     p = TABLES / name
#     return pd.read_csv(p, **kw) if p.exists() else None


# def load_summary(tag: str):
#     p = TABLES / f"{tag}_summary.json"
#     return json.load(open(p, encoding="utf-8")) if p.exists() else None


# @st.cache_resource(show_spinner="Đang nạp mô hình...")
# def get_predictor() -> NIDSPredictor:
#     return NIDSPredictor()


# # ============================================================ biểu đồ
# def donut(df: pd.DataFrame) -> alt.Chart:
#     return (alt.Chart(df).mark_arc(innerRadius=55)
#             .encode(theta=alt.Theta("flows:Q"),
#                     color=alt.Color("kind:N", scale=color_scale(df["kind"]),
#                                     legend=alt.Legend(orient="bottom", title=None)),
#                     tooltip=[alt.Tooltip("kind:N", title="Loại"),
#                              alt.Tooltip("flows:Q", title="Số luồng", format=",")])
#             .properties(height=250))


# def bar_h(series: pd.Series, xtitle: str = "Số luồng") -> alt.Chart:
#     df = series.rename_axis("kind").reset_index(name="flows")
#     return (alt.Chart(df).mark_bar()
#             .encode(y=alt.Y("kind:N", sort="-x", title=None),
#                     x=alt.X("flows:Q", title=xtitle),
#                     color=alt.Color("kind:N", scale=color_scale(df["kind"]), legend=None),
#                     tooltip=[alt.Tooltip("kind:N", title="Loại"),
#                              alt.Tooltip("flows:Q", title="Số luồng", format=",")])
#             .properties(height=max(120, 30 * len(df) + 30)))


# def hist_chart(values: np.ndarray, xtitle: str, color: str = "#3b82f6", bins: int = 30):
#     values = values[np.isfinite(values)]
#     if len(values) == 0:
#         return None
#     cnt, edges = np.histogram(values, bins=bins)
#     df = pd.DataFrame({"x0": edges[:-1], "x1": edges[1:], "count": cnt})
#     return (alt.Chart(df).mark_bar(color=color)
#             .encode(x=alt.X("x0:Q", title=xtitle), x2="x1:Q", y=alt.Y("count:Q", title="Số luồng"),
#                     tooltip=[alt.Tooltip("count:Q", title="Số luồng", format=",")])
#             .properties(height=220))


# def plot_confusion(cm: pd.DataFrame, normalize: bool):
#     data = cm.to_numpy(dtype=float)
#     if normalize:
#         data = data / np.clip(data.sum(axis=1, keepdims=True), 1, None)
#     n = len(cm)
#     fig, ax = plt.subplots(figsize=(max(7, n * 0.75), max(6, n * 0.65)))
#     im = ax.imshow(data, cmap="Blues", vmin=0, vmax=1 if normalize else None)
#     ax.set_xticks(range(n)); ax.set_xticklabels(cm.columns, rotation=60, ha="right")
#     ax.set_yticks(range(n)); ax.set_yticklabels(cm.index)
#     ax.set_xlabel("Dự đoán"); ax.set_ylabel("Thực tế")
#     top = data.max() if data.size else 1
#     for i in range(n):
#         for j in range(n):
#             v = data[i, j]
#             if (normalize and v < 0.005) or (not normalize and v == 0):
#                 continue
#             ax.text(j, i, f"{v:.2f}" if normalize else f"{int(v):,}", ha="center", va="center",
#                     fontsize=8, color="white" if v > 0.55 * top else "black")
#     fig.colorbar(im, ax=ax, fraction=0.04)
#     fig.tight_layout()
#     return fig


# # ============================================================ dự đoán + thống kê
# def run_prediction(fileobj, size: int, predictor: NIDSPredictor) -> pd.DataFrame:
#     parts, offset = [], 0
#     total = max(int(size), 1)
#     bar = st.progress(0.0, text="Đang đọc file...")
#     try:
#         for chunk in pd.read_csv(fileobj, encoding="latin-1", low_memory=False, chunksize=CHUNK):
#             chunk = chunk.dropna(how="all")
#             if len(chunk) == 0:
#                 continue
#             parts.append(predictor.predict(chunk, row_offset=offset))
#             offset += len(chunk)
#             try:
#                 frac = min(fileobj.tell() / total, 0.99)
#             except Exception:
#                 frac = 0.0
#             bar.progress(frac, text=f"Đã xử lý {vi_int(offset)} luồng...")
#     except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError) as e:
#         raise InputError(f"Không đọc được file CSV: {e}") from e
#     finally:
#         bar.empty()
#     if not parts:
#         raise InputError("File rỗng, không có dòng dữ liệu nào.")
#     return pd.concat(parts, ignore_index=True)


# def predict_dataframe(df: pd.DataFrame, predictor: NIDSPredictor) -> pd.DataFrame:
#     """Dự đoán một DataFrame đặc trưng theo khối, có thanh tiến trình."""
#     parts, n = [], len(df)
#     bar = st.progress(0.0, text="Đang dự đoán...")
#     try:
#         for i in range(0, n, CHUNK):
#             parts.append(predictor.predict(df.iloc[i:i + CHUNK], row_offset=i))
#             bar.progress(min((i + CHUNK) / n, 1.0), text=f"Đã dự đoán {vi_int(min(i + CHUNK, n))}/{vi_int(n)} luồng...")
#     finally:
#         bar.empty()
#     return pd.concat(parts, ignore_index=True)


# def save_upload(up) -> Path:
#     """Ghi file tải lên ra file tạm (bộ đọc PCAP cần đường dẫn)."""
#     tmp = tempfile.NamedTemporaryFile(delete=False, suffix=Path(up.name).suffix.lower() or ".pcap")
#     with tmp:
#         tmp.write(up.getbuffer())
#     return Path(tmp.name)


# def run_pcap_prediction(path: Path, predictor: NIDSPredictor):
#     """PCAP -> flow (đặc trưng kiểu CICFlowMeter) -> dự đoán. Trả về (kết quả, bảng flow, thông tin gói)."""
#     if not PCAP_MODULE:
#         raise InputError("Thiếu module `src/pcap_to_flows.py`, chưa dùng được PCAP.")
#     status = st.empty()
#     status.info("Đang đọc PCAP và gom thành luồng...")
#     try:
#         flows = extract_flows(path, progress=lambda n, f: status.info(
#             f"Đang đọc PCAP: {vi_int(n)} gói, đã tạo {vi_int(f)} luồng..."))
#     except ImportError as e:
#         raise InputError("Thiếu thư viện đọc PCAP, chạy: `python -m pip install dpkt`") from e
#     except Exception as e:                       # file không phải PCAP, link type chưa hỗ trợ, v.v.
#         raise InputError(f"Không đọc được file PCAP: {e}") from e
#     finally:
#         status.empty()
#     info = dict(flows.attrs)
#     if flows.empty:
#         raise InputError("Không tạo được luồng nào. Cần ít nhất 2 gói TCP/UDP IPv4 thuộc cùng một luồng "
#                          f"(đã đọc {vi_int(info.get('packets_read', 0))} gói).")
#     flows, missing = to_model_columns(flows, predictor.required)
#     if missing:
#         raise MissingColumnsError(missing)
#     t = pd.to_datetime(flows["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
#     flows = flows.assign(_t=t).sort_values("_t", kind="stable").drop(columns="_t").reset_index(drop=True)
#     return predict_dataframe(flows, predictor), flows, info


# def compute_stats(res: pd.DataFrame, thr: float) -> dict:
#     """Tính một lần sau khi dự đoán, các lần bấm nút sau chỉ đọc lại."""
#     valid = res[res["valid"]]
#     att = valid[valid["is_attack"]]
#     s = {"n": len(res), "n_valid": len(valid), "n_invalid": len(res) - len(valid),
#          "n_att": len(att), "n_ben": len(valid) - len(att), "thr": thr}
#     s["by_class"] = (att.groupby("prediction")
#                      .agg(flows=("row", "size"), conf_mean=("s2_score", "mean"), s1_mean=("s1_score", "mean"))
#                      .sort_values("flows", ascending=False))

#     if len(valid):                                   # histogram điểm tầng 1
#         lo, hi = np.percentile(valid["s1_score"], [0.5, 99.5])
#         hi = hi if hi > lo else lo + 1.0
#         edges = np.linspace(lo, hi, 41)
#         rows = []
#         for name, sub in [("Benign", valid[~valid["is_attack"]]), ("Tấn công", att)]:
#             cnt, _ = np.histogram(np.clip(sub["s1_score"], lo, hi), bins=edges)
#             rows += [{"x0": edges[i], "x1": edges[i + 1], "count": int(cnt[i]), "group": name}
#                      for i in range(len(cnt))]
#         s["hist"] = pd.DataFrame(rows)

#     n = max(len(res), 1)                             # diễn biến theo vị trí trong file
#     nb = int(min(60, max(10, n // 500)))
#     if len(att):
#         tl = att.assign(bucket=(att["row"].to_numpy() * nb) // n)
#         s["timeline"] = tl.groupby(["bucket", "prediction"]).size().reset_index(name="flows")
#     for col in ("Source IP", "Destination IP"):
#         if col in att.columns and len(att):
#             s["top_" + col] = att[col].astype(str).value_counts().head(10)

#     if "true_label" in valid.columns and len(valid):  # có nhãn thật
#         labels = sorted(set(valid["true_label"]) | set(valid["prediction"]))
#         cm = pd.DataFrame(confusion_matrix(valid["true_label"], valid["prediction"], labels=labels),
#                           index=labels, columns=labels)
#         tp = np.diag(cm.to_numpy()).astype(float)
#         fp = cm.sum(axis=0).to_numpy() - tp
#         fn = cm.sum(axis=1).to_numpy() - tp
#         prec = np.divide(tp, tp + fp, out=np.zeros(len(tp)), where=(tp + fp) > 0)
#         rec = np.divide(tp, tp + fn, out=np.zeros(len(tp)), where=(tp + fn) > 0)
#         f1 = np.divide(2 * prec * rec, prec + rec, out=np.zeros(len(tp)), where=(prec + rec) > 0)
#         s["cm"] = cm
#         s["pcls"] = pd.DataFrame({"precision": prec, "recall": rec, "f1": f1, "support": tp + fn,
#                                   "tp": tp, "fp": fp, "fn": fn}, index=labels)
#         tb = (valid["true_label"] != BENIGN).to_numpy()
#         pb = valid["is_attack"].to_numpy().astype(bool)
#         TP, FP = int((tb & pb).sum()), int((~tb & pb).sum())
#         FN, TN = int((tb & ~pb).sum()), int((~tb & ~pb).sum())
#         s["bin"] = {"tp": TP, "fp": FP, "fn": FN, "tn": TN,
#                     "recall": TP / (TP + FN) if TP + FN else 0.0,
#                     "precision": TP / (TP + FP) if TP + FP else 0.0,
#                     "fpr": FP / (FP + TN) if FP + TN else 0.0}
#     return s


# # ============================================================ trang Dashboard: 3 cấp
# def nav_bar(items: list[tuple[str, str, str | None]], current: str):
#     cols = st.columns([1] * len(items) + [6 - len(items) if len(items) < 6 else 1])
#     for i, (label, view, cls) in enumerate(items):
#         if view == "current":
#             cols[i].markdown(f"**› {label}**")
#         else:
#             cols[i].button(label, key=f"nav_{view}_{i}", on_click=go, args=(view, cls))


# def view_overview(res: pd.DataFrame, s: dict, predictor: NIDSPredictor):
#     labeled = "bin" in s
#     st.markdown(f"#### Tổng quan: `{st.session_state['source']}`")
#     if st.session_state.get("source_kind") == "pcap":
#         st.warning(PCAP_NOTE)
#         pi, fdf = st.session_state.get("pcap_info") or {}, st.session_state.get("flows")
#         with st.expander("Thông tin trích đặc trưng từ PCAP"):
#             st.write(f"Đã đọc {vi_int(pi.get('packets_read', 0))} gói, dùng được {vi_int(pi.get('packets_used', 0))} "
#                      f"gói TCP/UDP IPv4, tạo {vi_int(s['n'])} luồng.")
#             if fdf is not None and st.checkbox("Chuẩn bị file CSV đặc trưng đã trích để tải về"):
#                 st.download_button("Tải CSV đặc trưng", fdf.to_csv(index=False).encode("utf-8"),
#                                    file_name="flows_from_pcap.csv", mime="text/csv")
#     if labeled:
#         st.caption("File có cột Label nên có số liệu độ chính xác. Nếu file thuộc dữ liệu đã dùng để train, "
#                    "số liệu sẽ lạc quan hơn kết quả test chính thức (xem trang Hiệu năng mô hình).")

#     c = st.columns(5)
#     with c[0]:
#         kpi("Tổng số luồng", vi_int(s["n"]), "trong file", "#3b82f6")
#     with c[1]:
#         kpi("Benign", vi_int(s["n_ben"]), f"{vi_pct(s['n_ben'] / max(s['n_valid'], 1))} luồng hợp lệ", "#22c55e")
#     with c[2]:
#         kpi("Attack", vi_int(s["n_att"]), f"{vi_pct(s['n_att'] / max(s['n_valid'], 1))} luồng hợp lệ", "#ef4444")
#         st.button("Xem các kiểu tấn công →", key="go_attacks", on_click=go, args=("attacks",),
#                   disabled=s["n_att"] == 0)
#     with c[3]:
#         kpi("Không hợp lệ", vi_int(s["n_invalid"]), "có NaN/Inf, không dự đoán", "#94a3b8")
#     with c[4]:
#         if labeled:
#             b = s["bin"]
#             kpi("Phát hiện tấn công", vi_pct(b["recall"]), f"FPR {vi_pct(b['fpr'], 2)} | bỏ sót {vi_int(b['fn'])}", "#8b5cf6")
#         else:
#             kpi("Kiểu tấn công", len(s["by_class"]), "đã nhận diện trong file", "#8b5cf6")

#     left, right = st.columns([1, 1.5])
#     with left.container(border=True):
#         st.markdown("**Tỷ lệ luồng**")
#         parts = [("Benign", s["n_ben"]), ("Attack", s["n_att"])]
#         if s["n_invalid"]:
#             parts.append(("Không hợp lệ", s["n_invalid"]))
#         st.altair_chart(donut(pd.DataFrame(parts, columns=["kind", "flows"])))
#     with right.container(border=True):
#         st.markdown("**Các kiểu tấn công được phát hiện**")
#         if len(s["by_class"]):
#             st.altair_chart(bar_h(s["by_class"]["flows"]))
#             st.caption("Bấm **Xem các kiểu tấn công** ở thẻ Attack để xem chi tiết từng kiểu.")
#         else:
#             st.success("Không có luồng nào bị báo là tấn công.")

#     a, b = st.columns(2)
#     with a.container(border=True):
#         st.markdown("**Tấn công theo vị trí trong file**")
#         if "timeline" in s:
#             tl = s["timeline"]
#             st.altair_chart(
#                 alt.Chart(tl).mark_bar()
#                 .encode(x=alt.X("bucket:O", title="Vị trí trong file (theo thứ tự luồng)",
#                                 axis=alt.Axis(labels=False, ticks=False)),
#                         y=alt.Y("flows:Q", title="Số luồng tấn công"),
#                         color=alt.Color("prediction:N", scale=color_scale(tl["prediction"]),
#                                         legend=alt.Legend(orient="bottom", title=None)),
#                         tooltip=[alt.Tooltip("prediction:N", title="Kiểu"),
#                                  alt.Tooltip("flows:Q", title="Số luồng", format=",")])
#                 .properties(height=250))
#             st.caption("Thứ tự dòng trong file xấp xỉ thứ tự thời gian.")
#         else:
#             st.caption("Không có tấn công.")
#     with b.container(border=True):
#         st.markdown("**Phân bố điểm nghi ngờ của tầng 1**")
#         if "hist" in s:
#             bars = (alt.Chart(s["hist"]).mark_bar(opacity=0.75)
#                     .encode(x=alt.X("x0:Q", title="Điểm tầng 1 (càng cao càng nghi tấn công)"), x2="x1:Q",
#                             y=alt.Y("count:Q", stack=None, scale=alt.Scale(type="symlog"), title="Số luồng (thang log)"),
#                             color=alt.Color("group:N", scale=alt.Scale(domain=["Benign", "Tấn công"],
#                                                                       range=["#22c55e", "#ef4444"]),
#                                             legend=alt.Legend(orient="bottom", title=None)),
#                             tooltip=[alt.Tooltip("group:N", title="Nhóm"),
#                                      alt.Tooltip("count:Q", title="Số luồng", format=",")]))
#             rule = (alt.Chart(pd.DataFrame({"t": [s["thr"]]})).mark_rule(strokeDash=[5, 4], color="gray")
#                     .encode(x="t:Q"))
#             st.altair_chart((bars + rule).properties(height=250))
#             st.caption("Đường nét đứt là ngưỡng tầng 1. Luồng Benign nằm bên phải ngưỡng là các ca tầng 2 đã sửa.")

#     ips = [k for k in ("top_Source IP", "top_Destination IP") if k in s]
#     if ips:
#         cols = st.columns(len(ips))
#         for col, k in zip(cols, ips):
#             with col.container(border=True):
#                 st.markdown(f"**Top {k[4:]} trong luồng tấn công**")
#                 st.altair_chart(bar_h(s[k]))


# def view_attacks(res: pd.DataFrame, s: dict):
#     nav_bar([("← Tổng quan", "overview", None), ("Tấn công", "current", None)], "attacks")
#     by = s["by_class"]
#     st.markdown(f"### Các kiểu tấn công: {vi_int(s['n_att'])} luồng, {len(by)} kiểu")

#     left, right = st.columns([1.4, 1])
#     with left.container(border=True):
#         st.markdown("**Số luồng theo kiểu tấn công**")
#         st.altair_chart(bar_h(by["flows"]))
#     with right.container(border=True):
#         st.markdown("**Tỷ trọng**")
#         st.altair_chart(donut(by["flows"].rename_axis("kind").reset_index(name="flows")))

#     st.markdown("#### Chọn một kiểu để xem chi tiết")
#     pcls = s.get("pcls")
#     cols = st.columns(3)
#     for i, (cls, r) in enumerate(by.iterrows()):
#         with cols[i % 3]:
#             sub = f"{vi_pct(r['flows'] / s['n_att'])} tổng tấn công"
#             if pcls is not None and cls in pcls.index:
#                 sub += f" | precision trên file {vi_pct(pcls.loc[cls, 'precision'])}"
#             kpi(cls, vi_int(r["flows"]), sub, PALETTE.get(cls, "#ef4444"))
#             st.button("Chi tiết →", key=f"detail_{cls}", on_click=go, args=("detail", cls))


# def view_detail(res: pd.DataFrame, s: dict, cls: str):
#     nav_bar([("← Tổng quan", "overview", None), ("Tấn công", "attacks", None), (cls, "current", None)], "detail")
#     sub = res[res["valid"] & (res["prediction"] == cls)]
#     st.markdown(f"### {cls}")
#     if cls == "Bot":
#         st.warning(BOT_NOTE)
#     if len(sub) == 0:
#         st.info("Không có luồng nào được dự đoán là kiểu này.")
#         return

#     c = st.columns(4)
#     with c[0]:
#         kpi("Số luồng", vi_int(len(sub)), "được dự đoán là kiểu này", PALETTE.get(cls, "#ef4444"))
#     with c[1]:
#         kpi("Tỷ trọng", vi_pct(len(sub) / max(s["n_att"], 1)), "trong tổng luồng tấn công", "#3b82f6")
#     with c[2]:
#         kpi("Điểm tầng 2 trung bình", f"{sub['s2_score'].mean():.2f}", "cao hơn = nhãn chắc hơn", "#8b5cf6")
#     with c[3]:
#         kpi("Điểm tầng 1 trung bình", f"{sub['s1_score'].mean():.2f}", "mức nghi ngờ ban đầu", "#f59e0b")

#     st.markdown("### Khả năng phát hiện chính xác")
#     left, right = st.columns(2)

#     with left.container(border=True):
#         st.markdown("**Hiệu năng mô hình với nhãn này (tập test)**")
#         pc = load_table(f"{TEST_TAG}_per_class.csv", index_col=0)
#         ep = load_table(f"{TEST_TAG}_error_propagation.csv", index_col=0)
#         if pc is not None and cls in pc.index:
#             r = pc.loc[cls]
#             gauge("Precision (dự đoán nhãn này thì đúng bao nhiêu)", r["precision"])
#             gauge("Recall (bắt được bao nhiêu luồng thật)", r["recall"])
#             gauge("F1", r["f1-score"])
#             st.caption(f"Dựa trên {vi_int(r['support'])} luồng thật của lớp này trong tập test.")
#             if ep is not None and cls in ep.index:
#                 e = ep.loc[cls]
#                 d = pd.DataFrame({"kind": ["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"],
#                                   "value": [e["correct"], e["lost_at_s1"], e["wrong_at_s2"]]})
#                 st.altair_chart(
#                     alt.Chart(d).mark_bar()
#                     .encode(x=alt.X("value:Q", stack="zero", title="Tỷ lệ luồng thật của lớp", scale=alt.Scale(domain=[0, 1])),
#                             color=alt.Color("kind:N", sort=["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"],
#                                             scale=alt.Scale(domain=["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"],
#                                                             range=["#22c55e", "#f59e0b", "#ef4444"]),
#                                             legend=alt.Legend(orient="bottom", title=None)),
#                             tooltip=[alt.Tooltip("kind:N", title="Kết quả"),
#                                      alt.Tooltip("value:Q", title="Tỷ lệ", format=".1%")])
#                     .properties(height=90))
#         else:
#             st.info("Chưa có bảng kết quả test cho nhãn này (`reports/tables`).")

#     with right.container(border=True):
#         st.markdown("**Kết quả trên file đang phân tích**")
#         pcls = s.get("pcls")
#         if pcls is not None and cls in pcls.index:
#             r = pcls.loc[cls]
#             gauge("Precision trên file", r["precision"])
#             gauge("Recall trên file", r["recall"])
#             gauge("F1 trên file", r["f1"])
#             st.caption(f"Đúng {vi_int(r['tp'])} | báo nhầm {vi_int(r['fp'])} | bỏ sót {vi_int(r['fn'])} "
#                        f"(số luồng thật của lớp trong file: {vi_int(r['support'])})")
#         else:
#             st.info("File không có cột `Label` nên chưa tính được độ chính xác trên file. "
#                     "Xem hiệu năng trên tập test ở bên trái.")

#     if s.get("cm") is not None and cls in s["cm"].index:
#         cm = s["cm"]
#         a, b = st.columns(2)
#         with a.container(border=True):
#             st.markdown("**Luồng thật của kiểu này bị dự đoán thành gì?**")
#             row = cm.loc[cls]
#             row = row[row > 0]
#             if len(row):
#                 st.altair_chart(bar_h(row))
#             else:
#                 st.caption("Không có.")
#         with b.container(border=True):
#             st.markdown("**Luồng bị dự đoán là kiểu này thực ra là gì?**")
#             col = cm[cls]
#             col = col[col > 0]
#             if len(col):
#                 st.altair_chart(bar_h(col))
#             else:
#                 st.caption("Không có.")

#     a, b = st.columns(2)
#     with a.container(border=True):
#         st.markdown("**Phân bố điểm tầng 2**")
#         ch = hist_chart(sub["s2_score"].to_numpy(dtype=float), "Điểm quyết định tầng 2", PALETTE.get(cls, "#ef4444"))
#         if ch is not None:
#             st.altair_chart(ch)
#     with b.container(border=True):
#         if "Source IP" in sub.columns:
#             st.markdown("**Top Source IP**")
#             st.altair_chart(bar_h(sub["Source IP"].astype(str).value_counts().head(10)))
#         else:
#             st.markdown("**Top Source IP**")
#             st.caption("File không có cột Source IP.")

#     st.markdown("#### Các luồng thuộc kiểu này (điểm tầng 2 cao nhất trước)")
#     show = ["row", "prediction"] + (["true_label"] if "true_label" in sub.columns else []) + \
#            ["s1_score", "s2_score"] + [c for c in ["Flow ID", "Source IP", "Destination IP", "Timestamp"] if c in sub.columns]
#     view = sub.sort_values("s2_score", ascending=False)
#     st.dataframe(view[show].head(300).round(3), hide_index=True)
#     st.download_button(f"Tải tất cả luồng {cls} (CSV)", view[show].to_csv(index=False).encode("utf-8"),
#                        file_name=f"flows_{cls.replace(' ', '_')}.csv", mime="text/csv")


# def page_dashboard(predictor: NIDSPredictor):
#     res, s = st.session_state.get("result"), st.session_state.get("stats")
#     if res is None or s is None:
#         landing()
#         return
#     view, cls = st.session_state.get("nav", ("overview", None))
#     if view == "detail" and (cls is None or cls not in s["by_class"].index):
#         view = "attacks"
#     if view == "attacks" and s["n_att"] == 0:
#         view = "overview"
#     if view == "overview":
#         view_overview(res, s, predictor)
#     elif view == "attacks":
#         view_attacks(res, s)
#     else:
#         view_detail(res, s, cls)


# def landing():
#     st.title("Phát hiện xâm nhập mạng bằng SVM 2 tầng")
#     st.info("Tải file CSV (định dạng CICFlowMeter / CIC-IDS2017) hoặc file PCAP ở thanh bên rồi bấm **Chạy dự đoán**.")
#     sm = load_summary(TEST_TAG)
#     if sm:
#         b = sm["binary"]
#         st.markdown("#### Hiệu năng mô hình trên tập test")
#         c = st.columns(4)
#         with c[0]:
#             kpi("Macro-F1 (tấn công)", f"{sm['macro_f1_attack_only']:.4f}", "10 lớp tấn công, bỏ Rare Attack", "#3b82f6")
#         with c[1]:
#             kpi("FPR cuối", vi_pct(b["fpr"], 2), "tỷ lệ Benign bị báo nhầm", "#22c55e")
#         with c[2]:
#             kpi("Recall nhị phân", vi_pct(b["recall"], 2), "tấn công được phát hiện", "#8b5cf6")
#         with c[3]:
#             kpi("Báo động giả", vi_int(b["fp"]), "trên 419 nghìn luồng Benign", "#f59e0b")


# # ============================================================ trang Danh sách luồng
# def page_flows():
#     st.title("Danh sách luồng")
#     res = st.session_state.get("result")
#     if res is None:
#         st.info("Hãy chạy dự đoán ở thanh bên trước.")
#         return
#     has_true = "true_label" in res.columns
#     options = sorted(res["prediction"].unique())
#     default = [o for o in options if o not in (BENIGN, INVALID)]
#     c1, c2 = st.columns([2, 1])
#     chosen = c1.multiselect("Nhãn dự đoán", options, default=default or options)
#     max_rows = c2.slider("Số dòng hiển thị tối đa", 100, 5000, 500, step=100)

#     view = res[res["prediction"].isin(chosen)]
#     c3, c4, c5 = st.columns(3)
#     if has_true and c3.checkbox("Chỉ luồng dự đoán sai"):
#         view = view[view["true_label"] != view["prediction"]]
#     s1 = view["s1_score"].dropna()
#     if len(s1) > 1 and float(s1.min()) < float(s1.max()):
#         lo, hi = c4.slider("Điểm tầng 1", float(s1.min()), float(s1.max()), (float(s1.min()), float(s1.max())))
#         view = view[view["s1_score"].between(lo, hi) | view["s1_score"].isna()]
#     sort_by = c5.selectbox("Sắp xếp theo", ["s1_score (giảm dần)", "s2_score (giảm dần)", "Thứ tự dòng"])

#     text_cols = [c for c in ["Flow ID", "Source IP", "Destination IP"] if c in view.columns]
#     if text_cols:
#         q = st.text_input("Tìm theo " + " / ".join(text_cols)).strip().casefold()
#         if q:
#             mask = np.zeros(len(view), dtype=bool)
#             for col in text_cols:
#                 mask |= view[col].astype(str).str.casefold().str.contains(q, regex=False).to_numpy()
#             view = view[mask]
#     if sort_by.startswith("s1"):
#         view = view.sort_values("s1_score", ascending=False)
#     elif sort_by.startswith("s2"):
#         view = view.sort_values("s2_score", ascending=False)
#     else:
#         view = view.sort_values("row")

#     st.caption(f"{vi_int(len(view))} luồng khớp bộ lọc, hiển thị {vi_int(min(len(view), max_rows))} dòng đầu.")
#     if "Bot" in chosen:
#         st.warning(BOT_NOTE)
#     show = ["row", "prediction"] + (["true_label"] if has_true else []) + ["s1_score", "s2_pred", "s2_score", "valid"] + \
#            [c for c in ["Flow ID", "Source IP", "Destination IP", "Timestamp"] if c in view.columns]
#     st.dataframe(view[show].head(max_rows).round(4), hide_index=True)
#     st.download_button("Tải kết quả đang lọc (CSV)", view[show].to_csv(index=False).encode("utf-8"),
#                        file_name="flows_filtered.csv", mime="text/csv")


# # ============================================================ trang Hiệu năng mô hình
# def page_model():
#     st.title("Hiệu năng mô hình")
#     s = load_summary(TEST_TAG)
#     if s is None:
#         st.info(f"Chưa có `reports/tables/{TEST_TAG}_summary.json`. Chạy `scripts/run_test.py` trước.")
#         return
#     b = s["binary"]
#     st.caption("Kết quả trên tập test, chạy một lần cho cấu hình đã khóa. Chia ngẫu nhiên 60/20/20.")
#     c = st.columns(4)
#     with c[0]:
#         kpi("Macro-F1 (tấn công)", f"{s['macro_f1_attack_only']:.4f}", "bỏ Rare Attack", "#3b82f6")
#     with c[1]:
#         kpi("FPR cuối", vi_pct(b["fpr"], 2), f"{vi_int(b['fp'])} báo động giả", "#22c55e")
#     with c[2]:
#         kpi("Recall nhị phân", vi_pct(b["recall"], 2), f"bỏ sót {vi_int(b['fn'])} luồng", "#8b5cf6")
#     with c[3]:
#         kpi("Precision nhị phân", vi_pct(b["precision"], 2), "", "#f59e0b")

#     flat = load_summary(FLAT_TAG)
#     pc = load_table(f"{TEST_TAG}_per_class.csv", index_col=0)
#     ep = load_table(f"{TEST_TAG}_error_propagation.csv", index_col=0)
#     cm = load_table(f"{TEST_TAG}_confusion.csv", index_col=0)

#     left, right = st.columns(2)
#     with left.container(border=True):
#         st.markdown("**Precision / Recall / F1 từng lớp**")
#         if pc is not None:
#             m = pc[["precision", "recall", "f1-score"]].rename_axis("cls").reset_index() \
#                 .melt(id_vars="cls", var_name="metric", value_name="value")
#             st.altair_chart(
#                 alt.Chart(m).mark_bar()
#                 .encode(x=alt.X("cls:N", sort=None, title=None), xOffset="metric:N",
#                         y=alt.Y("value:Q", scale=alt.Scale(domain=[0, 1]), title=None),
#                         color=alt.Color("metric:N", legend=alt.Legend(orient="bottom", title=None)),
#                         tooltip=["cls", "metric", alt.Tooltip("value:Q", format=".3f")])
#                 .properties(height=300))
#     with right.container(border=True):
#         st.markdown("**Mất ở tầng nào?**")
#         if ep is not None:
#             m = ep[["correct", "lost_at_s1", "wrong_at_s2"]].rename_axis("cls").reset_index() \
#                 .melt(id_vars="cls", var_name="kind", value_name="value")
#             m["kind"] = m["kind"].map({"correct": "Đúng", "lost_at_s1": "Mất ở tầng 1", "wrong_at_s2": "Sai ở tầng 2"})
#             order = ["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"]
#             st.altair_chart(
#                 alt.Chart(m).mark_bar()
#                 .encode(y=alt.Y("cls:N", sort=None, title=None), x=alt.X("value:Q", stack="zero", title="Tỷ lệ"),
#                         color=alt.Color("kind:N", sort=order,
#                                         scale=alt.Scale(domain=order, range=["#22c55e", "#f59e0b", "#ef4444"]),
#                                         legend=alt.Legend(orient="bottom", title=None)),
#                         tooltip=["cls", "kind", alt.Tooltip("value:Q", format=".3f")])
#                 .properties(height=300))

#     if flat:
#         fb = flat["binary"]
#         cmp_ = pd.DataFrame({
#             "2 tầng": [s["macro_f1_attack_only"], b["fpr"], b["recall"], int(b["fp"])],
#             "Flat (1 tầng)": [flat["macro_f1_attack_only"], fb["fpr"], fb["recall"], int(fb["fp"])]},
#             index=["Macro-F1 (tấn công)", "FPR", "Recall nhị phân", "Báo động giả"])
#         with st.container(border=True):
#             st.markdown("**So với mô hình flat (1 tầng, Linear SVM)**")
#             st.dataframe(cmp_.round(4))

#     if cm is not None:
#         with st.container(border=True):
#             st.markdown("**Ma trận nhầm lẫn (test)**")
#             norm = st.checkbox("Chuẩn hóa theo hàng (tỷ lệ)", value=True, key="ov_norm")
#             fig = plot_confusion(cm, norm)
#             st.pyplot(fig)
#             plt.close(fig)

#     abl = load_table("ablation_val_summary.csv", index_col=0)
#     if abl is not None:
#         with st.expander("Ablation bộ đặc trưng (validation)"):
#             cols = [c for c in ["n_features", "macro_f1_attack", "d_macro_f1_vs_full", "recall_binary", "fpr",
#                                 "false_alarms", "bot_f1", "web_attack_f1"] if c in abl.columns]
#             st.dataframe(abl[cols].round(4))
#     tv = load_table("temporal_vs_random.csv", index_col=0)
#     if tv is not None:
#         with st.expander("Chia theo thời gian so với chia ngẫu nhiên"):
#             st.dataframe(tv.round(3))
#     with st.expander("Hạn chế đã biết"):
#         st.markdown(
#             "- Bot là lớp yếu nhất (recall khoảng 0,65, precision khoảng 0,61).\n"
#             "- Rare Attack (Infiltration, Heartbleed) chỉ khoảng 9 mẫu mỗi tập, không có ý nghĩa thống kê.\n"
#             "- Dữ liệu mô phỏng, mỗi tấn công nằm trong một ngày thu thập. Chia theo thời gian làm macro-F1 giảm.\n"
#             "- Đặc trưng gắn với CICFlowMeter của CIC-IDS2017, CSV từ công cụ khác có thể cho kết quả sai mà không báo lỗi.")


# # ============================================================ thanh bên + điều phối
# def sidebar(predictor: NIDSPredictor) -> str:
#     st.sidebar.title("🛡️ NIDS")
#     st.sidebar.caption("SVM 2 tầng | CIC-IDS2017")
#     page = st.sidebar.radio("Trang", ["Dashboard", "Danh sách luồng", "Hiệu năng mô hình"], key="page")

#     st.sidebar.divider()
#     st.sidebar.markdown("**Dữ liệu**")
#     up = st.sidebar.file_uploader("Tải file CSV hoặc PCAP", type=["csv", "pcap", "pcapng"])
#     st.sidebar.caption(f"CSV: đúng cột CIC-IDS2017. PCAP (thử nghiệm): tự trích đặc trưng, tối đa {PCAP_MAX_MB} MB.")
#     demo = None
#     if DEMO_DIR.exists():
#         files = sorted(p for p in DEMO_DIR.iterdir() if p.suffix.lower() in (".csv",) + PCAP_EXT)
#         if files:
#             pick = st.sidebar.selectbox("Hoặc chọn file mẫu", ["(không dùng)"] + [f.name for f in files], key="demo_pick")
#             demo = None if pick == "(không dùng)" else DEMO_DIR / pick
#     run = st.sidebar.button("Chạy dự đoán", type="primary", key="run", disabled=(up is None and demo is None))

#     if run:
#         t0 = time.time()
#         try:
#             if up is not None:
#                 name, size, is_pcap = up.name, up.size, up.name.lower().endswith(PCAP_EXT)
#             else:
#                 name, size, is_pcap = demo.name, demo.stat().st_size, demo.suffix.lower() in PCAP_EXT
#             flows = info = None
#             if is_pcap:
#                 if size > PCAP_MAX_MB * 1024 * 1024:
#                     raise InputError(f"File PCAP {size / 1e6:.0f} MB vượt giới hạn {PCAP_MAX_MB} MB. "
#                                      "Hãy cắt nhỏ file hoặc tăng PCAP_MAX_MB trong dashboard/app.py.")
#                 path = save_upload(up) if up is not None else demo
#                 try:
#                     res, flows, info = run_pcap_prediction(path, predictor)
#                 finally:
#                     if up is not None:
#                         path.unlink(missing_ok=True)
#             elif up is not None:
#                 up.seek(0)
#                 res = run_prediction(up, up.size, predictor)
#             else:
#                 with open(demo, "rb") as f:
#                     res = run_prediction(f, size, predictor)
#             st.session_state.update(result=res, stats=compute_stats(res, predictor.threshold), source=name,
#                                     secs=time.time() - t0, nav=("overview", None),
#                                     source_kind="pcap" if is_pcap else "csv", flows=flows, pcap_info=info)
#         except MissingColumnsError as e:
#             st.error(str(e))
#             with st.expander("Danh sách đầy đủ cột bị thiếu"):
#                 st.write(e.missing)
#         except InputError as e:
#             st.error(str(e))

#     if st.session_state.get("result") is not None:
#         st.sidebar.caption(f"Đang xem: {st.session_state['source']} ({st.session_state['secs']:.0f} giây)")

#     st.sidebar.divider()
#     m1 = load_json("models/stage1_binary/meta.json") or {}
#     m2 = load_json("models/stage2_multiclass/meta.json") or {}
#     with st.sidebar.expander("Thông tin mô hình"):
#         st.markdown(f"**Feature set:** `{predictor.feature_set}`  \n**Ngưỡng tầng 1:** `{predictor.threshold:.4f}`")
#         st.markdown("**Tầng 1**")
#         st.json(m1.get("params", {}), expanded=False)
#         st.markdown("**Tầng 2**")
#         st.json(m2.get("params", {}), expanded=False)
#     with st.sidebar.expander(f"Cột bắt buộc ({len(predictor.required)})"):
#         st.write(predictor.required)
#     st.sidebar.download_button("Tải danh sách cột (CSV mẫu)", (",".join(predictor.required) + "\n").encode("utf-8"),
#                                file_name="required_columns.csv", mime="text/csv")
#     return page


# def main():
#     try:
#         predictor = get_predictor()
#     except Exception as e:
#         st.error(f"Không nạp được mô hình: {e}")
#         st.info("Kiểm tra đã train xong và có `models/stage1_binary/`, `models/stage2_multiclass/`, "
#                 "`data/processed/<feature_set>/common/preprocessing.pkl`.")
#         st.stop()
#     page = sidebar(predictor)
#     if page == "Dashboard":
#         page_dashboard(predictor)
#     elif page == "Danh sách luồng":
#         page_flows()
#     else:
#         page_model()


# main()




"""Dashboard Streamlit cho NIDS 2 tầng (SVM) trên CIC-IDS2017.

Chạy từ thư mục gốc dự án:   streamlit run dashboard/app.py

Trang "Dashboard" có 3 cấp, bấm nút để đi sâu dần:
    Tổng quan  ->  Các kiểu tấn công  ->  Chi tiết một kiểu tấn công

Trang "So sánh bộ dựng luồng" dùng khi chọn dựng luồng bằng CẢ HAI bộ (tự cài và
thư viện cicflowmeter) trên cùng một PCAP, để xem hai bộ có ra kết quả khác nhau không.
"""
from __future__ import annotations

import html
import json
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import altair as alt
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import streamlit as st
from sklearn.metrics import confusion_matrix

from src.predict import (BENIGN, INVALID, InputError, MissingColumnsError,
                         NIDSPredictor)

try:                                             # bộ dựng luồng tự cài là tùy chọn
    from src.pcap_to_flows import extract_flows, to_model_columns
    PCAP_MODULE = True
except ImportError:
    PCAP_MODULE = False

try:                                             # bộ dựng luồng bằng thư viện cicflowmeter, cũng tùy chọn
    from src.pcap_to_flows_cic import extract_flows_cicflowmeter
    CIC_MODULE = True
except ImportError:
    CIC_MODULE = False

st.set_page_config(page_title="NIDS Dashboard", page_icon="🛡️", layout="wide")

TABLES = ROOT / "reports" / "tables"
DEMO_DIR = ROOT / "data" / "demo"
FLOW_RUNS_DIR = ROOT / "data" / "flow_extraction_runs"   # mọi CSV luồng dựng từ PCAP được lưu ở đây
TEST_TAG, FLAT_TAG = "two_stage_test_final_v1", "flat_test_final_v1"
CHUNK = 100_000
PCAP_EXT = (".pcap", ".pcapng")
PCAP_MAX_MB = 200          # giới hạn dung lượng PCAP tải lên (đổi nếu cần)
PCAP_NOTE = ("Dữ liệu này được trích đặc trưng tự động từ PCAP, **chưa đối chiếu với CICFlowMeter gốc**. "
             "Kết quả chỉ mang tính tham khảo. File PCAP không có nhãn thật nên không có số độ chính xác.")
BOT_NOTE = ("Nhãn **Bot** kém tin cậy: trên tập test precision khoảng 0,61 và recall khoảng 0,65. "
            "Nên xem là cảnh báo cần kiểm tra thêm.")

BUILDER_LABEL = {"custom": "Tự cài (pcap_to_flows.py)", "cicflowmeter": "cicflowmeter (thư viện)"}
_BUILDER_CHOICES = []
if PCAP_MODULE:
    _BUILDER_CHOICES.append(BUILDER_LABEL["custom"])
if CIC_MODULE:
    _BUILDER_CHOICES.append(BUILDER_LABEL["cicflowmeter"])
if PCAP_MODULE and CIC_MODULE:
    _BUILDER_CHOICES.append("Cả hai (so sánh)")
_BUILDER_KEY = {BUILDER_LABEL["custom"]: "custom", BUILDER_LABEL["cicflowmeter"]: "cicflowmeter",
               "Cả hai (so sánh)": "both"}

PALETTE = {
    "BENIGN": "#22c55e", "Benign": "#22c55e", "Attack": "#ef4444", "Không hợp lệ": "#94a3b8",
    "Bot": "#a855f7", "DDoS": "#ef4444", "DoS GoldenEye": "#f97316", "DoS Hulk": "#dc2626",
    "DoS Slowhttptest": "#f59e0b", "DoS slowloris": "#eab308", "FTP-Patator": "#3b82f6",
    "PortScan": "#06b6d4", "SSH-Patator": "#6366f1", "Web Attack": "#ec4899",
    "Rare Attack": "#14b8a6", "Unknown Attack": "#64748b", INVALID: "#94a3b8",
}

st.markdown("""<style>
.kpi{background:rgba(128,128,128,.10);border-radius:10px;padding:14px 18px;margin-bottom:8px;
     border-left:6px solid #3b82f6}
.kpi-t{font-size:.85rem;opacity:.75}
.kpi-v{font-size:1.9rem;font-weight:700;line-height:1.25}
.kpi-s{font-size:.8rem;opacity:.65;min-height:1.1em}
</style>""", unsafe_allow_html=True)


# ============================================================ tiện ích chung
def vi_int(x) -> str:
    return f"{int(x):,}".replace(",", ".")


def vi_pct(x: float, nd: int = 1) -> str:
    return f"{x * 100:.{nd}f}%".replace(".", ",")


def kpi(title, value, sub="", color="#3b82f6"):
    st.markdown(
        f'<div class="kpi" style="border-left-color:{color}">'
        f'<div class="kpi-t">{html.escape(str(title))}</div>'
        f'<div class="kpi-v">{html.escape(str(value))}</div>'
        f'<div class="kpi-s">{html.escape(str(sub))}</div></div>', unsafe_allow_html=True)


def gauge(label: str, value: float):
    st.progress(float(min(max(value, 0.0), 1.0)), text=f"{label}: {vi_pct(value)}")


def go(view: str, cls: str | None = None):
    st.session_state["nav"] = (view, cls)


def color_scale(cats) -> alt.Scale:
    cats = list(dict.fromkeys(cats))
    return alt.Scale(domain=cats, range=[PALETTE.get(c, "#3b82f6") for c in cats])


def load_json(rel: str):
    p = ROOT / rel
    return json.load(open(p, encoding="utf-8")) if p.exists() else None


def load_table(name: str, **kw):
    p = TABLES / name
    return pd.read_csv(p, **kw) if p.exists() else None


def load_summary(tag: str):
    p = TABLES / f"{tag}_summary.json"
    return json.load(open(p, encoding="utf-8")) if p.exists() else None


@st.cache_resource(show_spinner="Đang nạp mô hình...")
def get_predictor() -> NIDSPredictor:
    return NIDSPredictor()


# ============================================================ biểu đồ
def donut(df: pd.DataFrame) -> alt.Chart:
    return (alt.Chart(df).mark_arc(innerRadius=55)
            .encode(theta=alt.Theta("flows:Q"),
                    color=alt.Color("kind:N", scale=color_scale(df["kind"]),
                                    legend=alt.Legend(orient="bottom", title=None)),
                    tooltip=[alt.Tooltip("kind:N", title="Loại"),
                             alt.Tooltip("flows:Q", title="Số luồng", format=",")])
            .properties(height=250))


def bar_h(series: pd.Series, xtitle: str = "Số luồng") -> alt.Chart:
    df = series.rename_axis("kind").reset_index(name="flows")
    return (alt.Chart(df).mark_bar()
            .encode(y=alt.Y("kind:N", sort="-x", title=None),
                    x=alt.X("flows:Q", title=xtitle),
                    color=alt.Color("kind:N", scale=color_scale(df["kind"]), legend=None),
                    tooltip=[alt.Tooltip("kind:N", title="Loại"),
                             alt.Tooltip("flows:Q", title="Số luồng", format=",")])
            .properties(height=max(120, 30 * len(df) + 30)))


def hist_chart(values: np.ndarray, xtitle: str, color: str = "#3b82f6", bins: int = 30):
    values = values[np.isfinite(values)]
    if len(values) == 0:
        return None
    cnt, edges = np.histogram(values, bins=bins)
    df = pd.DataFrame({"x0": edges[:-1], "x1": edges[1:], "count": cnt})
    return (alt.Chart(df).mark_bar(color=color)
            .encode(x=alt.X("x0:Q", title=xtitle), x2="x1:Q", y=alt.Y("count:Q", title="Số luồng"),
                    tooltip=[alt.Tooltip("count:Q", title="Số luồng", format=",")])
            .properties(height=220))


def plot_confusion(cm: pd.DataFrame, normalize: bool):
    data = cm.to_numpy(dtype=float)
    if normalize:
        data = data / np.clip(data.sum(axis=1, keepdims=True), 1, None)
    n = len(cm)
    fig, ax = plt.subplots(figsize=(max(7, n * 0.75), max(6, n * 0.65)))
    im = ax.imshow(data, cmap="Blues", vmin=0, vmax=1 if normalize else None)
    ax.set_xticks(range(n)); ax.set_xticklabels(cm.columns, rotation=60, ha="right")
    ax.set_yticks(range(n)); ax.set_yticklabels(cm.index)
    ax.set_xlabel("Dự đoán"); ax.set_ylabel("Thực tế")
    top = data.max() if data.size else 1
    for i in range(n):
        for j in range(n):
            v = data[i, j]
            if (normalize and v < 0.005) or (not normalize and v == 0):
                continue
            ax.text(j, i, f"{v:.2f}" if normalize else f"{int(v):,}", ha="center", va="center",
                    fontsize=8, color="white" if v > 0.55 * top else "black")
    fig.colorbar(im, ax=ax, fraction=0.04)
    fig.tight_layout()
    return fig


# ============================================================ dự đoán + thống kê
def run_prediction(fileobj, size: int, predictor: NIDSPredictor) -> pd.DataFrame:
    parts, offset = [], 0
    total = max(int(size), 1)
    bar = st.progress(0.0, text="Đang đọc file...")
    try:
        for chunk in pd.read_csv(fileobj, encoding="latin-1", low_memory=False, chunksize=CHUNK):
            chunk = chunk.dropna(how="all")
            if len(chunk) == 0:
                continue
            parts.append(predictor.predict(chunk, row_offset=offset))
            offset += len(chunk)
            try:
                frac = min(fileobj.tell() / total, 0.99)
            except Exception:
                frac = 0.0
            bar.progress(frac, text=f"Đã xử lý {vi_int(offset)} luồng...")
    except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError) as e:
        raise InputError(f"Không đọc được file CSV: {e}") from e
    finally:
        bar.empty()
    if not parts:
        raise InputError("File rỗng, không có dòng dữ liệu nào.")
    return pd.concat(parts, ignore_index=True)


def predict_dataframe(df: pd.DataFrame, predictor: NIDSPredictor) -> pd.DataFrame:
    """Dự đoán một DataFrame đặc trưng theo khối, có thanh tiến trình."""
    parts, n = [], len(df)
    bar = st.progress(0.0, text="Đang dự đoán...")
    try:
        for i in range(0, n, CHUNK):
            parts.append(predictor.predict(df.iloc[i:i + CHUNK], row_offset=i))
            bar.progress(min((i + CHUNK) / n, 1.0), text=f"Đã dự đoán {vi_int(min(i + CHUNK, n))}/{vi_int(n)} luồng...")
    finally:
        bar.empty()
    return pd.concat(parts, ignore_index=True)


def save_upload(up) -> Path:
    """Ghi file tải lên ra file tạm (bộ đọc PCAP cần đường dẫn)."""
    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=Path(up.name).suffix.lower() or ".pcap")
    with tmp:
        tmp.write(up.getbuffer())
    return Path(tmp.name)


# ---------------------------------------------------------------- dựng luồng + lưu CSV
def _save_flow_csv(df: pd.DataFrame, source_name: str, builder: str) -> Path:
    """Lưu CSV luồng vừa dựng vào FLOW_RUNS_DIR, để so sánh/kiểm tra sau này.
    Tên file: <timestamp>__<tên pcap gốc>__<bộ dựng luồng>.csv — mọi lần chạy đều được giữ lại,
    không bị ghi đè, kể cả khi dựng cùng một PCAP nhiều lần."""
    FLOW_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    stem = Path(source_name).stem
    out = FLOW_RUNS_DIR / f"{ts}__{stem}__{builder}.csv"
    df.to_csv(out, index=False)
    return out


def build_flows(path: Path, builder: str, predictor: NIDSPredictor, source_name: str, status) -> tuple[pd.DataFrame, dict, Path]:
    """Dựng luồng từ một PCAP bằng MỘT bộ dựng luồng ('custom' hoặc 'cicflowmeter'),
    đổi cột cho khớp mô hình, lưu CSV, và trả (flows_df, info, saved_path)."""
    if builder == "custom":
        if not PCAP_MODULE:
            raise InputError("Thiếu module `src/pcap_to_flows.py`.")
        try:
            flows = extract_flows(path, progress=lambda n, f: status.info(
                f"[Tự cài] Đang đọc PCAP: {vi_int(n)} gói, đã tạo {vi_int(f)} luồng..."))
        except ImportError as e:
            raise InputError("Thiếu thư viện đọc PCAP, chạy: `python -m pip install dpkt`") from e
        except Exception as e:
            raise InputError(f"[Tự cài] Không đọc được file PCAP: {e}") from e
        info = dict(flows.attrs)
        if flows.empty:
            raise InputError("[Tự cài] Không tạo được luồng nào. Cần ít nhất 2 gói TCP/UDP IPv4 cùng một luồng "
                             f"(đã đọc {vi_int(info.get('packets_read', 0))} gói).")
    elif builder == "cicflowmeter":
        if not CIC_MODULE:
            raise InputError("Thiếu module `src/pcap_to_flows_cic.py` hoặc thư viện `cicflowmeter` chưa cài "
                             "(`pip install cicflowmeter`).")
        status.info("[cicflowmeter] Đang chạy thư viện cicflowmeter...")
        try:
            flows, info = extract_flows_cicflowmeter(path)
        except Exception as e:
            raise InputError(f"[cicflowmeter] Lỗi khi dựng luồng: {e}") from e
        if flows.empty:
            raise InputError("[cicflowmeter] Không tạo được luồng nào từ PCAP này.")
        if info.get("missing_lib_columns"):
            status.warning(f"[cicflowmeter] {len(info['missing_lib_columns'])} cột thư viện không xuất ra, "
                           "đã điền 0 — xem chi tiết ở phần Thông tin trích đặc trưng.")
    else:
        raise InputError(f"Bộ dựng luồng không hợp lệ: {builder!r}")

    flows, missing = to_model_columns(flows, predictor.required)
    if missing:
        raise MissingColumnsError(missing)
    t = pd.to_datetime(flows["Timestamp"], format="%d/%m/%Y %H:%M:%S", errors="coerce")
    flows = flows.assign(_t=t).sort_values("_t", kind="stable").drop(columns="_t").reset_index(drop=True)
    saved = _save_flow_csv(flows, source_name, builder)
    return flows, info, saved


def run_pcap_prediction(path: Path, predictor: NIDSPredictor, builder: str, source_name: str) -> dict:
    """PCAP -> (một hoặc cả hai bộ dựng luồng) -> dự đoán.
    Trả {tên_bộ: (res, flows, info, saved_path)}; builder="both" chạy cả hai tuần tự trên cùng PCAP."""
    status = st.empty()
    builders = ["custom", "cicflowmeter"] if builder == "both" else [builder]
    out = {}
    try:
        for b in builders:
            flows, info, saved = build_flows(path, b, predictor, source_name, status)
            res = predict_dataframe(flows, predictor)
            out[b] = (res, flows, info, saved)
    finally:
        status.empty()
    return out


def compute_stats(res: pd.DataFrame, thr: float) -> dict:
    """Tính một lần sau khi dự đoán, các lần bấm nút sau chỉ đọc lại."""
    valid = res[res["valid"]]
    att = valid[valid["is_attack"]]
    s = {"n": len(res), "n_valid": len(valid), "n_invalid": len(res) - len(valid),
         "n_att": len(att), "n_ben": len(valid) - len(att), "thr": thr}
    s["by_class"] = (att.groupby("prediction")
                     .agg(flows=("row", "size"), conf_mean=("s2_score", "mean"), s1_mean=("s1_score", "mean"))
                     .sort_values("flows", ascending=False))

    if len(valid):                                   # histogram điểm tầng 1
        lo, hi = np.percentile(valid["s1_score"], [0.5, 99.5])
        hi = hi if hi > lo else lo + 1.0
        edges = np.linspace(lo, hi, 41)
        rows = []
        for name, sub in [("Benign", valid[~valid["is_attack"]]), ("Tấn công", att)]:
            cnt, _ = np.histogram(np.clip(sub["s1_score"], lo, hi), bins=edges)
            rows += [{"x0": edges[i], "x1": edges[i + 1], "count": int(cnt[i]), "group": name}
                     for i in range(len(cnt))]
        s["hist"] = pd.DataFrame(rows)

    n = max(len(res), 1)                             # diễn biến theo vị trí trong file
    nb = int(min(60, max(10, n // 500)))
    if len(att):
        tl = att.assign(bucket=(att["row"].to_numpy() * nb) // n)
        s["timeline"] = tl.groupby(["bucket", "prediction"]).size().reset_index(name="flows")
    for col in ("Source IP", "Destination IP"):
        if col in att.columns and len(att):
            s["top_" + col] = att[col].astype(str).value_counts().head(10)

    if "true_label" in valid.columns and len(valid):  # có nhãn thật
        labels = sorted(set(valid["true_label"]) | set(valid["prediction"]))
        cm = pd.DataFrame(confusion_matrix(valid["true_label"], valid["prediction"], labels=labels),
                          index=labels, columns=labels)
        tp = np.diag(cm.to_numpy()).astype(float)
        fp = cm.sum(axis=0).to_numpy() - tp
        fn = cm.sum(axis=1).to_numpy() - tp
        prec = np.divide(tp, tp + fp, out=np.zeros(len(tp)), where=(tp + fp) > 0)
        rec = np.divide(tp, tp + fn, out=np.zeros(len(tp)), where=(tp + fn) > 0)
        f1 = np.divide(2 * prec * rec, prec + rec, out=np.zeros(len(tp)), where=(prec + rec) > 0)
        s["cm"] = cm
        s["pcls"] = pd.DataFrame({"precision": prec, "recall": rec, "f1": f1, "support": tp + fn,
                                  "tp": tp, "fp": fp, "fn": fn}, index=labels)
        tb = (valid["true_label"] != BENIGN).to_numpy()
        pb = valid["is_attack"].to_numpy().astype(bool)
        TP, FP = int((tb & pb).sum()), int((~tb & pb).sum())
        FN, TN = int((tb & ~pb).sum()), int((~tb & ~pb).sum())
        s["bin"] = {"tp": TP, "fp": FP, "fn": FN, "tn": TN,
                    "recall": TP / (TP + FN) if TP + FN else 0.0,
                    "precision": TP / (TP + FP) if TP + FP else 0.0,
                    "fpr": FP / (FP + TN) if FP + TN else 0.0}
    return s


# ============================================================ trang Dashboard: 3 cấp
def nav_bar(items: list[tuple[str, str, str | None]], current: str):
    cols = st.columns([1] * len(items) + [6 - len(items) if len(items) < 6 else 1])
    for i, (label, view, cls) in enumerate(items):
        if view == "current":
            cols[i].markdown(f"**› {label}**")
        else:
            cols[i].button(label, key=f"nav_{view}_{i}", on_click=go, args=(view, cls))


def view_overview(res: pd.DataFrame, s: dict, predictor: NIDSPredictor):
    labeled = "bin" in s
    st.markdown(f"#### Tổng quan: `{st.session_state['source']}`")
    if st.session_state.get("source_kind") == "pcap":
        st.warning(PCAP_NOTE)
        pi, fdf = st.session_state.get("pcap_info") or {}, st.session_state.get("flows")
        builder_used = st.session_state.get("builder_used")
        with st.expander("Thông tin trích đặc trưng từ PCAP"):
            if builder_used:
                st.write(f"Bộ dựng luồng: **{BUILDER_LABEL.get(builder_used, builder_used)}**.")
            if pi.get("packets_read") is not None:
                st.write(f"Đã đọc {vi_int(pi.get('packets_read', 0))} gói, dùng được {vi_int(pi.get('packets_used', 0))} "
                         f"gói TCP/UDP IPv4, tạo {vi_int(s['n'])} luồng.")
            else:
                st.write(f"Đã tạo {vi_int(s['n'])} luồng. Thư viện cicflowmeter không báo số gói đã đọc.")
            if pi.get("missing_lib_columns"):
                st.caption(f"Cột thư viện không xuất ra (đã điền 0): {', '.join(pi['missing_lib_columns'])}")
            flow_csv = st.session_state.get("flow_csv_path")
            if flow_csv:
                st.caption(f"CSV luồng đã lưu: `{Path(flow_csv).name}` (thư mục `{FLOW_RUNS_DIR}`).")
            if st.session_state.get("pcap_compare"):
                st.info("Đã dựng luồng bằng cả hai bộ trên PCAP này — xem trang **So sánh bộ dựng luồng** ở thanh bên.")
            if fdf is not None and st.checkbox("Chuẩn bị file CSV đặc trưng đã trích để tải về"):
                st.download_button("Tải CSV đặc trưng", fdf.to_csv(index=False).encode("utf-8"),
                                   file_name="flows_from_pcap.csv", mime="text/csv")
    if labeled:
        st.caption("File có cột Label nên có số liệu độ chính xác. Nếu file thuộc dữ liệu đã dùng để train, "
                   "số liệu sẽ lạc quan hơn kết quả test chính thức (xem trang Hiệu năng mô hình).")

    c = st.columns(5)
    with c[0]:
        kpi("Tổng số luồng", vi_int(s["n"]), "trong file", "#3b82f6")
    with c[1]:
        kpi("Benign", vi_int(s["n_ben"]), f"{vi_pct(s['n_ben'] / max(s['n_valid'], 1))} luồng hợp lệ", "#22c55e")
    with c[2]:
        kpi("Attack", vi_int(s["n_att"]), f"{vi_pct(s['n_att'] / max(s['n_valid'], 1))} luồng hợp lệ", "#ef4444")
        st.button("Xem các kiểu tấn công →", key="go_attacks", on_click=go, args=("attacks",),
                  disabled=s["n_att"] == 0)
    with c[3]:
        kpi("Không hợp lệ", vi_int(s["n_invalid"]), "có NaN/Inf, không dự đoán", "#94a3b8")
    with c[4]:
        if labeled:
            b = s["bin"]
            kpi("Phát hiện tấn công", vi_pct(b["recall"]), f"FPR {vi_pct(b['fpr'], 2)} | bỏ sót {vi_int(b['fn'])}", "#8b5cf6")
        else:
            kpi("Kiểu tấn công", len(s["by_class"]), "đã nhận diện trong file", "#8b5cf6")

    left, right = st.columns([1, 1.5])
    with left.container(border=True):
        st.markdown("**Tỷ lệ luồng**")
        parts = [("Benign", s["n_ben"]), ("Attack", s["n_att"])]
        if s["n_invalid"]:
            parts.append(("Không hợp lệ", s["n_invalid"]))
        st.altair_chart(donut(pd.DataFrame(parts, columns=["kind", "flows"])))
    with right.container(border=True):
        st.markdown("**Các kiểu tấn công được phát hiện**")
        if len(s["by_class"]):
            st.altair_chart(bar_h(s["by_class"]["flows"]))
            st.caption("Bấm **Xem các kiểu tấn công** ở thẻ Attack để xem chi tiết từng kiểu.")
        else:
            st.success("Không có luồng nào bị báo là tấn công.")

    a, b = st.columns(2)
    with a.container(border=True):
        st.markdown("**Tấn công theo vị trí trong file**")
        if "timeline" in s:
            tl = s["timeline"]
            st.altair_chart(
                alt.Chart(tl).mark_bar()
                .encode(x=alt.X("bucket:O", title="Vị trí trong file (theo thứ tự luồng)",
                                axis=alt.Axis(labels=False, ticks=False)),
                        y=alt.Y("flows:Q", title="Số luồng tấn công"),
                        color=alt.Color("prediction:N", scale=color_scale(tl["prediction"]),
                                        legend=alt.Legend(orient="bottom", title=None)),
                        tooltip=[alt.Tooltip("prediction:N", title="Kiểu"),
                                 alt.Tooltip("flows:Q", title="Số luồng", format=",")])
                .properties(height=250))
            st.caption("Thứ tự dòng trong file xấp xỉ thứ tự thời gian.")
        else:
            st.caption("Không có tấn công.")
    with b.container(border=True):
        st.markdown("**Phân bố điểm nghi ngờ của tầng 1**")
        if "hist" in s:
            bars = (alt.Chart(s["hist"]).mark_bar(opacity=0.75)
                    .encode(x=alt.X("x0:Q", title="Điểm tầng 1 (càng cao càng nghi tấn công)"), x2="x1:Q",
                            y=alt.Y("count:Q", stack=None, scale=alt.Scale(type="symlog"), title="Số luồng (thang log)"),
                            color=alt.Color("group:N", scale=alt.Scale(domain=["Benign", "Tấn công"],
                                                                      range=["#22c55e", "#ef4444"]),
                                            legend=alt.Legend(orient="bottom", title=None)),
                            tooltip=[alt.Tooltip("group:N", title="Nhóm"),
                                     alt.Tooltip("count:Q", title="Số luồng", format=",")]))
            rule = (alt.Chart(pd.DataFrame({"t": [s["thr"]]})).mark_rule(strokeDash=[5, 4], color="gray")
                    .encode(x="t:Q"))
            st.altair_chart((bars + rule).properties(height=250))
            st.caption("Đường nét đứt là ngưỡng tầng 1. Luồng Benign nằm bên phải ngưỡng là các ca tầng 2 đã sửa.")

    ips = [k for k in ("top_Source IP", "top_Destination IP") if k in s]
    if ips:
        cols = st.columns(len(ips))
        for col, k in zip(cols, ips):
            with col.container(border=True):
                st.markdown(f"**Top {k[4:]} trong luồng tấn công**")
                st.altair_chart(bar_h(s[k]))


def view_attacks(res: pd.DataFrame, s: dict):
    nav_bar([("← Tổng quan", "overview", None), ("Tấn công", "current", None)], "attacks")
    by = s["by_class"]
    st.markdown(f"### Các kiểu tấn công: {vi_int(s['n_att'])} luồng, {len(by)} kiểu")

    left, right = st.columns([1.4, 1])
    with left.container(border=True):
        st.markdown("**Số luồng theo kiểu tấn công**")
        st.altair_chart(bar_h(by["flows"]))
    with right.container(border=True):
        st.markdown("**Tỷ trọng**")
        st.altair_chart(donut(by["flows"].rename_axis("kind").reset_index(name="flows")))

    st.markdown("#### Chọn một kiểu để xem chi tiết")
    pcls = s.get("pcls")
    cols = st.columns(3)
    for i, (cls, r) in enumerate(by.iterrows()):
        with cols[i % 3]:
            sub = f"{vi_pct(r['flows'] / s['n_att'])} tổng tấn công"
            if pcls is not None and cls in pcls.index:
                sub += f" | precision trên file {vi_pct(pcls.loc[cls, 'precision'])}"
            kpi(cls, vi_int(r["flows"]), sub, PALETTE.get(cls, "#ef4444"))
            st.button("Chi tiết →", key=f"detail_{cls}", on_click=go, args=("detail", cls))


def view_detail(res: pd.DataFrame, s: dict, cls: str):
    nav_bar([("← Tổng quan", "overview", None), ("Tấn công", "attacks", None), (cls, "current", None)], "detail")
    sub = res[res["valid"] & (res["prediction"] == cls)]
    st.markdown(f"### {cls}")
    if cls == "Bot":
        st.warning(BOT_NOTE)
    if len(sub) == 0:
        st.info("Không có luồng nào được dự đoán là kiểu này.")
        return

    c = st.columns(4)
    with c[0]:
        kpi("Số luồng", vi_int(len(sub)), "được dự đoán là kiểu này", PALETTE.get(cls, "#ef4444"))
    with c[1]:
        kpi("Tỷ trọng", vi_pct(len(sub) / max(s["n_att"], 1)), "trong tổng luồng tấn công", "#3b82f6")
    with c[2]:
        kpi("Điểm tầng 2 trung bình", f"{sub['s2_score'].mean():.2f}", "cao hơn = nhãn chắc hơn", "#8b5cf6")
    with c[3]:
        kpi("Điểm tầng 1 trung bình", f"{sub['s1_score'].mean():.2f}", "mức nghi ngờ ban đầu", "#f59e0b")

    st.markdown("### Khả năng phát hiện chính xác")
    left, right = st.columns(2)

    with left.container(border=True):
        st.markdown("**Hiệu năng mô hình với nhãn này (tập test)**")
        pc = load_table(f"{TEST_TAG}_per_class.csv", index_col=0)
        ep = load_table(f"{TEST_TAG}_error_propagation.csv", index_col=0)
        if pc is not None and cls in pc.index:
            r = pc.loc[cls]
            gauge("Precision (dự đoán nhãn này thì đúng bao nhiêu)", r["precision"])
            gauge("Recall (bắt được bao nhiêu luồng thật)", r["recall"])
            gauge("F1", r["f1-score"])
            st.caption(f"Dựa trên {vi_int(r['support'])} luồng thật của lớp này trong tập test.")
            if ep is not None and cls in ep.index:
                e = ep.loc[cls]
                d = pd.DataFrame({"kind": ["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"],
                                  "value": [e["correct"], e["lost_at_s1"], e["wrong_at_s2"]]})
                st.altair_chart(
                    alt.Chart(d).mark_bar()
                    .encode(x=alt.X("value:Q", stack="zero", title="Tỷ lệ luồng thật của lớp", scale=alt.Scale(domain=[0, 1])),
                            color=alt.Color("kind:N", sort=["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"],
                                            scale=alt.Scale(domain=["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"],
                                                            range=["#22c55e", "#f59e0b", "#ef4444"]),
                                            legend=alt.Legend(orient="bottom", title=None)),
                            tooltip=[alt.Tooltip("kind:N", title="Kết quả"),
                                     alt.Tooltip("value:Q", title="Tỷ lệ", format=".1%")])
                    .properties(height=90))
        else:
            st.info("Chưa có bảng kết quả test cho nhãn này (`reports/tables`).")

    with right.container(border=True):
        st.markdown("**Kết quả trên file đang phân tích**")
        pcls = s.get("pcls")
        if pcls is not None and cls in pcls.index:
            r = pcls.loc[cls]
            gauge("Precision trên file", r["precision"])
            gauge("Recall trên file", r["recall"])
            gauge("F1 trên file", r["f1"])
            st.caption(f"Đúng {vi_int(r['tp'])} | báo nhầm {vi_int(r['fp'])} | bỏ sót {vi_int(r['fn'])} "
                       f"(số luồng thật của lớp trong file: {vi_int(r['support'])})")
        else:
            st.info("File không có cột `Label` nên chưa tính được độ chính xác trên file. "
                    "Xem hiệu năng trên tập test ở bên trái.")

    if s.get("cm") is not None and cls in s["cm"].index:
        cm = s["cm"]
        a, b = st.columns(2)
        with a.container(border=True):
            st.markdown("**Luồng thật của kiểu này bị dự đoán thành gì?**")
            row = cm.loc[cls]
            row = row[row > 0]
            if len(row):
                st.altair_chart(bar_h(row))
            else:
                st.caption("Không có.")
        with b.container(border=True):
            st.markdown("**Luồng bị dự đoán là kiểu này thực ra là gì?**")
            col = cm[cls]
            col = col[col > 0]
            if len(col):
                st.altair_chart(bar_h(col))
            else:
                st.caption("Không có.")

    a, b = st.columns(2)
    with a.container(border=True):
        st.markdown("**Phân bố điểm tầng 2**")
        ch = hist_chart(sub["s2_score"].to_numpy(dtype=float), "Điểm quyết định tầng 2", PALETTE.get(cls, "#ef4444"))
        if ch is not None:
            st.altair_chart(ch)
    with b.container(border=True):
        if "Source IP" in sub.columns:
            st.markdown("**Top Source IP**")
            st.altair_chart(bar_h(sub["Source IP"].astype(str).value_counts().head(10)))
        else:
            st.markdown("**Top Source IP**")
            st.caption("File không có cột Source IP.")

    st.markdown("#### Các luồng thuộc kiểu này (điểm tầng 2 cao nhất trước)")
    show = ["row", "prediction"] + (["true_label"] if "true_label" in sub.columns else []) + \
           ["s1_score", "s2_score"] + [c for c in ["Flow ID", "Source IP", "Destination IP", "Timestamp"] if c in sub.columns]
    view = sub.sort_values("s2_score", ascending=False)
    st.dataframe(view[show].head(300).round(3), hide_index=True)
    st.download_button(f"Tải tất cả luồng {cls} (CSV)", view[show].to_csv(index=False).encode("utf-8"),
                       file_name=f"flows_{cls.replace(' ', '_')}.csv", mime="text/csv")


def page_dashboard(predictor: NIDSPredictor):
    res, s = st.session_state.get("result"), st.session_state.get("stats")
    if res is None or s is None:
        landing()
        return
    view, cls = st.session_state.get("nav", ("overview", None))
    if view == "detail" and (cls is None or cls not in s["by_class"].index):
        view = "attacks"
    if view == "attacks" and s["n_att"] == 0:
        view = "overview"
    if view == "overview":
        view_overview(res, s, predictor)
    elif view == "attacks":
        view_attacks(res, s)
    else:
        view_detail(res, s, cls)


def landing():
    st.title("Phát hiện xâm nhập mạng bằng SVM 2 tầng")
    st.info("Tải file CSV (định dạng CICFlowMeter / CIC-IDS2017) hoặc file PCAP ở thanh bên rồi bấm **Chạy dự đoán**.")
    sm = load_summary(TEST_TAG)
    if sm:
        b = sm["binary"]
        st.markdown("#### Hiệu năng mô hình trên tập test")
        c = st.columns(4)
        with c[0]:
            kpi("Macro-F1 (tấn công)", f"{sm['macro_f1_attack_only']:.4f}", "10 lớp tấn công, bỏ Rare Attack", "#3b82f6")
        with c[1]:
            kpi("FPR cuối", vi_pct(b["fpr"], 2), "tỷ lệ Benign bị báo nhầm", "#22c55e")
        with c[2]:
            kpi("Recall nhị phân", vi_pct(b["recall"], 2), "tấn công được phát hiện", "#8b5cf6")
        with c[3]:
            kpi("Báo động giả", vi_int(b["fp"]), "trên 419 nghìn luồng Benign", "#f59e0b")


# ============================================================ trang Danh sách luồng
def page_flows():
    st.title("Danh sách luồng")
    res = st.session_state.get("result")
    if res is None:
        st.info("Hãy chạy dự đoán ở thanh bên trước.")
        return
    has_true = "true_label" in res.columns
    options = sorted(res["prediction"].unique())
    default = [o for o in options if o not in (BENIGN, INVALID)]
    c1, c2 = st.columns([2, 1])
    chosen = c1.multiselect("Nhãn dự đoán", options, default=default or options)
    max_rows = c2.slider("Số dòng hiển thị tối đa", 100, 5000, 500, step=100)

    view = res[res["prediction"].isin(chosen)]
    c3, c4, c5 = st.columns(3)
    if has_true and c3.checkbox("Chỉ luồng dự đoán sai"):
        view = view[view["true_label"] != view["prediction"]]
    s1 = view["s1_score"].dropna()
    if len(s1) > 1 and float(s1.min()) < float(s1.max()):
        lo, hi = c4.slider("Điểm tầng 1", float(s1.min()), float(s1.max()), (float(s1.min()), float(s1.max())))
        view = view[view["s1_score"].between(lo, hi) | view["s1_score"].isna()]
    sort_by = c5.selectbox("Sắp xếp theo", ["s1_score (giảm dần)", "s2_score (giảm dần)", "Thứ tự dòng"])

    text_cols = [c for c in ["Flow ID", "Source IP", "Destination IP"] if c in view.columns]
    if text_cols:
        q = st.text_input("Tìm theo " + " / ".join(text_cols)).strip().casefold()
        if q:
            mask = np.zeros(len(view), dtype=bool)
            for col in text_cols:
                mask |= view[col].astype(str).str.casefold().str.contains(q, regex=False).to_numpy()
            view = view[mask]
    if sort_by.startswith("s1"):
        view = view.sort_values("s1_score", ascending=False)
    elif sort_by.startswith("s2"):
        view = view.sort_values("s2_score", ascending=False)
    else:
        view = view.sort_values("row")

    st.caption(f"{vi_int(len(view))} luồng khớp bộ lọc, hiển thị {vi_int(min(len(view), max_rows))} dòng đầu.")
    if "Bot" in chosen:
        st.warning(BOT_NOTE)
    show = ["row", "prediction"] + (["true_label"] if has_true else []) + ["s1_score", "s2_pred", "s2_score", "valid"] + \
           [c for c in ["Flow ID", "Source IP", "Destination IP", "Timestamp"] if c in view.columns]
    st.dataframe(view[show].head(max_rows).round(4), hide_index=True)
    st.download_button("Tải kết quả đang lọc (CSV)", view[show].to_csv(index=False).encode("utf-8"),
                       file_name="flows_filtered.csv", mime="text/csv")


# ============================================================ trang Hiệu năng mô hình
def page_model():
    st.title("Hiệu năng mô hình")
    s = load_summary(TEST_TAG)
    if s is None:
        st.info(f"Chưa có `reports/tables/{TEST_TAG}_summary.json`. Chạy `scripts/run_test.py` trước.")
        return
    b = s["binary"]
    st.caption("Kết quả trên tập test, chạy một lần cho cấu hình đã khóa. Chia ngẫu nhiên 60/20/20.")
    c = st.columns(4)
    with c[0]:
        kpi("Macro-F1 (tấn công)", f"{s['macro_f1_attack_only']:.4f}", "bỏ Rare Attack", "#3b82f6")
    with c[1]:
        kpi("FPR cuối", vi_pct(b["fpr"], 2), f"{vi_int(b['fp'])} báo động giả", "#22c55e")
    with c[2]:
        kpi("Recall nhị phân", vi_pct(b["recall"], 2), f"bỏ sót {vi_int(b['fn'])} luồng", "#8b5cf6")
    with c[3]:
        kpi("Precision nhị phân", vi_pct(b["precision"], 2), "", "#f59e0b")

    flat = load_summary(FLAT_TAG)
    pc = load_table(f"{TEST_TAG}_per_class.csv", index_col=0)
    ep = load_table(f"{TEST_TAG}_error_propagation.csv", index_col=0)
    cm = load_table(f"{TEST_TAG}_confusion.csv", index_col=0)

    left, right = st.columns(2)
    with left.container(border=True):
        st.markdown("**Precision / Recall / F1 từng lớp**")
        if pc is not None:
            m = pc[["precision", "recall", "f1-score"]].rename_axis("cls").reset_index() \
                .melt(id_vars="cls", var_name="metric", value_name="value")
            st.altair_chart(
                alt.Chart(m).mark_bar()
                .encode(x=alt.X("cls:N", sort=None, title=None), xOffset="metric:N",
                        y=alt.Y("value:Q", scale=alt.Scale(domain=[0, 1]), title=None),
                        color=alt.Color("metric:N", legend=alt.Legend(orient="bottom", title=None)),
                        tooltip=["cls", "metric", alt.Tooltip("value:Q", format=".3f")])
                .properties(height=300))
    with right.container(border=True):
        st.markdown("**Mất ở tầng nào?**")
        if ep is not None:
            m = ep[["correct", "lost_at_s1", "wrong_at_s2"]].rename_axis("cls").reset_index() \
                .melt(id_vars="cls", var_name="kind", value_name="value")
            m["kind"] = m["kind"].map({"correct": "Đúng", "lost_at_s1": "Mất ở tầng 1", "wrong_at_s2": "Sai ở tầng 2"})
            order = ["Đúng", "Mất ở tầng 1", "Sai ở tầng 2"]
            st.altair_chart(
                alt.Chart(m).mark_bar()
                .encode(y=alt.Y("cls:N", sort=None, title=None), x=alt.X("value:Q", stack="zero", title="Tỷ lệ"),
                        color=alt.Color("kind:N", sort=order,
                                        scale=alt.Scale(domain=order, range=["#22c55e", "#f59e0b", "#ef4444"]),
                                        legend=alt.Legend(orient="bottom", title=None)),
                        tooltip=["cls", "kind", alt.Tooltip("value:Q", format=".3f")])
                .properties(height=300))

    if flat:
        fb = flat["binary"]
        cmp_ = pd.DataFrame({
            "2 tầng": [s["macro_f1_attack_only"], b["fpr"], b["recall"], int(b["fp"])],
            "Flat (1 tầng)": [flat["macro_f1_attack_only"], fb["fpr"], fb["recall"], int(fb["fp"])]},
            index=["Macro-F1 (tấn công)", "FPR", "Recall nhị phân", "Báo động giả"])
        with st.container(border=True):
            st.markdown("**So với mô hình flat (1 tầng, Linear SVM)**")
            st.dataframe(cmp_.round(4))

    if cm is not None:
        with st.container(border=True):
            st.markdown("**Ma trận nhầm lẫn (test)**")
            norm = st.checkbox("Chuẩn hóa theo hàng (tỷ lệ)", value=True, key="ov_norm")
            fig = plot_confusion(cm, norm)
            st.pyplot(fig)
            plt.close(fig)

    abl = load_table("ablation_val_summary.csv", index_col=0)
    if abl is not None:
        with st.expander("Ablation bộ đặc trưng (validation)"):
            cols = [c for c in ["n_features", "macro_f1_attack", "d_macro_f1_vs_full", "recall_binary", "fpr",
                                "false_alarms", "bot_f1", "web_attack_f1"] if c in abl.columns]
            st.dataframe(abl[cols].round(4))
    tv = load_table("temporal_vs_random.csv", index_col=0)
    if tv is not None:
        with st.expander("Chia theo thời gian so với chia ngẫu nhiên"):
            st.dataframe(tv.round(3))
    with st.expander("Hạn chế đã biết"):
        st.markdown(
            "- Bot là lớp yếu nhất (recall khoảng 0,65, precision khoảng 0,61).\n"
            "- Rare Attack (Infiltration, Heartbleed) chỉ khoảng 9 mẫu mỗi tập, không có ý nghĩa thống kê.\n"
            "- Dữ liệu mô phỏng, mỗi tấn công nằm trong một ngày thu thập. Chia theo thời gian làm macro-F1 giảm.\n"
            "- Đặc trưng gắn với CICFlowMeter của CIC-IDS2017, CSV từ công cụ khác có thể cho kết quả sai mà không báo lỗi.")


# ============================================================ trang So sánh bộ dựng luồng
def page_compare():
    st.title("So sánh bộ dựng luồng")
    cmp = st.session_state.get("pcap_compare")
    if not cmp:
        st.info("Ở thanh bên, chọn **Cả hai (so sánh)** ở mục *Bộ dựng luồng từ PCAP*, tải một file PCAP rồi bấm "
                "**Chạy dự đoán**. Hai bộ sẽ dựng luồng độc lập trên cùng PCAP đó và kết quả hiện ở đây.")
        return

    names = list(cmp.keys())
    st.caption(f"So sánh trên file: `{st.session_state.get('source', '')}`")

    cols = st.columns(len(names))
    per_builder_stats = {}
    for col, name in zip(cols, names):
        res, flows, info, saved = cmp[name]
        s = compute_stats(res, st.session_state.get("stats", {}).get("thr", 0.5))
        per_builder_stats[name] = s
        with col.container(border=True):
            st.markdown(f"**{BUILDER_LABEL.get(name, name)}**")
            kpi("Số luồng", vi_int(s["n"]), "", "#3b82f6")
            kpi("Benign", vi_int(s["n_ben"]), vi_pct(s["n_ben"] / max(s["n_valid"], 1)), "#22c55e")
            kpi("Attack", vi_int(s["n_att"]), vi_pct(s["n_att"] / max(s["n_valid"], 1)), "#ef4444")
            st.caption(f"CSV đã lưu: `{saved.name}`")
            if len(s["by_class"]):
                st.altair_chart(bar_h(s["by_class"]["flows"]))
            else:
                st.caption("Không phát hiện tấn công nào.")

    if len(names) == 2:
        a, b = names
        ra, _, _, _ = cmp[a]
        rb, _, _, _ = cmp[b]
        st.markdown("#### Chênh lệch giữa hai bộ")
        d = pd.DataFrame({
            "Chỉ số": ["Tổng số luồng", "Số luồng Attack", "Số luồng Benign", "Số luồng không hợp lệ"],
            BUILDER_LABEL[a]: [len(ra), int(ra["is_attack"].sum()), int((ra["valid"] & ~ra["is_attack"]).sum()),
                              int((~ra["valid"]).sum())],
            BUILDER_LABEL[b]: [len(rb), int(rb["is_attack"].sum()), int((rb["valid"] & ~rb["is_attack"]).sum()),
                              int((~rb["valid"]).sum())],
        })
        d["Chênh lệch"] = d[BUILDER_LABEL[a]] - d[BUILDER_LABEL[b]]
        st.dataframe(d, hide_index=True)
        st.caption("Chênh lệch lớn ở số luồng hoặc số luồng Attack cho thấy hai bộ dựng luồng ra flow khác nhau "
                   "đáng kể trên cùng PCAP (ví dụ do khác timeout, khác cách gộp flow, hoặc thiếu cột) — nên kiểm "
                   "tra kỹ hơn trước khi tin kết quả của một trong hai bộ.")

        by_a = per_builder_stats[a]["by_class"]["flows"] if len(per_builder_stats[a]["by_class"]) else pd.Series(dtype=int)
        by_b = per_builder_stats[b]["by_class"]["flows"] if len(per_builder_stats[b]["by_class"]) else pd.Series(dtype=int)
        all_cls = sorted(set(by_a.index) | set(by_b.index))
        if all_cls:
            cmp_cls = pd.DataFrame({BUILDER_LABEL[a]: by_a, BUILDER_LABEL[b]: by_b}, index=all_cls).fillna(0).astype(int)
            st.markdown("#### Số luồng theo kiểu tấn công, từng bộ")
            st.dataframe(cmp_cls)

    with st.expander(f"Mọi CSV luồng đã lưu trong `{FLOW_RUNS_DIR}`"):
        if FLOW_RUNS_DIR.exists():
            files = sorted(FLOW_RUNS_DIR.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)
            if files:
                for f in files[:50]:
                    st.caption(f.name)
            else:
                st.caption("Chưa có file nào.")
        else:
            st.caption("Chưa có file nào.")


# ============================================================ thanh bên + điều phối
def sidebar(predictor: NIDSPredictor) -> str:
    st.sidebar.title("🛡️ NIDS")
    st.sidebar.caption("SVM 2 tầng | CIC-IDS2017")
    pages = ["Dashboard", "Danh sách luồng", "Hiệu năng mô hình"]
    if PCAP_MODULE or CIC_MODULE:
        pages.append("So sánh bộ dựng luồng")
    page = st.sidebar.radio("Trang", pages, key="page")

    st.sidebar.divider()
    st.sidebar.markdown("**Dữ liệu**")
    up = st.sidebar.file_uploader("Tải file CSV hoặc PCAP", type=["csv", "pcap", "pcapng"])
    st.sidebar.caption(f"CSV: đúng cột CIC-IDS2017. PCAP (thử nghiệm): tự trích đặc trưng, tối đa {PCAP_MAX_MB} MB.")

    builder = None
    if _BUILDER_CHOICES:
        builder_label = st.sidebar.radio("Bộ dựng luồng từ PCAP (nếu tải PCAP)", _BUILDER_CHOICES, key="builder_choice")
        builder = _BUILDER_KEY[builder_label]
        if builder == "both":
            st.sidebar.caption("Sẽ dựng luồng hai lần (chậm hơn gấp đôi) để so sánh — xem trang So sánh bộ dựng luồng.")
    else:
        st.sidebar.caption("Không có bộ dựng luồng PCAP nào khả dụng (thiếu `src/pcap_to_flows.py` và "
                           "`src/pcap_to_flows_cic.py`). Vẫn dùng được file CSV.")

    demo = None
    if DEMO_DIR.exists():
        files = sorted(p for p in DEMO_DIR.iterdir() if p.suffix.lower() in (".csv",) + PCAP_EXT)
        if files:
            pick = st.sidebar.selectbox("Hoặc chọn file mẫu", ["(không dùng)"] + [f.name for f in files], key="demo_pick")
            demo = None if pick == "(không dùng)" else DEMO_DIR / pick
    run = st.sidebar.button("Chạy dự đoán", type="primary", key="run", disabled=(up is None and demo is None))

    if run:
        t0 = time.time()
        try:
            if up is not None:
                name, size, is_pcap = up.name, up.size, up.name.lower().endswith(PCAP_EXT)
            else:
                name, size, is_pcap = demo.name, demo.stat().st_size, demo.suffix.lower() in PCAP_EXT
            flows = info = None
            built = None
            if is_pcap:
                if size > PCAP_MAX_MB * 1024 * 1024:
                    raise InputError(f"File PCAP {size / 1e6:.0f} MB vượt giới hạn {PCAP_MAX_MB} MB. "
                                     "Hãy cắt nhỏ file hoặc tăng PCAP_MAX_MB trong dashboard/app.py.")
                if builder is None:
                    raise InputError("Không có bộ dựng luồng PCAP nào khả dụng.")
                path = save_upload(up) if up is not None else demo
                try:
                    built = run_pcap_prediction(path, predictor, builder, name)
                finally:
                    if up is not None:
                        path.unlink(missing_ok=True)
                primary = "custom" if "custom" in built else next(iter(built))
                res, flows, info, saved = built[primary]
            elif up is not None:
                up.seek(0)
                res = run_prediction(up, up.size, predictor)
                primary, saved = None, None
            else:
                with open(demo, "rb") as f:
                    res = run_prediction(f, size, predictor)
                primary, saved = None, None
            st.session_state.update(
                result=res, stats=compute_stats(res, predictor.threshold), source=name,
                secs=time.time() - t0, nav=("overview", None),
                source_kind="pcap" if is_pcap else "csv", flows=flows, pcap_info=info,
                pcap_compare=built if (is_pcap and builder == "both") else None,
                builder_used=primary, flow_csv_path=str(saved) if saved else None,
            )
        except MissingColumnsError as e:
            st.error(str(e))
            with st.expander("Danh sách đầy đủ cột bị thiếu"):
                st.write(e.missing)
        except InputError as e:
            st.error(str(e))

    if st.session_state.get("result") is not None:
        st.sidebar.caption(f"Đang xem: {st.session_state['source']} ({st.session_state['secs']:.0f} giây)")

    st.sidebar.divider()
    with st.sidebar.expander(f"CSV luồng đã dựng ({FLOW_RUNS_DIR.name}/)"):
        if FLOW_RUNS_DIR.exists():
            recent = sorted(FLOW_RUNS_DIR.glob("*.csv"), key=lambda p: p.stat().st_mtime, reverse=True)[:15]
            if recent:
                for f in recent:
                    st.caption(f.name)
            else:
                st.caption("Chưa có file nào — chạy dự đoán trên một PCAP để tạo.")
        else:
            st.caption("Chưa có file nào — chạy dự đoán trên một PCAP để tạo.")

    st.sidebar.divider()
    m1 = load_json("models/stage1_binary/meta.json") or {}
    m2 = load_json("models/stage2_multiclass/meta.json") or {}
    with st.sidebar.expander("Thông tin mô hình"):
        st.markdown(f"**Feature set:** `{predictor.feature_set}`  \n**Ngưỡng tầng 1:** `{predictor.threshold:.4f}`")
        st.markdown("**Tầng 1**")
        st.json(m1.get("params", {}), expanded=False)
        st.markdown("**Tầng 2**")
        st.json(m2.get("params", {}), expanded=False)
    with st.sidebar.expander(f"Cột bắt buộc ({len(predictor.required)})"):
        st.write(predictor.required)
    st.sidebar.download_button("Tải danh sách cột (CSV mẫu)", (",".join(predictor.required) + "\n").encode("utf-8"),
                               file_name="required_columns.csv", mime="text/csv")
    return page


def main():
    try:
        predictor = get_predictor()
    except Exception as e:
        st.error(f"Không nạp được mô hình: {e}")
        st.info("Kiểm tra đã train xong và có `models/stage1_binary/`, `models/stage2_multiclass/`, "
                "`data/processed/<feature_set>/common/preprocessing.pkl`.")
        st.stop()
    page = sidebar(predictor)
    if page == "Dashboard":
        page_dashboard(predictor)
    elif page == "Danh sách luồng":
        page_flows()
    elif page == "Hiệu năng mô hình":
        page_model()
    else:
        page_compare()


main()

