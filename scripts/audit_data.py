"""Audit rò rỉ dữ liệu (chỉ đọc, không sửa dữ liệu hay mô hình).

1. Toàn vẹn split        2. Trùng lặp chính xác + xung đột nhãn
3. Gần trùng lặp train -> val/test, theo lớp (đặc trưng đã chuẩn hóa, làm tròn)
4. Gần trùng lặp có làm mô hình "dễ" hơn không (so tỷ lệ đúng dup vs new)
5. Lớp nằm ở file nào + thứ tự dòng có theo thời gian không
"""
import argparse
import json
import sys
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import numpy as np
import pandas as pd
import pyarrow.parquet as pq

from src.utils.config import path, processed_dir

warnings.filterwarnings("ignore")
pd.set_option("display.width", 220)
pd.set_option("display.max_columns", None)
LABEL_COLS = ["sample_id", "label_raw", "label_multi", "label_binary"]
TAB = ROOT / "reports" / "tables"


def hash_rows(df):
    return pd.util.hash_pandas_object(df, index=False).to_numpy()


def check_split_ids():
    s = pd.read_parquet(path("splits/split_ids.parquet"))
    g = {k: set(v["sample_id"]) for k, v in s.groupby("split")}
    r = {"sample_id_unique": bool(s["sample_id"].is_unique),
         "train_val_overlap": len(g["train"] & g["val"]),
         "train_test_overlap": len(g["train"] & g["test"]),
         "val_test_overlap": len(g["val"] & g["test"])}
    print("[1] Toàn vẹn split:", r)
    return r


def check_exact(fs):
    pm = json.load(open(processed_dir(fs, "common") / "preprocessing.json", encoding="utf-8"))
    cols = pm["numeric_cols"] + pm["categorical_cols"]
    df = pd.read_parquet(path("data/interim/relabeled.parquet"),
                         columns=["sample_id", "label_multi"] + cols)
    df = df.merge(pd.read_parquet(path("splits/split_ids.parquet")), on="sample_id")
    df["h"] = hash_rows(df[cols])

    h = {s: df.loc[df["split"] == s, "h"].to_numpy() for s in ["train", "val", "test"]}
    conflict = df.groupby("h")["label_multi"].nunique()
    r = {"rows": len(df), "rows_dup_in_model_feature_space": int(len(df) - df["h"].nunique()),
         "val_rows_identical_to_train": int(np.isin(h["val"], h["train"]).sum()),
         "test_rows_identical_to_train": int(np.isin(h["test"], h["train"]).sum()),
         "feature_vectors_with_conflicting_labels": int((conflict > 1).sum()),
         "rows_in_conflicting_vectors": int(df["h"].isin(conflict[conflict > 1].index).sum())}
    print("[2] Trùng lặp chính xác (theo đặc trưng đưa vào mô hình):", r)
    return r


def near_dup(fs, decimals_list, pred_path):
    hashes = {d: {} for d in decimals_list}
    meta = {}
    for sp in ["train", "val", "test"]:
        df = pd.read_parquet(processed_dir(fs, "common") / f"{sp}.parquet")
        meta[sp] = df[["sample_id", "label_multi"]].reset_index(drop=True)
        X = df.drop(columns=LABEL_COLS)
        for d in decimals_list:
            hashes[d][sp] = hash_rows(X.round(d))
        del df, X

    summary = {}
    for d in decimals_list:
        tr = hashes[d]["train"]
        flags = {sp: np.isin(hashes[d][sp], tr) for sp in ["val", "test"]}
        rate = pd.DataFrame({
            f"val": pd.Series(flags["val"]).groupby(meta["val"]["label_multi"]).mean(),
            f"test": pd.Series(flags["test"]).groupby(meta["test"]["label_multi"]).mean()}).round(3)
        print(f"\n[3] Tỷ lệ flow có 'bản sao gần' trong train (làm tròn {d} chữ số, thang đã chuẩn hóa):")
        print(rate)
        print(f"    Tổng: val {flags['val'].mean():.3%} | test {flags['test'].mean():.3%}")
        rate.to_csv(TAB / f"audit_near_dup_d{d}.csv")
        summary[f"d{d}"] = {"val": float(flags["val"].mean()), "test": float(flags["test"].mean())}

        if pred_path and Path(pred_path).exists():
            pred = pd.read_parquet(pred_path, columns=["sample_id", "y_pred_final"])
            t = meta["test"].assign(dup=flags["test"]).merge(pred, on="sample_id")
            t["ok"] = t["y_pred_final"] == t["label_multi"]
            tab = t.groupby(["label_multi", "dup"])["ok"].agg(["mean", "size"]).unstack("dup")
            tab.columns = [f"{a}_{'dup' if b else 'new'}" for a, b in tab.columns]
            tab = tab.reindex(columns=["mean_new", "mean_dup", "size_new", "size_dup"]).round(4)
            print(f"\n[4] Tỷ lệ dự đoán đúng: flow MỚI vs flow có bản sao gần (d={d}):")
            print(tab)
            ov = t.groupby("dup")["ok"].agg(["mean", "size"]).round(4)
            print("    Tổng:\n", ov.rename(index={False: "new", True: "dup"}))
            tab.to_csv(TAB / f"audit_dup_vs_error_d{d}.csv")
    return summary


def class_by_file():
    names = pq.read_schema(path("data/interim/relabeled.parquet")).names
    cols = ["sample_id", "label_multi", "source_file"] + (["Timestamp"] if "Timestamp" in names else [])
    df = pd.read_parquet(path("data/interim/relabeled.parquet"), columns=cols)
    df["source_file"] = df["source_file"].str.replace(".pcap_ISCX.csv", "", regex=False)
    tab = df.groupby(["label_multi", "source_file"]).size().unstack(fill_value=0)
    tab.to_csv(TAB / "audit_class_by_file.csv")
    print("\n[5a] Số flow theo lớp x file (xem lớp nào chỉ nằm ở 1 file):")
    print(tab)
    print("     Số file chứa mỗi lớp:", (tab > 0).sum(axis=1).to_dict())

    if "Timestamp" in df.columns:
        ts = pd.to_datetime(df["Timestamp"], dayfirst=True, errors="coerce")
        rows = []
        for f, g in df.groupby("source_file"):
            t = ts.loc[g.index]
            ok = t.notna().to_numpy()
            if ok.sum() < 100:
                continue
            tv = t[ok].to_numpy().astype("datetime64[ns]").astype("int64")
            rows.append({"file": f, "rows": len(g), "parsed": round(ok.mean(), 3),
                         "spearman(vị_trí_dòng, thời_gian)":
                             round(pd.Series(np.arange(len(tv))).corr(pd.Series(tv), method="spearman"), 3)})
        print("\n[5b] Thứ tự dòng có khớp thời gian không? (gần 1.0 = tốt)")
        print(pd.DataFrame(rows).to_string(index=False))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feature-set", default="full")
    ap.add_argument("--decimals", type=int, nargs="+", default=[1, 2])
    ap.add_argument("--pred", default="experiments/test_final_v1/two_stage_predictions_test.parquet")
    args = ap.parse_args()
    TAB.mkdir(parents=True, exist_ok=True)

    out = {"split_ids": check_split_ids(), "exact": check_exact(args.feature_set)}
    out["near_dup"] = near_dup(args.feature_set, args.decimals, path(args.pred))
    class_by_file()
    with open(TAB / "audit_summary.json", "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print(f"\nĐã lưu bảng vào {TAB}")


if __name__ == "__main__":
    main()