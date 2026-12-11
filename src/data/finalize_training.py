import argparse
import json
import joblib
import numpy as np
import pandas as pd
from src.utils.config import load_config, path, processed_dir
from src.data.preprocessing import build_preprocessor, signed_log1p

META = ["sample_id", "Timestamp", "source_file", "label_raw", "label_multi", "label_binary"]
KEEP = ["sample_id", "label_raw", "label_multi", "label_binary"]
ALL_CATEGORICAL = ["Destination Port", "Protocol"]


def select_features(train, candidates, fs):
    """Chọn cột số theo cấu hình; mọi thống kê chỉ tính trên train."""
    const = [c for c in candidates if train[c].nunique() <= 1]
    numeric = [c for c in candidates if c not in const]

    if fs.get("include_numeric"):
        missing = [c for c in fs["include_numeric"] if c not in numeric]
        if missing:
            print(f"[Cảnh báo] Bỏ qua cột không có trong dữ liệu (hoặc hằng số): {missing}")
        numeric = [c for c in numeric if c in fs["include_numeric"]]

    numeric = [c for c in numeric if c not in fs.get("exclude_numeric", [])]

    dropped_corr = []
    thr = fs.get("corr_threshold")
    if thr:
        # Tương quan tính trên dữ liệu đã log, vì đặc trưng gốc rất lệch
        logged = pd.DataFrame(signed_log1p(train[numeric].to_numpy()), columns=numeric)
        corr = logged.corr().abs()
        upper = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool))
        dropped_corr = [c for c in upper.columns if (upper[c] > thr).any()]
        numeric = [c for c in numeric if c not in dropped_corr]
    return numeric, const, dropped_corr


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--feature-set", default=None)
    args = ap.parse_args()

    cfg = load_config("data")
    name = args.feature_set or cfg["default_feature_set"]
    if name not in cfg["feature_sets"]:
        raise ValueError(f"Không có feature set '{name}'. Có: {list(cfg['feature_sets'])}")
    fs = cfg["feature_sets"][name]
    print(f"== Feature set: {name} | {fs['description']}")

    df = pd.read_parquet(path("data/interim/relabeled.parquet"))
    split = pd.read_parquet(path("splits/split_ids.parquet"))
    df = df.merge(split, on="sample_id", how="inner")
    assert len(df) == len(split)

    candidates = [c for c in df.columns
                  if c not in META + ["split"] + ALL_CATEGORICAL]
    train = df[df["split"] == "train"]
    numeric, const, dropped_corr = select_features(train, candidates, fs)

    cat = [c for c, use in [("Destination Port", fs["use_port"]),
                            ("Protocol", fs["use_protocol"])] if use]
    cols = numeric + cat
    print(f"Hằng số bỏ: {len(const)} | Bỏ do tương quan: {len(dropped_corr)} | "
          f"Số cột số: {len(numeric)} | Cột phân loại: {cat}")

    pre = build_preprocessor(numeric, fs["use_port"], fs["use_protocol"])
    pre.fit(train[cols])                                   # chỉ fit trên train
    names = [n.split("__", 1)[1] for n in pre.get_feature_names_out()]

    out_dir = processed_dir(name, "common")
    s2_dir = processed_dir(name, "stage2_multiclass")
    out_dir.mkdir(parents=True, exist_ok=True)
    s2_dir.mkdir(parents=True, exist_ok=True)

    for part_name in ["train", "val", "test"]:
        part = df[df["split"] == part_name].reset_index(drop=True)
        X = pre.transform(part[cols]).astype("float32")
        out = pd.concat([part[KEEP], pd.DataFrame(X, columns=names)], axis=1)
        out.to_parquet(out_dir / f"{part_name}.parquet", index=False)
        out[out["label_binary"] == 1].reset_index(drop=True).to_parquet(
            s2_dir / f"{part_name}.parquet", index=False)
        print(f"{part_name}: {X.shape} | attack: {int(part['label_binary'].sum()):,}")

    joblib.dump(pre, out_dir / "preprocessing.pkl")
    with open(out_dir / "preprocessing.json", "w", encoding="utf-8") as f:
        json.dump({"feature_set": name, "config": fs, "numeric_cols": numeric,
                   "categorical_cols": cat, "dropped_constant_cols": const,
                   "dropped_corr_cols": dropped_corr, "n_features_out": len(names),
                   "feature_names": names, "seed": cfg["seed"]},
                  f, indent=2, ensure_ascii=False)
    print(f"Số đặc trưng sau xử lý: {len(names)} -> {out_dir}")


if __name__ == "__main__":
    main()