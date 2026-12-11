"""Kiểm thử chia THEO THỜI GIAN (robustness check), không dùng để chọn mô hình.

Mỗi nhóm (source_file, label_multi): sắp theo thứ tự dòng, 60% đầu = train, 20% kế = val,
20% cuối = test, có khe bỏ trống giữa các đoạn. Dùng cùng siêu tham số Optuna của 'full'.
KHÔNG ghi vào models/ hay outputs/.
"""
import argparse
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split

from src.data import preprocessing  # noqa: F401
from src.data.finalize_training import ALL_CATEGORICAL, META, select_features
from src.data.preprocessing import build_preprocessor
from src.evaluation.metrics import threshold_max_f1, threshold_recall_at_fpr
from src.models.svm_factory import build_svm
from src.models.two_stage_pipeline import combine
from src.tuning.objectives import make_sample_weight
from src.utils.config import load_config, path

BENIGN = "BENIGN"
OUT = ROOT / "experiments" / "temporal"


def temporal_split(df, train_end, val_end, gap):
    order = df[["sample_id", "source_file", "label_multi"]].sort_values("sample_id")
    g = order.groupby(["source_file", "label_multi"], sort=False)
    r = (g.cumcount() / g["sample_id"].transform("size")).to_numpy()
    sp = np.full(len(order), "gap", dtype=object)
    sp[r < train_end] = "train"
    sp[(r >= train_end + gap) & (r < val_end)] = "val"
    sp[r >= val_end + gap] = "test"
    return pd.DataFrame({"sample_id": order["sample_id"].to_numpy(), "split": sp})


def batched(model, X, bs=100_000):
    if len(X) == 0:
        return np.empty((0,))
    return np.concatenate([model.decision_function(X[i:i + bs]) for i in range(0, len(X), bs)])


def transform(pre, frame, cols, bs=300_000):
    return np.vstack([pre.transform(frame[cols].iloc[i:i + bs]).astype("float32")
                      for i in range(0, len(frame), bs)])


def predict(m1, m2, thr, X):
    sc1 = batched(m1, X)
    idx = np.where(sc1 > thr)[0]
    if len(idx):
        d = batched(m2, X[idx])
        p2, sc2 = m2.classes_[d.argmax(axis=1)].astype(object), d.max(axis=1)
    else:
        p2, sc2 = np.array([], dtype=object), np.array([])
    _, _, _, final = combine(sc1, thr, p2, sc2, None)
    return sc1, final


def evaluate(y_multi, y_bin, final, excl):
    labels = sorted(set(y_multi))
    att = [c for c in labels if c != BENIGN and c not in excl]
    pb = (final != BENIGN).astype(int)
    tp = int(((pb == 1) & (y_bin == 1)).sum()); fp = int(((pb == 1) & (y_bin == 0)).sum())
    fn = int(((pb == 0) & (y_bin == 1)).sum()); tn = int(((pb == 0) & (y_bin == 0)).sum())
    per = pd.DataFrame({
        "precision": precision_score(y_multi, final, labels=labels, average=None, zero_division=0),
        "recall": recall_score(y_multi, final, labels=labels, average=None, zero_division=0),
        "f1": f1_score(y_multi, final, labels=labels, average=None, zero_division=0),
        "support": [(y_multi == c).sum() for c in labels]}, index=labels)
    s = {"macro_f1_attack": float(f1_score(y_multi, final, labels=att, average="macro", zero_division=0)),
         "macro_f1_with_benign": float(f1_score(y_multi, final, labels=att + [BENIGN], average="macro", zero_division=0)),
         "recall_binary": tp / (tp + fn), "precision_binary": tp / (tp + fp),
         "fpr": fp / (fp + tn), "false_alarms": fp, "missed_attacks": fn}
    return s, per


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train-end", type=float, default=0.6)
    ap.add_argument("--val-end", type=float, default=0.8)
    ap.add_argument("--gap", type=float, default=0.005)
    ap.add_argument("--train-rows", type=int, default=500_000)
    args = ap.parse_args()

    cfg = load_config("data")
    seed = cfg["seed"]
    excl = load_config("labels").get("exclude_from_main_metric", [])
    p1 = json.load(open(path("optuna/stage1/best_params.json"), encoding="utf-8"))
    p2 = json.load(open(path("optuna/stage2/best_params.json"), encoding="utf-8"))
    tcfg = load_config("stage1_binary")["threshold"]
    ib = load_config("stage2_multiclass")["include_benign"]
    OUT.mkdir(parents=True, exist_ok=True)
    t_all = time.time()

    # ---------- 1. Chia theo thời gian ----------
    df = pd.read_parquet(path("data/interim/relabeled.parquet"))
    sp = temporal_split(df, args.train_end, args.val_end, args.gap)
    df = df.merge(sp, on="sample_id")
    n_gap = int((df["split"] == "gap").sum())
    df = df[df["split"] != "gap"].reset_index(drop=True)
    counts = df.groupby(["label_multi", "split"]).size().unstack(fill_value=0)[["train", "val", "test"]]
    print(f"Bỏ {n_gap:,} flow ở khe giữa các đoạn.\n{counts}")
    counts.to_csv(OUT / "split_counts.csv")
    sp.to_parquet(OUT / "split_ids_temporal.parquet", index=False)
    if (counts == 0).any().any():
        print("[!] Có lớp thiếu ở một split, kết quả lớp đó không đáng tin.")

    # ---------- 2. Tiền xử lý (chỉ fit trên train) ----------
    fs = cfg["feature_sets"]["full"]
    cand = [c for c in df.columns if c not in META + ["split"] + ALL_CATEGORICAL]
    train_df = df[df["split"] == "train"]
    numeric, const, _ = select_features(train_df, cand, fs)
    cols = numeric + ALL_CATEGORICAL
    pre = build_preprocessor(numeric, True, True)
    pre.fit(train_df[cols])
    X, ym, yb = {}, {}, {}
    for s in ["train", "val", "test"]:
        part = df[df["split"] == s]
        X[s] = transform(pre, part, cols)
        ym[s] = part["label_multi"].to_numpy()
        yb[s] = part["label_binary"].to_numpy()
    ids_test = df.loc[df["split"] == "test", "sample_id"].to_numpy()
    del df, train_df
    print(f"\nĐặc trưng: {X['train'].shape[1]} | hằng số bỏ: {len(const)}")

    # ---------- 3. Tầng 1 ----------
    sel, _ = train_test_split(np.arange(len(X["train"])), stratify=ym["train"], random_state=seed,
                              train_size=min(args.train_rows, len(X["train"])))
    sel = np.sort(sel)
    alpha = p1.get("sw_alpha", 0.0)
    sw = make_sample_weight(pd.Series(ym["train"][sel]), alpha) if alpha > 0 else None
    m1 = build_svm(p1, seed)
    t0 = time.time()
    m1.fit(X["train"][sel], yb["train"][sel], svm__sample_weight=sw)
    fit1 = time.time() - t0
    print(f"Tầng 1 fit xong: {fit1:.0f}s")

    s_val = batched(m1, X["val"])
    thr = (threshold_recall_at_fpr(yb["val"], s_val, tcfg["target_fpr"])
           if tcfg["method"] == "recall_at_fpr" else threshold_max_f1(yb["val"], s_val))
    print(f"Ngưỡng tầng 1 (chọn trên val theo thời gian): {thr:.4f}")

    # ---------- 4. Tầng 2 ----------
    att = np.where(yb["train"] == 1)[0]
    X2, y2 = X["train"][att], ym["train"][att]
    if ib["enabled"]:
        flag = batched(m1, X["train"]) > thr
        pool = np.where((yb["train"] == 0) & flag)[0]
        k = min(len(pool), int(ib["max_ratio"] * len(att)))
        pick = np.random.default_rng(seed).choice(pool, size=k, replace=False)
        X2 = np.vstack([X2, X["train"][pick]])
        y2 = np.concatenate([y2, np.full(k, BENIGN, dtype=object)])
        print(f"Benign báo nhầm trong train: {len(pool):,} | lấy {k:,}")
    m2 = build_svm(p2, seed)
    t0 = time.time()
    m2.fit(X2, y2)
    fit2 = time.time() - t0
    print(f"Tầng 2 fit xong: {fit2:.0f}s")

    # ---------- 5. Đánh giá ----------
    res = {}
    for s in ["val", "test"]:
        sc1, final = predict(m1, m2, thr, X[s])
        res[s] = evaluate(ym[s], yb[s], final, excl)
        if s == "test":
            pd.DataFrame({"sample_id": ids_test, "y_true_multi": ym[s], "y_true_binary": yb[s],
                          "s1_score": sc1, "y_pred_final": final}).to_parquet(
                OUT / "predictions_test.parquet", index=False)
    summ, per = res["test"]
    print("\n=== TEST theo thời gian ===")
    print({k: round(v, 4) if isinstance(v, float) else v for k, v in summ.items()})
    print(per.round(4))
    print("\n(val theo thời gian) macro-F1 tấn công:", round(res["val"][0]["macro_f1_attack"], 4))

    # ---------- 6. So với chia ngẫu nhiên (test final_v1) ----------
    cmp_ = per[["recall", "f1", "support"]].rename(
        columns={"recall": "recall_time", "f1": "f1_time", "support": "support_time"})
    rp = path("reports/tables/two_stage_test_final_v1_per_class.csv")
    rs = path("reports/tables/two_stage_test_final_v1_summary.json")
    if rp.exists():
        r = pd.read_csv(rp, index_col=0)
        cmp_["recall_random"] = r["recall"]
        cmp_["f1_random"] = r["f1-score"]
        cmp_["d_f1"] = cmp_["f1_time"] - cmp_["f1_random"]
    print("\n=== Thời gian vs ngẫu nhiên (từng lớp) ===")
    print(cmp_.round(3))
    if rs.exists():
        j = json.load(open(rs, encoding="utf-8"))
        print(f"\nMacro-F1 tấn công: ngẫu nhiên {j['macro_f1_attack_only']:.4f} | thời gian {summ['macro_f1_attack']:.4f}")
        print(f"FPR cuối:          ngẫu nhiên {j['binary']['fpr']:.4%} | thời gian {summ['fpr']:.4%}")
        print(f"Recall nhị phân:   ngẫu nhiên {j['binary']['recall']:.4f} | thời gian {summ['recall_binary']:.4f}")

    cmp_.round(4).to_csv(OUT / "per_class_time_vs_random.csv")
    path("reports/tables").mkdir(exist_ok=True)
    cmp_.round(4).to_csv(path("reports/tables/temporal_vs_random.csv"))
    json.dump({"split": {"train_end": args.train_end, "val_end": args.val_end, "gap": args.gap},
               "threshold": thr, "fit_seconds": {"stage1": fit1, "stage2": fit2},
               "val": res["val"][0], "test": summ}, open(OUT / "result.json", "w", encoding="utf-8"),
              indent=2, ensure_ascii=False)
    joblib.dump({"pre": pre, "s1": m1, "s2": m2, "thr": thr}, OUT / "models_temporal.joblib")
    print(f"\nXong trong {(time.time() - t_all) / 60:.0f} phút. Kết quả: {OUT}")


if __name__ == "__main__":
    main()