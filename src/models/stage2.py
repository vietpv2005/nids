import argparse
import json
import time
import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, f1_score
from sklearn.svm import LinearSVC
from src.utils.config import load_config, path
from src.utils.io import load_split
from src.models.svm_factory import build_svm


def stage1_flags(fs, split):
    """Trả về mảng bool: mẫu nào tầng 1 báo là Attack (trên toàn bộ split)."""
    d = path("models/stage1_binary")
    meta = json.load(open(d / "meta.json", encoding="utf-8"))
    model = joblib.load(d / "model.joblib")
    X, m = load_split(split, fs)
    return m, model.decision_function(X.to_numpy()) > meta["threshold"], X


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", action="store_true")
    ap.add_argument("--feature-set", default=None)
    ap.add_argument("--params", default=None)
    args = ap.parse_args()

    cfg = load_config("stage2_multiclass")
    seed = load_config("data")["seed"]
    fs = args.feature_set or cfg["feature_set"]
    params = json.load(open(args.params, encoding="utf-8")) if args.params else cfg["baseline"]

    # ---- Train: mẫu tấn công thật ----
    X_tr, m_tr = load_split("train", fs, "stage2_multiclass")
    y_tr = m_tr["label_multi"].to_numpy()
    n_att = len(X_tr)

    # ---- Thêm BENIGN (tùy chọn) ----
    ib = cfg["include_benign"]
    if ib["enabled"]:
        m_all, flag, X_all = stage1_flags(fs, "train")
        is_ben = (m_all["label_binary"] == 0).to_numpy()
        # Lấy thêm nhãn Benign bị nhầm hoặc benign bất kỳ
        pool = np.where(is_ben & flag)[0] if ib["source"] == "stage1_fp" else np.where(is_ben)[0]
        k = min(len(pool), int(ib["max_ratio"] * n_att))
        # Giới hạn số mẫu Benign được lấy vào, max_ratio% so với nhãn attack
        pick = np.random.default_rng(seed).choice(pool, size=k, replace=False) # Lấy ngẫu nhiên các nhãn Benign
        print(f"Benign trong pool: {len(pool):,} | lấy {k:,}")
        X_tr = pd.concat([X_tr, X_all.iloc[pick]], ignore_index=True) # Lỗi các features Benign vào features Attack
        y_tr = np.concatenate([y_tr, np.full(k, "BENIGN", dtype=object)])
        del X_all

    print(f"Train tầng 2: {X_tr.shape}\n{pd.Series(y_tr).value_counts()}")

    # ---- Fit ----
    model = build_svm({**params, "class_weight": params.get("class_weight")}, seed)
    svm = model.named_steps["svm"]
    svm.multi_class = "crammer_singer" if params.get("multi_class") == "crammer_singer" else "ovr"
    t0 = time.time()
    model.fit(X_tr.to_numpy(), y_tr)
    fit_s = time.time() - t0
    print(f"Fit xong trong {fit_s:.0f}s")

    # ---- Đánh giá trên VAL, chỉ các mẫu tầng 1 báo Attack ----
    m_va, flag_va, X_va = stage1_flags(fs, "val")
    idx = np.where(flag_va)[0]
    pred = model.predict(X_va.iloc[idx].to_numpy())
    true = m_va["label_multi"].to_numpy()[idx]
    print(f"\nVal: {len(idx):,} mẫu qua tầng 1")
    print(classification_report(true, pred, digits=3, zero_division=0))

    main_labels = [c for c in model.classes_ if c not in ("Rare Attack", "BENIGN")]
    macro = f1_score(true, pred, labels=main_labels, average="macro", zero_division=0)
    print(f"Macro-F1 (bỏ Rare Attack, BENIGN): {macro:.4f}")

    out = path("models/stage2_multiclass")
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "model.joblib")
    with open(out / "meta.json", "w", encoding="utf-8") as f:
        json.dump({"feature_set": fs, "params": params, "seed": seed,
                   "classes": list(model.classes_), "include_benign": ib,
                   "fit_seconds": fit_s, "val_macro_f1_main": macro},
                  f, indent=2, ensure_ascii=False)
    print(f"Đã lưu -> {out}")


if __name__ == "__main__":
    main()