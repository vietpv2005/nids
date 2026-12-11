import argparse
import json
import time
import joblib
import numpy as np
from src.utils.config import load_config, path
from src.utils.io import load_split
from src.models.svm_factory import build_svm
from src.evaluation.metrics import (binary_metrics, threshold_max_f1,
                                    threshold_recall_at_fpr)
from src.tuning.objectives import stratified_subsample, make_sample_weight
def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", action="store_true")
    ap.add_argument("--feature-set", default=None)
    ap.add_argument("--params", default=None,
                    help="đường dẫn best_params.json (từ Optuna); mặc định dùng baseline")
    args = ap.parse_args()

    cfg = load_config("stage1_binary")
    seed = load_config("data")["seed"]
    fs = args.feature_set or cfg["feature_set"]

    if args.params:
        params = json.load(open(args.params, encoding="utf-8"))
    else:
        params = cfg["baseline"]
    print(f"Feature set: {fs} | Params: {params}")

    X_tr, m_tr = load_split("train", fs)
    X_va, m_va = load_split("val", fs)

    TRAIN_ROWS = 500_000        # hạ xuống 400_000 nếu thiếu RAM
    X_tr, m_tr = stratified_subsample(X_tr, m_tr, TRAIN_ROWS, seed)   # chia theo label_multi

    y_tr, y_va = m_tr["label_binary"].to_numpy(), m_va["label_binary"].to_numpy()
    print(f"Train {X_tr.shape} (attack {y_tr.mean():.1%}) | Val {X_va.shape}")

    alpha = params.get("sw_alpha", 0.0)
    sw = make_sample_weight(m_tr["label_multi"], alpha) if alpha > 0 else None

    model = build_svm(params, seed)
    t0 = time.time()
    model.fit(X_tr.to_numpy(), y_tr, svm__sample_weight=sw)
    fit_s = time.time() - t0
    print(f"Fit xong trong {fit_s:.0f}s")

    # Chọn ngưỡng trên VAL
    s_va = model.decision_function(X_va.to_numpy())
    tcfg = cfg["threshold"]
    if tcfg["method"] == "recall_at_fpr":
        thr = threshold_recall_at_fpr(y_va, s_va, tcfg["target_fpr"])
    else:
        thr = threshold_max_f1(y_va, s_va)

    default_m = binary_metrics(y_va, s_va, 0.0)     # ngưỡng mặc định của SVM
    tuned_m = binary_metrics(y_va, s_va, thr)
    print("\nVAL @ ngưỡng 0 :", {k: round(v, 4) for k, v in default_m.items()})
    print("VAL @ ngưỡng đã chọn:", {k: round(v, 4) for k, v in tuned_m.items()})

    # Recall theo từng lớp tấn công ở ngưỡng đã chọn (chẩn đoán lỗi tầng 1)
    att = m_va[m_va["label_binary"] == 1].copy()
    att["detected"] = (s_va[att.index] > thr).astype(int)
    per_class = att.groupby("label_multi")["detected"].agg(["mean", "size"])
    per_class.columns = ["recall", "support"]
    print("\nRecall tầng 1 theo lớp (val):\n", per_class.round(4))

    out = path("models/stage1_binary")
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, out / "model.joblib")
    with open(out / "meta.json", "w", encoding="utf-8") as f:
        json.dump({"feature_set": fs, "params": params, "seed": seed,
                   "threshold": thr, "threshold_method": tcfg,
                   "fit_seconds": fit_s,
                   "val_metrics": tuned_m, "val_metrics_thr0": default_m,
                   "val_recall_by_class": per_class["recall"].to_dict()},
                  f, indent=2, ensure_ascii=False)
    print(f"\nĐã lưu model + meta.json (ngưỡng đã khóa) -> {out}")


if __name__ == "__main__":
    main()