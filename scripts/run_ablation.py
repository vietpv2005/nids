"""Ablation bộ đặc trưng: cùng siêu tham số (Optuna trên 'full'), train lại + chọn lại ngưỡng.

Chỉ đánh giá trên VAL. Model 'final' trong models/ được sao lưu và khôi phục nguyên vẹn.
Chạy lại được (resume): bộ nào đã có result.json sẽ bị bỏ qua, trừ khi --force.
"""
import argparse
import json
import shutil
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import f1_score, recall_score

from src.data import preprocessing  # noqa: F401  (để joblib nạp được hàm tùy biến)
from src.models.two_stage_pipeline import combine
from src.utils.config import load_config, processed_dir
from src.utils.io import load_split

MODEL_DIRS = ["models/stage1_binary", "models/stage2_multiclass"]
ABL = ROOT / "experiments" / "ablation"
BACKUP = ABL / "_backup_final"
P1 = ROOT / "optuna/stage1/best_params.json"
P2 = ROOT / "optuna/stage2/best_params.json"
BENIGN = "BENIGN"


# ---------------- sao lưu / khôi phục ----------------
def backup_models():
    if BACKUP.exists():
        print("[!] Thấy backup của lần chạy trước (bị gián đoạn) -> khôi phục models từ backup.")
        restore_models()
    BACKUP.mkdir(parents=True, exist_ok=True)
    for d in MODEL_DIRS:
        shutil.copytree(ROOT / d, BACKUP / Path(d).name, dirs_exist_ok=True)


def restore_models():
    for d in MODEL_DIRS:
        src = BACKUP / Path(d).name
        if src.exists():
            shutil.copytree(src, ROOT / d, dirs_exist_ok=True)


def verify_and_cleanup():
    ok = all((ROOT / d / "model.joblib").stat().st_size ==
             (BACKUP / Path(d).name / "model.joblib").stat().st_size for d in MODEL_DIRS)
    if ok:
        shutil.rmtree(BACKUP)
        print("Đã khôi phục models/ về bản final (đã xóa backup tạm).")
    else:
        print(f"[!] Kích thước model sau khôi phục không khớp, GIỮ backup tại {BACKUP}")


def run(*args):
    cmd = [sys.executable, "-m", *args]
    print("\n>>", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


# ---------------- dự đoán + chỉ số ----------------
def batched(model, Z, bs=100_000):
    if len(Z) == 0:
        return np.empty((0,))
    return np.concatenate([model.decision_function(Z[i:i + bs]) for i in range(0, len(Z), bs)])


def predict_val(fs, d1, d2):
    s1 = joblib.load(d1 / "model.joblib")
    s2 = joblib.load(d2 / "model.joblib")
    thr = json.load(open(d1 / "meta.json", encoding="utf-8"))["threshold"]
    X, meta = load_split("val", fs)
    Xn = X.to_numpy()
    sc1 = batched(s1, Xn)
    idx = np.where(sc1 > thr)[0]
    if len(idx):
        d = batched(s2, Xn[idx])
        p2, sc2 = s2.classes_[d.argmax(axis=1)].astype(object), d.max(axis=1)
    else:
        p2, sc2 = np.array([], dtype=object), np.array([])
    _, _, _, final = combine(sc1, thr, p2, sc2, None)
    return meta, final


def evaluate_run(fs, d1, d2):
    meta, final = predict_val(fs, d1, d2)
    yt, yb = meta["label_multi"].to_numpy(), meta["label_binary"].to_numpy()
    pb = (final != BENIGN).astype(int)
    tp = int(((pb == 1) & (yb == 1)).sum()); fp = int(((pb == 1) & (yb == 0)).sum())
    fn = int(((pb == 0) & (yb == 1)).sum()); tn = int(((pb == 0) & (yb == 0)).sum())

    excl = load_config("labels").get("exclude_from_main_metric", [])
    labels = sorted(set(yt))
    att = [c for c in labels if c != BENIGN and c not in excl]
    rec = dict(zip(labels, recall_score(yt, final, labels=labels, average=None, zero_division=0)))
    f1 = dict(zip(labels, f1_score(yt, final, labels=labels, average=None, zero_division=0)))

    m1 = json.load(open(d1 / "meta.json", encoding="utf-8"))
    m2 = json.load(open(d2 / "meta.json", encoding="utf-8"))
    pm = json.load(open(processed_dir(fs, "common") / "preprocessing.json", encoding="utf-8"))
    summary = {
        "n_features": pm["n_features_out"],
        "n_dropped_corr": len(pm.get("dropped_corr_cols", [])),
        "macro_f1_attack": f1_score(yt, final, labels=att, average="macro", zero_division=0),
        "macro_f1_with_benign": f1_score(yt, final, labels=att + [BENIGN], average="macro", zero_division=0),
        "recall_binary": tp / (tp + fn), "precision_binary": tp / (tp + fp),
        "fpr": fp / (fp + tn), "false_alarms": fp, "missed_attacks": fn,
        "bot_recall": rec.get("Bot"), "bot_f1": f1.get("Bot"),
        "web_attack_f1": f1.get("Web Attack"),
        "s1_threshold": m1["threshold"],
        "fit_s1_sec": m1.get("fit_seconds"), "fit_s2_sec": m2.get("fit_seconds"),
    }
    conv = lambda d: {k: (None if v is None else float(v)) for k, v in d.items()}
    return {"feature_set": fs, "summary": conv(summary), "recall": conv(rec), "f1": conv(f1)}


# ---------------- điều phối ----------------
def train_one(fs, refinalize):
    if refinalize or not (processed_dir(fs, "common") / "preprocessing.pkl").exists():
        run("src.data.finalize_training", "--feature-set", fs)
    else:
        print(f"[{fs}] Dữ liệu processed đã có, bỏ qua finalize_training (dùng --refinalize để làm lại).")
    run("src.models.stage1", "--train", "--feature-set", fs, "--params", str(P1))
    run("src.models.stage2", "--train", "--feature-set", fs, "--params", str(P2))
    out = ABL / fs / "models"
    for d in MODEL_DIRS:
        shutil.copytree(ROOT / d, out / Path(d).name, dirs_exist_ok=True)
    restore_models()          # trả models/ về bản final ngay sau mỗi bộ


def main():
    all_sets = [k for k in load_config("data")["feature_sets"] if k != "full"]
    ap = argparse.ArgumentParser()
    ap.add_argument("--sets", nargs="+", default=all_sets, choices=all_sets)
    ap.add_argument("--no-full", action="store_true", help="không tính lại dòng tham chiếu 'full'")
    ap.add_argument("--refinalize", action="store_true", help="làm lại tiền xử lý dù đã có")
    ap.add_argument("--force", action="store_true", help="chạy lại cả bộ đã có kết quả")
    args = ap.parse_args()

    for p in (P1, P2):
        if not p.exists():
            raise SystemExit(f"Thiếu {p} (chạy Optuna trước).")
    for d in MODEL_DIRS:
        if not (ROOT / d / "model.joblib").exists() and not BACKUP.exists():
            raise SystemExit(f"Thiếu {d}/model.joblib: chưa có mô hình final để làm mốc.")

    ABL.mkdir(parents=True, exist_ok=True)
    t_all = time.time()
    backup_models()
    results = {}
    try:
        if not args.no_full:                      # mốc 'full': đánh giá model final, không train lại
            print("\n=== full (tham chiếu, model final) ===")
            full_fs = load_config("data")["default_feature_set"]
            results["full"] = evaluate_run(full_fs, BACKUP / "stage1_binary", BACKUP / "stage2_multiclass")
            (ABL / "full").mkdir(exist_ok=True)
            json.dump(results["full"], open(ABL / "full" / "result.json", "w", encoding="utf-8"), indent=2)
            print(f"full: macro-F1 tấn công = {results['full']['summary']['macro_f1_attack']:.4f} "
                  f"(phải khớp số val đã báo, ~0.9435; lệch nhiều là có lỗi)")

        for fs in args.sets:
            rf = ABL / fs / "result.json"
            if rf.exists() and not args.force:
                print(f"\n=== {fs}: đã có kết quả, bỏ qua (--force để chạy lại) ===")
                results[fs] = json.load(open(rf, encoding="utf-8"))
                continue
            print(f"\n=== {fs} ===")
            t0 = time.time()
            train_one(fs, args.refinalize)
            res = evaluate_run(fs, ABL / fs / "models" / "stage1_binary",
                               ABL / fs / "models" / "stage2_multiclass")
            res["total_minutes"] = round((time.time() - t0) / 60, 1)
            json.dump(res, open(rf, "w", encoding="utf-8"), indent=2)
            results[fs] = res
            print(f"{fs}: macro-F1 tấn công = {res['summary']['macro_f1_attack']:.4f} "
                  f"| FPR = {res['summary']['fpr']:.3%} | {res['total_minutes']} phút")
    finally:
        restore_models()
        verify_and_cleanup()

    # ---------------- tổng hợp ----------------
    if not results:
        return
    summ = pd.DataFrame({k: v["summary"] for k, v in results.items()}).T
    if "full" in summ.index:
        summ["d_macro_f1_vs_full"] = summ["macro_f1_attack"] - summ.loc["full", "macro_f1_attack"]
    rec = pd.DataFrame({k: v["recall"] for k, v in results.items()})
    f1 = pd.DataFrame({k: v["f1"] for k, v in results.items()})

    tab = ROOT / "reports" / "tables"
    tab.mkdir(parents=True, exist_ok=True)
    summ.round(5).to_csv(tab / "ablation_val_summary.csv")
    rec.round(4).to_csv(tab / "ablation_val_per_class_recall.csv")
    f1.round(4).to_csv(tab / "ablation_val_per_class_f1.csv")

    pd.set_option("display.width", 200); pd.set_option("display.max_columns", None)
    show = ["n_features", "macro_f1_attack", "d_macro_f1_vs_full", "recall_binary", "fpr",
            "false_alarms", "bot_recall", "bot_f1", "web_attack_f1", "fit_s1_sec", "fit_s2_sec"]
    print("\n=== TỔNG HỢP ABLATION (val) ===")
    print(summ[[c for c in show if c in summ.columns]].round(4))
    print("\n[F1 từng lớp]\n", f1.round(3))
    print(f"\nĐã lưu 3 bảng vào {tab} | tổng thời gian {(time.time() - t_all) / 60:.0f} phút")


if __name__ == "__main__":
    main()