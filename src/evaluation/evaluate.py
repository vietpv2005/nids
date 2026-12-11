import argparse
import json
import numpy as np
import pandas as pd
from sklearn.metrics import (classification_report, confusion_matrix, f1_score,
                             average_precision_score)
from src.utils.config import load_config, path

BENIGN = "BENIGN"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pred", default="outputs/two_stage/predictions_val.parquet")
    ap.add_argument("--tag", default=None, help="tên dùng cho file báo cáo")
    args = ap.parse_args()

    df = pd.read_parquet(path(args.pred))
    split = df["split"].iloc[0]
    tag = args.tag or f"two_stage_{split}"
    excl = load_config("labels").get("exclude_from_main_metric", [])
    yt, yp = df["y_true_multi"].to_numpy(), df["y_pred_final"].to_numpy()

    # ---------- 1. Nhị phân end-to-end ----------
    pb = (yp != BENIGN).astype(int)
    tb = df["y_true_binary"].to_numpy()
    tn, fp, fn, tp = confusion_matrix(tb, pb, labels=[0, 1]).ravel()
    binary = {
        "precision": tp / (tp + fp), "recall": tp / (tp + fn),
        "fpr": fp / (fp + tn), "ap_stage1": float(average_precision_score(tb, df["s1_score"])),
        "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp),
    }
    binary["f1"] = 2 * binary["precision"] * binary["recall"] / (binary["precision"] + binary["recall"])

    # ---------- 2. Multiclass end-to-end ----------
    labels = sorted(set(yt) | set(yp))
    rep = classification_report(yt, yp, labels=labels, digits=4, zero_division=0, output_dict=True)
    per_class = pd.DataFrame(rep).T.loc[labels, ["precision", "recall", "f1-score", "support"]]
    main_labels = [c for c in labels if c not in excl and c != "Unknown Attack"]
    attack_labels = [c for c in main_labels if c != BENIGN]
    macro_all = f1_score(yt, yp, labels=main_labels, average="macro", zero_division=0)
    macro_att = f1_score(yt, yp, labels=attack_labels, average="macro", zero_division=0)

    # ---------- 3. Lỗi lan truyền: mất ở tầng nào? ----------
    att = df[df["y_true_binary"] == 1].copy()
    att["lost_s1"] = att["s1_pred"] == 0
    att["wrong_s2"] = (att["s1_pred"] == 1) & (att["y_pred_final"] != att["y_true_multi"])
    att["correct"] = att["y_pred_final"] == att["y_true_multi"]
    prop = att.groupby("y_true_multi").agg(
        support=("correct", "size"), lost_at_s1=("lost_s1", "mean"),
        wrong_at_s2=("wrong_s2", "mean"), correct=("correct", "mean")).round(4)

    ben = df[df["y_true_binary"] == 0]
    ben_stats = {
        "benign_total": len(ben),
        "s1_false_alarm": int((ben["s1_pred"] == 1).sum()),
        "fixed_by_s2": int(((ben["s1_pred"] == 1) & (ben["y_pred_final"] == BENIGN)).sum()),
        "final_false_alarm": int((ben["y_pred_final"] != BENIGN).sum()),
    }

    # ---------- In và lưu ----------
    pd.set_option("display.width", 160)
    print(f"=== {tag} | {len(df):,} mẫu ===")
    print("\n[Nhị phân end-to-end]", {k: round(float(v), 4) for k, v in binary.items()})
    print("\n[Từng lớp, end-to-end]\n", per_class.round(4))
    print(f"\nMacro-F1 (bỏ {excl}), gồm BENIGN : {macro_all:.4f}")
    print(f"Macro-F1 (bỏ {excl}), chỉ tấn công: {macro_att:.4f}")
    print("\n[Mất ở tầng nào? (tỷ lệ trên số mẫu thật của lớp)]\n", prop)
    print("\n[Benign]", ben_stats)

    tab = path("reports/tables"); tab.mkdir(parents=True, exist_ok=True)
    per_class.round(4).to_csv(tab / f"{tag}_per_class.csv")
    prop.to_csv(tab / f"{tag}_error_propagation.csv")
    pd.DataFrame(confusion_matrix(yt, yp, labels=labels), index=labels, columns=labels)\
        .to_csv(tab / f"{tag}_confusion.csv")
    with open(tab / f"{tag}_summary.json", "w", encoding="utf-8") as f:
        json.dump({"binary": {k: float(v) for k, v in binary.items()},
                   "macro_f1_with_benign": macro_all, "macro_f1_attack_only": macro_att,
                   "excluded_labels": excl, "benign": ben_stats}, f, indent=2, ensure_ascii=False)
    print(f"\nĐã lưu bảng vào {tab}")


if __name__ == "__main__":
    main()