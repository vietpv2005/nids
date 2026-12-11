import argparse
import json
import joblib
import numpy as np
import pandas as pd
from src.utils.config import load_config, path
from src.utils.io import load_split


def combine(s1_score, thr, s2_pred_att, s2_score_att, reject_thr=None):
    """Ghép kết quả 2 tầng.
    s2_pred_att / s2_score_att chỉ gồm các mẫu tầng 1 báo Attack (theo thứ tự xuất hiện)."""
    # Lấy tổng số mẫu dự đoán
    n = len(s1_score)
    # Tạo mảng true / false các mẫu attack ví dụ is_att = [true, true, false,...]
    is_att = s1_score > thr
    # Lấy các mẫu attack, kết quả ví dụ: idx = [2,3,4,8,....]
    idx = np.where(is_att)[0]
    # Không khớp số lượng tầng 2 trả về thì ko ghép kết quả được
    assert len(idx) == len(s2_pred_att), "Số mẫu tầng 2 không khớp số mẫu tầng 1 báo Attack"

    # Tạo mảng với tổng số mẫu dự đoán
    final = np.full(n, "BENIGN", dtype=object)
    s2_pred = np.full(n, None, dtype=object)
    s2_score = np.full(n, np.nan)

    # Ghép kết quả dự đoán của tầng 2 vào mảng
    s2_pred[idx] = s2_pred_att
    # Ghép điểm số dự đoán của tầng 2 vào mảng
    s2_score[idx] = s2_score_att 
    # Ghép dự đoán cuối cùng 
    final[idx] = s2_pred_att                      # tầng 2 có thể sửa về BENIGN

    if reject_thr is not None:
        mask = (s2_score_att < reject_thr) & (s2_pred_att != "BENIGN")
        final[idx[mask]] = "Unknown Attack"
    return is_att.astype("int8"), s2_pred, s2_score, final


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--predict", action="store_true")
    ap.add_argument("--split", default="val", choices=["val", "test"])
    ap.add_argument("--confirm-test", action="store_true",
                    help="bắt buộc khi chạy split=test (chỉ chạy sau khi khóa mô hình/ngưỡng)")
    args = ap.parse_args()
    if args.split == "test" and not args.confirm_test:
        raise SystemExit("Chạy test cần --confirm-test. Chỉ chạy 1 lần sau khi khóa mọi thứ.")

    pcfg = load_config("pipeline")
    m1 = json.load(open(path("models/stage1_binary/meta.json"), encoding="utf-8"))
    m2 = json.load(open(path("models/stage2_multiclass/meta.json"), encoding="utf-8"))
    fs = pcfg["feature_set"]
    assert m1["feature_set"] == m2["feature_set"] == fs, (
        f"Feature set không khớp: pipeline={fs}, s1={m1['feature_set']}, s2={m2['feature_set']}")

    s1 = joblib.load(path("models/stage1_binary/model.joblib"))
    s2 = joblib.load(path("models/stage2_multiclass/model.joblib"))
    thr = m1["threshold"]

    X, meta = load_split(args.split, fs)
    Xn = X.to_numpy()
    s1_score = s1.decision_function(Xn)

    idx = np.where(s1_score > thr)[0]
    d2 = s2.decision_function(Xn[idx])                     # (n_att, n_classes)
    s2_pred_att = s2.classes_[d2.argmax(axis=1)].astype(object)
    s2_score_att = d2.max(axis=1)

    rej = pcfg["reject"]
    reject_thr = rej["threshold"] if rej["enabled"] else None
    s1_pred, s2_pred, s2_score, final = combine(s1_score, thr, s2_pred_att, s2_score_att, reject_thr)

    out = pd.DataFrame({
        "sample_id": meta["sample_id"].to_numpy(),
        "split": args.split,
        "y_true_binary": meta["label_binary"].to_numpy(),
        "y_true_multi": meta["label_multi"].to_numpy(),
        "s1_score": s1_score, "s1_threshold": thr, "s1_pred": s1_pred,
        "s2_pred": s2_pred, "s2_score": s2_score,
        "y_pred_final": final,
    })
    out_dir = path("outputs/two_stage")
    out_dir.mkdir(parents=True, exist_ok=True)
    f = out_dir / f"predictions_{args.split}.parquet"
    out.to_parquet(f, index=False)
    print(f"Đã lưu {len(out):,} dòng -> {f}")
    print(f"Tầng 1 báo Attack: {int(s1_pred.sum()):,} | cuối cùng khác BENIGN: {(final != 'BENIGN').sum():,}")


if __name__ == "__main__":
    main()