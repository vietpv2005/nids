import argparse
import json
import time
import joblib
import numpy as np
import pandas as pd
from src.utils.config import load_config, path
from src.utils.io import load_split
from src.models.svm_factory import build_svm
from src.evaluation.metrics import threshold_recall_at_fpr

BENIGN = "BENIGN"


def make_sample_weight(labels, alpha):
    s = labels.value_counts()
    w = labels.map((1.0 / s) ** alpha).to_numpy()
    return w / w.mean()


def scores_to_pred(model, X, thr):
    """Trả về (s1_score, nhãn cuối, điểm lớp được chọn)."""
    # Dùng model để tỉnh điểm số => Từ đó phân loại
    d = model.decision_function(X)
    cls = model.classes_
    #classes_ là hàm của nimpy, trả về mảng các nhãn dùng để huấn luyện
    #b đi tìm vị trí của cột Benign trong danh sách nhãn, np.where... trả về 1 turple
    # Ví dụ: result = np.where(cls == BENIGN) = (array[2],) array là hàm biến [2] thành 1 mảng
    # đây ko phải là mảng tên array 
    # => [0][0]: truy cập phần tử đầu tiên, array[2] , rồi lấy giá trị, mảng array có 1 giá trị là 2 => chỉ số là 0
    b = int(np.where(cls == BENIGN)[0][0])
    att_idx = [i for i in range(len(cls)) if i != b]
    best_att = d[:, att_idx].argmax(axis=1)
    best_att_score = d[:, att_idx].max(axis=1)
    s1 = best_att_score - d[:, b]                       # càng cao càng nghi tấn công
    if thr is None:                                     # argmax thuần
        final = cls[d.argmax(axis=1)].astype(object)
        s1_pred = (final != BENIGN)
    else:
        s1_pred = s1 > thr
        final = np.where(s1_pred, cls[np.array(att_idx)[best_att]], BENIGN).astype(object)
    return s1, s1_pred.astype("int8"), final, np.where(s1_pred, best_att_score, np.nan)


def write_predictions(model, thr, split, fs, out_dir):
    X, meta = load_split(split, fs)
    s1, s1_pred, final, s2_score = scores_to_pred(model, X.to_numpy(), thr)
    out = pd.DataFrame({
        "sample_id": meta["sample_id"].to_numpy(), "split": split,
        "y_true_binary": meta["label_binary"].to_numpy(),
        "y_true_multi": meta["label_multi"].to_numpy(),
        "s1_score": s1, "s1_threshold": 0.0 if thr is None else thr, "s1_pred": s1_pred,
        "s2_pred": np.where(s1_pred == 1, final, None), "s2_score": s2_score,
        "y_pred_final": final,
    })
    out_dir.mkdir(parents=True, exist_ok=True)
    f = out_dir / f"predictions_{split}.parquet"
    out.to_parquet(f, index=False)
    print(f"Đã lưu {len(out):,} dòng -> {f}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--train", action="store_true")
    ap.add_argument("--predict", action="store_true")
    ap.add_argument("--split", default="val", choices=["val", "test"])
    ap.add_argument("--confirm-test", action="store_true")
    ap.add_argument("--feature-set", default=None)
    ap.add_argument("--params", default=None)
    args = ap.parse_args()
    if args.split == "test" and not args.confirm_test:
        raise SystemExit("Chạy test cần --confirm-test (chỉ sau khi khóa mô hình/ngưỡng).")

    cfg = load_config("baseline_flat")
    seed = load_config("data")["seed"]
    mdir = path("models/flat_baseline")
    odir = path("outputs/flat_baseline")

    if args.train:
        fs = args.feature_set or cfg["feature_set"]
        params = json.load(open(args.params, encoding="utf-8")) if args.params else cfg["baseline"]
        # Lấy dữ liệu trả về 2 file, 1 file featuresm, 1 file metadata => code trong utils.io
        X_tr, m_tr = load_split("train", fs)
        y_tr = m_tr["label_multi"].reset_index(drop=True)
        print(f"Feature set: {fs} | Params: {params}\nTrain {X_tr.shape}")

        alpha = params.get("sw_alpha", 0.0)
        sw = make_sample_weight(y_tr, alpha) if alpha > 0 else None
        model = build_svm(params, seed)
        t0 = time.time()
        # Train model, dữ liệu đầu vào là X, nhãn học tập là y_tr (multi Label)
        model.fit(X_tr.to_numpy(), y_tr.to_numpy(), svm__sample_weight=sw)
        fit_s = time.time() - t0 # Đo thời gian Train
        print(f"Fit xong trong {fit_s:.0f}s | Lớp: {list(model.classes_)}")

        # Chọn ngưỡng trên VAL
        thr = None
        bo = cfg["benign_offset"]
        if bo["enabled"]:
            X_va, m_va = load_split("val", fs)
            s1_va, _, _, _ = scores_to_pred(model, X_va.to_numpy(), None)
            thr = threshold_recall_at_fpr(m_va["label_binary"].to_numpy(), s1_va, bo["target_fpr"])
            print(f"Ngưỡng Benign/Attack (FPR<={bo['target_fpr']:.2%}): {thr:.4f}")

        mdir.mkdir(parents=True, exist_ok=True)
        joblib.dump(model, mdir / "model.joblib")
        with open(mdir / "meta.json", "w", encoding="utf-8") as f:
            json.dump({"feature_set": fs, "params": params, "seed": seed, "threshold": thr,
                       "benign_offset": bo, "classes": list(model.classes_),
                       "fit_seconds": fit_s}, f, indent=2, ensure_ascii=False)
        write_predictions(model, thr, "val", fs, odir)

    elif args.predict:
        meta = json.load(open(mdir / "meta.json", encoding="utf-8"))
        model = joblib.load(mdir / "model.joblib")
        write_predictions(model, meta["threshold"], args.split, meta["feature_set"], odir)
    else:
        ap.error("Cần --train hoặc --predict")


if __name__ == "__main__":
    main()