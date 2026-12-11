"""Hàm dự đoán dùng chung cho notebook, CLI và Streamlit.

Đầu vào : DataFrame/CSV thô kiểu CICFlowMeter (có thể thiếu cột Label).
Đầu ra  : DataFrame, mỗi dòng đầu vào = 1 dòng kết quả (giữ nguyên thứ tự).
Dòng không dự đoán được (NaN/Inf/không phải số) có prediction = "INVALID".
"""
from __future__ import annotations

import argparse
import json
import re

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import classification_report, confusion_matrix

from src.data import preprocessing  # noqa: F401  (để joblib nạp được signed_log1p, port_bucket)
from src.models.two_stage_pipeline import combine
from src.utils.config import load_config, path, processed_dir

BENIGN = "BENIGN"
INVALID = "INVALID"
INFO_COLS = ["Flow ID", "Source IP", "Source Port", "Destination IP", "Timestamp"]


class InputError(ValueError):
    """Dữ liệu đầu vào không hợp lệ (hiển thị được cho người dùng)."""


class MissingColumnsError(InputError):
    def __init__(self, missing):
        self.missing = list(missing)
        shown = ", ".join(self.missing[:8]) + (" ..." if len(self.missing) > 8 else "")
        super().__init__(f"Thiếu {len(self.missing)} cột bắt buộc: {shown}")


def _normalize_label(s) -> str:
    s = str(s).strip()
    return re.sub(r"\s*[^\x20-\x7E]+\s*", " - ", s)   # "Web Attack \x96 XSS" -> "Web Attack - XSS"


class NIDSPredictor:
    def __init__(self, batch_size: int = 100_000):
        m1 = json.load(open(path("models/stage1_binary/meta.json"), encoding="utf-8"))
        m2 = json.load(open(path("models/stage2_multiclass/meta.json"), encoding="utf-8"))
        if m1["feature_set"] != m2["feature_set"]:
            raise RuntimeError(f"Feature set lệch: s1={m1['feature_set']} s2={m2['feature_set']}")
        if m1.get("threshold") is None:
            raise RuntimeError("Tầng 1 chưa khóa ngưỡng (meta.json thiếu threshold).")

        self.feature_set = m1["feature_set"]
        self.threshold = float(m1["threshold"])
        self.batch_size = batch_size

        pdir = processed_dir(self.feature_set, "common")
        pm = json.load(open(pdir / "preprocessing.json", encoding="utf-8"))
        self.required = pm["numeric_cols"] + pm["categorical_cols"]
        self.pre = joblib.load(pdir / "preprocessing.pkl")
        self.s1 = joblib.load(path("models/stage1_binary/model.joblib"))
        self.s2 = joblib.load(path("models/stage2_multiclass/model.joblib"))

        rej = load_config("pipeline")["reject"]
        self.reject_thr = rej["threshold"] if rej["enabled"] else None
        self.label_map = load_config("labels")["label_map"]

    # ---------- nội bộ ----------
    def _batched_decision(self, model, Z):
        parts = [model.decision_function(Z[i:i + self.batch_size])
                 for i in range(0, len(Z), self.batch_size)]
        return np.concatenate(parts) if parts else np.empty(0)

    def _prepare(self, df: pd.DataFrame):
        if df is None or len(df) == 0:
            raise InputError("File rỗng, không có dòng dữ liệu nào.")
        df = df.copy()
        df.columns = df.columns.astype(str).str.strip()
        df = df.loc[:, ~df.columns.duplicated()]
        missing = [c for c in self.required if c not in df.columns]
        if missing:
            raise MissingColumnsError(missing)
        X = df[self.required].apply(pd.to_numeric, errors="coerce")
        X = X.replace([np.inf, -np.inf], np.nan)
        valid = ~X.isna().any(axis=1).to_numpy()
        return df, X, valid

    # ---------- API chính ----------
    def predict(self, df: pd.DataFrame, row_offset: int = 0) -> pd.DataFrame:
        df, X, valid = self._prepare(df)
        n = len(df)
        s1_score = np.full(n, np.nan)
        s1_pred = np.zeros(n, dtype="int8")
        s2_pred = np.full(n, None, dtype=object)
        s2_score = np.full(n, np.nan)
        final = np.full(n, INVALID, dtype=object)

        iv = np.where(valid)[0]
        if len(iv):
            Z = self.pre.transform(X.iloc[iv].astype("float32")).astype("float32")
            sc1 = self._batched_decision(self.s1, Z)
            att = np.where(sc1 > self.threshold)[0]
            if len(att):
                d2 = self._batched_decision(self.s2, Z[att])
                p2 = self.s2.classes_[d2.argmax(axis=1)].astype(object)
                sc2 = d2.max(axis=1)
            else:
                p2, sc2 = np.array([], dtype=object), np.array([])
            a, p, s, f = combine(sc1, self.threshold, p2, sc2, self.reject_thr)
            s1_score[iv], s1_pred[iv], s2_pred[iv], s2_score[iv], final[iv] = sc1, a, p, s, f

        out = pd.DataFrame({
            "row": np.arange(n) + row_offset,
            "valid": valid,
            "s1_score": s1_score, "s1_pred": s1_pred,
            "s2_pred": s2_pred, "s2_score": s2_score,
            "prediction": final,
        })
        out["is_attack"] = ~out["prediction"].isin([BENIGN, INVALID])

        for c in INFO_COLS:                                  # cột nhận diện, chỉ để hiển thị
            if c in df.columns:
                out[c] = df[c].to_numpy()
        if "Label" in df.columns:                            # nếu có nhãn thật thì giữ để đối chiếu
            raw = df["Label"].map(_normalize_label)
            out["true_label"] = raw.map(lambda x: self.label_map.get(x, x)).to_numpy()
        return out

    def predict_csv(self, file, chunksize: int = 200_000, encoding: str = "latin-1") -> pd.DataFrame:
        """file: đường dẫn hoặc file-like (Streamlit UploadedFile). Đọc theo khối để đỡ tốn RAM."""
        parts, offset = [], 0
        try:
            for chunk in pd.read_csv(file, encoding=encoding, low_memory=False, chunksize=chunksize):
                chunk = chunk.dropna(how="all")
                if len(chunk) == 0:
                    continue
                parts.append(self.predict(chunk, row_offset=offset))
                offset += len(chunk)
        except (pd.errors.ParserError, pd.errors.EmptyDataError, UnicodeDecodeError) as e:
            raise InputError(f"Không đọc được file CSV: {e}") from e
        if not parts:
            raise InputError("File rỗng, không có dòng dữ liệu nào.")
        return pd.concat(parts, ignore_index=True)


def evaluate(result: pd.DataFrame) -> dict:
    """Đối chiếu với nhãn thật (chỉ khi CSV có cột Label). Bỏ qua dòng INVALID."""
    if "true_label" not in result.columns:
        raise InputError("Dữ liệu không có cột Label nên không đối chiếu được.")
    r = result[result["valid"]]
    yt, yp = r["true_label"].to_numpy(), r["prediction"].to_numpy()
    tb = (yt != BENIGN).astype(int)
    pb = r["is_attack"].astype(int).to_numpy()
    tn, fp, fn, tp = confusion_matrix(tb, pb, labels=[0, 1]).ravel()
    div = lambda a, b: float(a / b) if b else 0.0
    prec, rec = div(tp, tp + fp), div(tp, tp + fn)
    return {
        "n_valid": int(len(r)), "n_invalid": int((~result["valid"]).sum()),
        "binary": {"precision": prec, "recall": rec,
                   "f1": div(2 * prec * rec, prec + rec), "fpr": div(fp, fp + tn),
                   "tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "per_class": pd.DataFrame(
            classification_report(yt, yp, zero_division=0, output_dict=True)).T,
    }


def main():
    ap = argparse.ArgumentParser(description="Dự đoán Benign/Attack từ file CSV flow")
    ap.add_argument("input")
    ap.add_argument("--out", default=None, help="đường dẫn CSV kết quả")
    ap.add_argument("--chunksize", type=int, default=200_000)
    args = ap.parse_args()

    res = NIDSPredictor().predict_csv(args.input, chunksize=args.chunksize)
    print(f"{len(res):,} flow | không hợp lệ: {(~res['valid']).sum():,} | "
          f"bị báo tấn công: {int(res['is_attack'].sum()):,}")
    print(res["prediction"].value_counts())
    if "true_label" in res.columns:
        ev = evaluate(res)
        print("\n[Đối chiếu nhãn thật]", {k: round(v, 4) if isinstance(v, float) else v
                                          for k, v in ev["binary"].items()})
    if args.out:
        res.to_csv(args.out, index=False)
        print(f"Đã lưu -> {args.out}")


if __name__ == "__main__":
    main()