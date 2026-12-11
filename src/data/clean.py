import numpy as np
import pandas as pd
from src.utils.config import load_config, path


def main():
    cfg = load_config("data")
    lab = cfg["label_column"]
    meta = [c for c in cfg["meta_keep"]]

    df = pd.read_parquet(path(cfg["paths"]["raw_merged"]))
    report = {"rows_raw": len(df)}

    # 1. Bỏ cột định danh / cột trùng
    df = df.drop(columns=[c for c in cfg["drop_columns"] if c in df.columns])

    # 2. Xác định cột đặc trưng = tất cả trừ nhãn và metadata
    feat = [c for c in df.columns if c not in [lab] + meta]
    df[feat] = df[feat].apply(pd.to_numeric, errors="coerce") #chuyển tất cả dữ liệu về dạng số, nếu lỗi để NaN
    df[feat] = df[feat].replace([np.inf, -np.inf], np.nan)

    # Kiểm tra: cột nào NaN gần hết thì đang bị ép kiểu sai
    nan_ratio = df[feat].isna().mean() # Kiểm tra từng ô ở từng cột xem có phải NaN ko
    # Rồi mean => Tỉnh tỉ lệ % NaN ở từng cột
    bad = nan_ratio[nan_ratio > 0.5]
    if len(bad):
        raise ValueError(f"Các cột NaN > 50% (nghi ép kiểu sai): {bad.to_dict()}")
    report["columns_with_nan"] = {k: int(v) for k, v in df[feat].isna().sum().items() if v > 0}

    # 3. Loại dòng NaN/Inf
    report["rows_with_nan_or_inf"] = int(df[feat].isna().any(axis=1).sum()) # Kiểm tra theo chiều ngang, nếu có bất kì 1 giá trị NaN
    df = df.dropna(subset=feat) # Chỉ xét các cột features, bỏ qua Label + Metadata

    # 4. Loại trùng lặp theo đặc trưng + nhãn (trước khi chia tập, chống leakage)
    report["rows_duplicate"] = int(df.duplicated(subset=feat + [lab]).sum())
    df = df.drop_duplicates(subset=feat + [lab])

    if len(df) == 0:
        raise RuntimeError("Làm sạch xong còn 0 dòng, kiểm tra lại cột đặc trưng.")

    # 5. Cột hằng số (tính SAU khi làm sạch, chỉ báo cáo)
    report["constant_columns"] = [c for c in feat if df[c].nunique() <= 1]

    df[feat] = df[feat].astype("float32") #Lưu thành float32, ít số hơn, đỡ tốn RAM
    df = df.reset_index(drop=True) # Reset chỉ số
    df.insert(0, "sample_id", np.arange(len(df))) # Đánh chỉ số lại
    report["n_features"] = len(feat)
    report["rows_clean"] = len(df)

    out = path(cfg["paths"]["merged"])
    df.to_parquet(out, index=False)

    qa = path(cfg["paths"]["qa_dir"])
    qa.mkdir(parents=True, exist_ok=True)
    df[lab].value_counts().to_csv(qa / "label_counts_clean.csv")
    pd.Series(report).to_json(qa / "clean_report.json", indent=2, force_ascii=False)

    print(report)
    print(df[lab].value_counts())


if __name__ == "__main__":
    main()