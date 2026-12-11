import pandas as pd
from src.utils.config import load_config, path


def main():
    cfg = load_config("data")
    lab_cfg = load_config("labels")
    lab = cfg["label_column"]

    df = pd.read_parquet(path(cfg["paths"]["merged"]))
    unknown = set(df[lab].unique()) - set(lab_cfg["label_map"]) 
    #Lấy các nhãn ko trùng lặp trừ đi các nhãn định nghĩa trong label_map => Nếu còn giá trị
    # Có nhãn chưa định nghĩa, cần định nghĩa thêm
    if unknown:
        raise ValueError(f"Nhãn chưa có trong labels.yaml: {unknown}")

    df["label_raw"] = df[lab]
    df["label_multi"] = df[lab].map(lab_cfg["label_map"])
    df["label_binary"] = (df["label_multi"] != lab_cfg["benign_label"]).astype("int8")
    df = df.drop(columns=[lab])

    out = path("data/interim/relabeled.parquet")
    df.to_parquet(out, index=False)

    qa = path(cfg["paths"]["qa_dir"])
    df["label_multi"].value_counts().to_csv(qa / "label_counts_relabeled.csv")
    print(df["label_multi"].value_counts())
    print(f"Binary: {df['label_binary'].value_counts().to_dict()}")


if __name__ == "__main__":
    main()