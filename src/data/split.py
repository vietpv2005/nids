import json
import pandas as pd
from sklearn.model_selection import train_test_split
from src.utils.config import load_config, path


def main():
    cfg = load_config("data")
    s, seed = cfg["split"], cfg["seed"]

    df = pd.read_parquet(path("data/interim/relabeled.parquet"),
                         columns=["sample_id", "label_multi"])
    ids, y = df["sample_id"].to_numpy(), df["label_multi"].to_numpy()

    # Bước 1: tách test. Bước 2: tách val từ phần còn lại (0.2 / 0.8 = 0.25)
    #Stratify = y: chia phân tầng, giữ tỉ lệ các nhãn theo đúng tỉ lệ chia
    #random_state: cố định quá trình chia => Lần nào chia cũng cho kết quả tương tự
    # Hàm chia ids, y thành 80 - 20, ở tập test ko quan tâm label vì đã lưu ở file relabel
    # chỉ cần sample id rồi có thể đối chiếu
    # Khi chia y vẫn còn lưu y_tv vì vẫn cần chia theo tỉ lệ nhãn khi chia Train - Valid
    tv_ids, test_ids, y_tv, _ = train_test_split(
        ids, y, test_size=s["test"], stratify=y, random_state=seed)
    train_ids, val_ids = train_test_split(
        tv_ids, test_size=s["val"] / (s["train"] + s["val"]),
        stratify=y_tv, random_state=seed)

    # Kiểm tra tính đúng đắn của các tập chia
    assert not (set(train_ids) & set(val_ids))
    assert not (set(train_ids) & set(test_ids))
    assert not (set(val_ids) & set(test_ids))
    assert len(train_ids) + len(val_ids) + len(test_ids) == len(ids)

    out = pd.concat([
        pd.DataFrame({"sample_id": train_ids, "split": "train"}),
        pd.DataFrame({"sample_id": val_ids, "split": "val"}),
        pd.DataFrame({"sample_id": test_ids, "split": "test"}),
    ]).sort_values("sample_id").reset_index(drop=True)

    path("splits").mkdir(exist_ok=True)
    out.to_parquet(path("splits/split_ids.parquet"), index=False)

    table = (df.merge(out, on="sample_id")
               .groupby(["label_multi", "split"]).size().unstack(fill_value=0)
               [["train", "val", "test"]])
    table.to_csv(path("splits/split_counts.csv"))
    with open(path("splits/manifest.json"), "w", encoding="utf-8") as f:
        json.dump({"seed": seed, "method": "stratified_random_by_label_multi",
                   "n_train": len(train_ids), "n_val": len(val_ids),
                   "n_test": len(test_ids)}, f, indent=2)


if __name__ == "__main__":
    main()