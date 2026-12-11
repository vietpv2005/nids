import pandas as pd
from src.utils.config import processed_dir

LABEL_COLS = ["sample_id", "label_raw", "label_multi", "label_binary"]


def load_split(split: str, feature_set: str | None = None, stage: str = "common"):
    """stage: 'common' (tầng 1) hoặc 'stage2_multiclass' (tầng 2).
    Trả về X (DataFrame đặc trưng) và bảng nhãn/ID."""
    df = pd.read_parquet(processed_dir(feature_set, stage) / f"{split}.parquet")
    return df.drop(columns=LABEL_COLS), df[LABEL_COLS]