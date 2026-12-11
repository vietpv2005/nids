import pandas as pd
from src.utils.config import path


def test_splits_disjoint_and_complete():
    s = pd.read_parquet(path("splits/split_ids.parquet"))
    assert s["sample_id"].is_unique
    g = {k: set(v["sample_id"]) for k, v in s.groupby("split")}
    assert not (g["train"] & g["val"]) and not (g["train"] & g["test"]) and not (g["val"] & g["test"])


def test_every_class_in_every_split():
    t = pd.read_csv(path("splits/split_counts.csv"), index_col=0)
    assert (t > 0).all().all()