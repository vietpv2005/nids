import numpy as np
import pandas as pd
import pytest
from src.utils.config import path
from src.predict import NIDSPredictor, MissingColumnsError, InputError, evaluate

ARTIFACTS = [path("models/stage1_binary/model.joblib"),
             path("models/stage2_multiclass/model.joblib")]
pytestmark = pytest.mark.skipif(not all(p.exists() for p in ARTIFACTS), reason="chưa train")


@pytest.fixture(scope="module")
def predictor():
    return NIDSPredictor()


@pytest.fixture(scope="module")
def sample():
    split = pd.read_parquet(path("splits/split_ids.parquet"))
    ids = split.loc[split["split"] == "test", "sample_id"].sample(3000, random_state=0).tolist()
    return pd.read_parquet(path("data/interim/merged.parquet"),
                           filters=[("sample_id", "in", ids)]).reset_index(drop=True)


def test_matches_two_stage_pipeline(predictor, sample):
    ref_path = path("outputs/two_stage/predictions_test.parquet")
    if not ref_path.exists():
        pytest.skip("chưa có predictions_test.parquet")
    ref = pd.read_parquet(ref_path).set_index("sample_id").loc[sample["sample_id"], "y_pred_final"]
    got = predictor.predict(sample)["prediction"].to_numpy()
    assert (got == ref.to_numpy()).mean() >= 0.999


def test_missing_column_raises(predictor, sample):
    with pytest.raises(MissingColumnsError) as e:
        predictor.predict(sample.drop(columns=["Flow Duration"]))
    assert "Flow Duration" in e.value.missing


def test_inf_row_marked_invalid_others_unchanged(predictor, sample):
    base = predictor.predict(sample.head(200))
    bad = sample.head(200).copy()
    bad.loc[5, "Flow Duration"] = np.inf
    res = predictor.predict(bad)
    assert res.loc[5, "prediction"] == "INVALID" and not res.loc[5, "valid"]
    others = res.index != 5
    assert (res.loc[others, "prediction"].to_numpy() == base.loc[others, "prediction"].to_numpy()).all()


def test_column_names_with_spaces(predictor, sample):
    renamed = sample.head(100).rename(columns={"Flow Duration": " Flow Duration"})
    assert predictor.predict(renamed)["valid"].all()


def test_empty_input_raises(predictor, sample):
    with pytest.raises(InputError):
        predictor.predict(sample.head(0))


def test_evaluate_with_labels(predictor, sample):
    ev = evaluate(predictor.predict(sample))
    assert ev["binary"]["recall"] > 0.9 and ev["binary"]["fpr"] < 0.02