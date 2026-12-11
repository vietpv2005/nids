import numpy as np
from src.models.two_stage_pipeline import combine


def test_benign_never_goes_to_stage2_and_labels_align():
    s1 = np.array([-1.0, 2.0, -0.5, 3.0])          # mẫu 1 và 3 bị báo Attack
    s1_pred, s2_pred, s2_score, final = combine(
        s1, 0.0, np.array(["DDoS", "BENIGN"], dtype=object), np.array([1.2, 0.4]))
    assert list(s1_pred) == [0, 1, 0, 1]
    assert list(final) == ["BENIGN", "DDoS", "BENIGN", "BENIGN"]   # tầng 2 sửa FP ở mẫu 3
    assert s2_pred[0] is None and np.isnan(s2_score[2])


def test_reject_marks_low_confidence_unknown():
    s1 = np.array([1.0, 1.0])
    _, _, _, final = combine(s1, 0.0, np.array(["Bot", "DDoS"], dtype=object),
                             np.array([-0.9, 0.8]), reject_thr=-0.5)
    assert list(final) == ["Unknown Attack", "DDoS"]