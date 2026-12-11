import numpy as np
from sklearn.model_selection import train_test_split


def stratified_subsample(X, meta, n, seed, col="label_multi"):
    """Lấy n dòng, giữ tỷ lệ theo label_multi để Bot/Web Attack không bị thưa."""
    if len(X) <= n:
        return X.reset_index(drop=True), meta.reset_index(drop=True)
    sel, _ = train_test_split(np.arange(len(X)), train_size=n,
                              stratify=meta[col], random_state=seed)
    sel = np.sort(sel)
    return X.iloc[sel].reset_index(drop=True), meta.iloc[sel].reset_index(drop=True)


def make_sample_weight(labels, alpha):
    """w ~ (1/tần suất lớp)^alpha, chuẩn hóa trung bình = 1."""
    s = labels.value_counts()
    w = labels.map((1.0 / s) ** alpha).to_numpy()
    return w / w.mean()