import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler, FunctionTransformer, OneHotEncoder

COMMON_PORTS = [20, 21, 22, 23, 25, 53, 67, 80, 110, 123, 135, 137, 139, 143,
                389, 443, 445, 993, 995, 1433, 3306, 3389, 8080]
CATEGORICAL = ["Destination Port", "Protocol"]


def signed_log1p(X):
    X = np.asarray(X, dtype=np.float64)
    return np.sign(X) * np.log1p(np.abs(X))


def port_bucket(X):
    arr = np.asarray(X).ravel().astype(int)
    out = np.where(
        np.isin(arr, COMMON_PORTS), arr.astype(str),
        np.where(arr < 1024, "other_low",
                 np.where(arr < 49152, "registered", "ephemeral")),
    )
    return out.reshape(-1, 1)

# Chuyển các destination port thành các nhóm rồi tạo thành ma trận
# Như vậy 1 cột Destination Port sẽ tạo thành nhiều cột khác ví dụ cột 80, cột 443,....
# Tương tự với Protocol 
# Vì các số 80, 443,.. ko có nghĩa là lớn hơn hay gì => quy về 0/1 
def build_preprocessor(numeric_cols, use_port=True, use_protocol=True):
    transformers = [
        ("num", Pipeline([
            ("log", FunctionTransformer(signed_log1p, feature_names_out="one-to-one")),
            ("scale", StandardScaler()),
        ]), numeric_cols),
    ]
    if use_port:
        transformers.append(("port", Pipeline([
            ("bucket", FunctionTransformer(port_bucket, feature_names_out="one-to-one")),
            ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]), ["Destination Port"]))
    if use_protocol:
        transformers.append(("proto", OneHotEncoder(
            handle_unknown="ignore", sparse_output=False), ["Protocol"]))
    return ColumnTransformer(transformers, sparse_threshold=0)