from sklearn.pipeline import Pipeline
from sklearn.kernel_approximation import Nystroem
from sklearn.svm import LinearSVC


def build_svm(params: dict, seed: int = 42) -> Pipeline:
    """Dữ liệu đã được tiền xử lý ở finalize_training, nên ở đây chỉ có phần SVM."""
    # Gọi API xây dựng model Linear SVM hoặc dùng Nystroem xấp xỉ RBF svm
    steps = []
    if params.get("use_kernel", False):
        steps.append(("nys", Nystroem(kernel="rbf", gamma=params["gamma"],
                                      n_components=params["n_components"],
                                      random_state=seed)))
    penalty = params.get("penalty", "l2")
    steps.append(("svm", LinearSVC(
        C=params["C"],
        class_weight=params.get("class_weight"),
        penalty=penalty,
        dual="auto" if penalty == "l2" else False,
        max_iter=params.get("max_iter", 5000),
        tol=1e-3,
        random_state=seed,
    )))
    return Pipeline(steps)