import argparse
import json
import warnings
import numpy as np
import optuna
import pandas as pd
from sklearn.metrics import f1_score
from src.utils.config import load_config, path
from src.utils.io import load_split
from src.models.svm_factory import build_svm
from src.models.stage2 import stage1_flags
from src.tuning.objectives import stratified_subsample

warnings.filterwarnings("ignore")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=None)
    ap.add_argument("--train-rows", type=int, default=120_000)
    ap.add_argument("--feature-set", default=None)
    args = ap.parse_args()

    cfg = load_config("stage2_multiclass")
    seed = load_config("data")["seed"]
    excl = load_config("labels").get("exclude_from_main_metric", []) + ["BENIGN"]
    fs = args.feature_set or cfg["feature_set"]
    ib = cfg["include_benign"]

    # --- Train tầng 2 (tấn công thật + Benign bị tầng 1 báo nhầm) ---
    X_a, m_a = load_split("train", fs, "stage2_multiclass")
    y = m_a["label_multi"].to_numpy()
    if ib["enabled"]:
        m_all, flag, X_all = stage1_flags(fs, "train")
        pool = np.where((m_all["label_binary"] == 0).to_numpy() & flag)[0]
        k = min(len(pool), int(ib["max_ratio"] * len(X_a)))
        pick = np.random.default_rng(seed).choice(pool, size=k, replace=False)
        X_a = pd.concat([X_a, X_all.iloc[pick]], ignore_index=True)
        y = np.concatenate([y, np.full(k, "BENIGN", dtype=object)])
        del X_all
    meta = pd.DataFrame({"label_multi": y})
    X_tr, m_tr = stratified_subsample(X_a, meta, args.train_rows, seed)
    Xt, yt = X_tr.to_numpy(), m_tr["label_multi"].to_numpy()

    # --- Val: các mẫu tầng 1 báo Attack ---
    m_va, flag_va, X_va = stage1_flags(fs, "val")
    idx = np.where(flag_va)[0]
    Xv, yv = X_va.iloc[idx].to_numpy(), m_va["label_multi"].to_numpy()[idx]
    print(f"Tune tầng 2: train {Xt.shape} | val {Xv.shape} | feature set {fs}")

    def objective(trial):
        use_kernel = trial.suggest_categorical("use_kernel", [False, True])
        params = {"use_kernel": use_kernel,
                  "C": trial.suggest_float("C", 1e-3, 1e2, log=True),
                  "class_weight": trial.suggest_categorical("class_weight", [None, "balanced"]),
                  "penalty": "l2", "max_iter": 2000}
        if use_kernel:
            params["gamma"] = trial.suggest_float("gamma", 1e-3, 0.3, log=True)
            params["n_components"] = trial.suggest_categorical("n_components", [200, 300, 500])
        model = build_svm(params, seed)
        model.fit(Xt, yt)
        pred = model.predict(Xv)
        labels = [c for c in model.classes_ if c not in excl]
        f1s = f1_score(yv, pred, labels=labels, average=None, zero_division=0)
        trial.set_user_attr("f1_by_class", dict(zip(labels, np.round(f1s, 4))))
        return float(np.mean(f1s))

    out = path("optuna/stage2"); out.mkdir(parents=True, exist_ok=True)
    study = optuna.create_study(
        direction="maximize", study_name=f"stage2_{fs}",
        sampler=optuna.samplers.TPESampler(seed=seed),
        storage=f"sqlite:///{(out / 'study.db').as_posix()}", load_if_exists=True)
    if len(study.trials) == 0:
        study.enqueue_trial({"use_kernel": False, "C": 1.0, "class_weight": "balanced"})
    study.optimize(objective, n_trials=args.trials, timeout=args.timeout)

    b = study.best_trial
    best = {"use_kernel": b.params["use_kernel"], "C": b.params["C"],
            "class_weight": b.params["class_weight"], "penalty": "l2",
            "max_iter": 5000, "multi_class": "ovr"}
    if best["use_kernel"]:
        best["gamma"], best["n_components"] = b.params["gamma"], b.params["n_components"]
    with open(out / "best_params.json", "w", encoding="utf-8") as f:
        json.dump(best, f, indent=2)
    study.trials_dataframe().sort_values("value", ascending=False).to_csv(out / "trials.csv", index=False)
    print(f"\nBest macro-F1: {b.value:.4f}")
    print("F1 theo lớp:", b.user_attrs["f1_by_class"])
    print("Params:", best)


if __name__ == "__main__":
    main()