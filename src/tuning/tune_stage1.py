import argparse
import json
import warnings
import numpy as np
import optuna
from src.utils.config import load_config, path
from src.utils.io import load_split
from src.models.svm_factory import build_svm
from src.evaluation.metrics import threshold_recall_at_fpr
from src.tuning.objectives import stratified_subsample, make_sample_weight

warnings.filterwarnings("ignore")


def subsample_val(X, m, n_benign, seed):
    rng = np.random.default_rng(seed)
    ben = np.where(m["label_binary"] == 0)[0]
    att = np.where(m["label_binary"] == 1)[0]
    ben = rng.choice(ben, size=min(n_benign, len(ben)), replace=False)
    sel = np.sort(np.concatenate([ben, att]))
    return X.iloc[sel].to_numpy(), m.iloc[sel].reset_index(drop=True)


def score_model(model, Xv, mv, target_fpr, excl):
    s = model.decision_function(Xv)
    thr = threshold_recall_at_fpr(mv["label_binary"].to_numpy(), s, target_fpr)
    att = mv[mv["label_binary"] == 1].copy()
    att["det"] = s[att.index] > thr
    rec = att.groupby("label_multi")["det"].mean()
    rec = rec[[c for c in rec.index if c not in excl]]
    return float(rec.mean()), rec.round(4).to_dict()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--trials", type=int, default=30)
    ap.add_argument("--timeout", type=int, default=None, help="giây")
    ap.add_argument("--train-rows", type=int, default=200_000)
    ap.add_argument("--val-benign", type=int, default=100_000)
    ap.add_argument("--feature-set", default=None)
    args = ap.parse_args()

    cfg = load_config("stage1_binary")
    seed = load_config("data")["seed"]
    excl = load_config("labels").get("exclude_from_main_metric", [])
    fs = args.feature_set or cfg["feature_set"]
    target_fpr = cfg["threshold"]["target_fpr"]

    X_tr, m_tr = load_split("train", fs)
    X_tr, m_tr = stratified_subsample(X_tr, m_tr, args.train_rows, seed)
    Xt, yt = X_tr.to_numpy(), m_tr["label_binary"].to_numpy()
    X_va, m_va = load_split("val", fs)
    Xv, mv = subsample_val(X_va, m_va, args.val_benign, seed)
    print(f"Tune trên train {Xt.shape} | val {Xv.shape} | feature set {fs}")

    def objective(trial):
        use_kernel = trial.suggest_categorical("use_kernel", [False, True])
        params = {
            "use_kernel": use_kernel,
            "C": trial.suggest_float("C", 1e-3, 1e2, log=True),
            "sw_alpha": trial.suggest_float("sw_alpha", 0.0, 0.7),
            "class_weight": None, "penalty": "l2", "max_iter": 2000,
        }
        if use_kernel:
            params["gamma"] = trial.suggest_float("gamma", 1e-3, 0.3, log=True)
            params["n_components"] = trial.suggest_categorical("n_components", [200, 300, 500])
        sw = make_sample_weight(m_tr["label_multi"], params["sw_alpha"]) if params["sw_alpha"] > 0 else None
        model = build_svm(params, seed)
        model.fit(Xt, yt, svm__sample_weight=sw)
        score, per_class = score_model(model, Xv, mv, target_fpr, excl)
        trial.set_user_attr("recall_by_class", per_class)
        return score

    out = path("optuna/stage1"); out.mkdir(parents=True, exist_ok=True)
    study = optuna.create_study(
        direction="maximize", study_name=f"stage1_{fs}",
        sampler=optuna.samplers.TPESampler(seed=seed),
        storage=f"sqlite:///{(out / 'study.db').as_posix()}", load_if_exists=True)
    if len(study.trials) == 0:     # trial đầu = baseline để có mốc so sánh
        study.enqueue_trial({"use_kernel": False, "C": 1.0, "sw_alpha": 0.0})
    study.optimize(objective, n_trials=args.trials, timeout=args.timeout)

    b = study.best_trial
    best = {"use_kernel": b.params["use_kernel"], "C": b.params["C"],
            "sw_alpha": b.params["sw_alpha"], "class_weight": None,
            "penalty": "l2", "max_iter": 5000}
    if best["use_kernel"]:
        best["gamma"], best["n_components"] = b.params["gamma"], b.params["n_components"]
    with open(out / "best_params.json", "w", encoding="utf-8") as f:
        json.dump(best, f, indent=2)
    study.trials_dataframe().sort_values("value", ascending=False).to_csv(out / "trials.csv", index=False)
    print(f"\nBest score (mean recall @FPR<={target_fpr:.0%}): {b.value:.4f}")
    print("Recall theo lớp:", b.user_attrs["recall_by_class"])
    print("Params:", best)


if __name__ == "__main__":
    main()