import argparse
import pandas as pd
from sklearn.metrics import f1_score, recall_score
from src.utils.config import load_config, path


def load(p):
    return pd.read_parquet(path(p))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runs", nargs="+", required=True,
                    help="tên=đường_dẫn, ví dụ two_stage=outputs/two_stage/predictions_val.parquet")
    args = ap.parse_args()
    excl = load_config("labels").get("exclude_from_main_metric", [])

    runs = {a.split("=")[0]: load(a.split("=")[1]) for a in args.runs}
    first = next(iter(runs.values()))
    for n, d in runs.items():   # phải cùng tập mẫu
        assert (d["sample_id"].to_numpy() == first["sample_id"].to_numpy()).all(), f"{n} lệch sample_id"

    labels = sorted(set(first["y_true_multi"]))
    rows = {}
    for n, d in runs.items():
        yt, yp = d["y_true_multi"], d["y_pred_final"]
        r = recall_score(yt, yp, labels=labels, average=None, zero_division=0)
        f = f1_score(yt, yp, labels=labels, average=None, zero_division=0)
        rows[(n, "recall")] = dict(zip(labels, r))
        rows[(n, "f1")] = dict(zip(labels, f))
    tab = pd.DataFrame(rows)
    print(tab.round(3))

    main_att = [c for c in labels if c not in excl and c != "BENIGN"]
    print("\nTổng hợp:")
    for n, d in runs.items():
        yt, yp = d["y_true_multi"], d["y_pred_final"]
        ben = d[d["y_true_binary"] == 0]
        print(f"  {n:<14} macro-F1(tấn công)={f1_score(yt, yp, labels=main_att, average='macro', zero_division=0):.4f}"
              f" | FPR={(ben['y_pred_final'] != 'BENIGN').mean():.4%}"
              f" | recall nhị phân={(d[d['y_true_binary'] == 1]['y_pred_final'] != 'BENIGN').mean():.4f}")


if __name__ == "__main__":
    main()