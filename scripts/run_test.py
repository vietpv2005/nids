"""Chạy đánh giá TEST cho cấu hình đã khóa (2 tầng + flat baseline).

Chống dùng test để chọn mô hình: script ghi lại mã băm của model/meta đã test
vào experiments/test_runs.json và từ chối chạy lại cùng cấu hình (trừ khi --force).
Muốn thử bộ tham số khác: train lại -> mã băm đổi -> chạy được với --tag mới.
"""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REG = ROOT / "experiments" / "test_runs.json"
FILES = [
    "models/stage1_binary/model.joblib", "models/stage1_binary/meta.json",
    "models/stage2_multiclass/model.joblib", "models/stage2_multiclass/meta.json",
    "models/flat_baseline/model.joblib", "models/flat_baseline/meta.json",
]


def sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def run(*args):
    cmd = [sys.executable, "-m", *args]
    print("\n>>", " ".join(cmd))
    subprocess.run(cmd, cwd=ROOT, check=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", required=True, help="tên lần chạy, vd: final_v1")
    ap.add_argument("--skip-flat", action="store_true")
    ap.add_argument("--force", action="store_true", help="cho phép test lại cùng cấu hình")
    args = ap.parse_args()

    # 1. Kiểm tra file và mã băm cấu hình
    files = FILES[:4] if args.skip_flat else FILES
    missing = [f for f in files if not (ROOT / f).exists()]
    if missing:
        raise SystemExit(f"Thiếu file (chưa train?): {missing}")
    digest = {f: sha(ROOT / f) for f in files}

    m1 = json.load(open(ROOT / "models/stage1_binary/meta.json", encoding="utf-8"))
    m2 = json.load(open(ROOT / "models/stage2_multiclass/meta.json", encoding="utf-8"))
    if m1["feature_set"] != m2["feature_set"]:
        raise SystemExit(f"Feature set lệch: s1={m1['feature_set']} s2={m2['feature_set']}")
    if m1.get("threshold") is None:
        raise SystemExit("Tầng 1 chưa khóa ngưỡng (meta.json thiếu threshold).")

    reg = json.load(open(REG, encoding="utf-8")) if REG.exists() else {}
    for old_tag, rec in reg.items():
        if rec["hashes"] == digest and not args.force:
            raise SystemExit(f"Cấu hình này đã test ở lần '{old_tag}'. "
                             f"Train bộ tham số mới hoặc dùng --force (và ghi rõ trong báo cáo).")
    if args.tag in reg and not args.force:
        raise SystemExit(f"Tag '{args.tag}' đã tồn tại.")

    print(f"Feature set: {m1['feature_set']} | ngưỡng tầng 1: {m1['threshold']:.4f}")
    print(f"Tầng 1: {m1['params']}\nTầng 2: {m2['params']}")

    # 2. Dự đoán test
    run("src.models.two_stage_pipeline", "--predict", "--split", "test", "--confirm-test")
    if not args.skip_flat:
        run("src.models.flat_baseline", "--predict", "--split", "test", "--confirm-test")

    # 3. Lưu bản sao prediction (file gốc bị ghi đè ở lần sau)
    snap = ROOT / "experiments" / f"test_{args.tag}"
    snap.mkdir(parents=True, exist_ok=True)
    p2 = snap / "two_stage_predictions_test.parquet"
    shutil.copy(ROOT / "outputs/two_stage/predictions_test.parquet", p2)
    runs = [f"two_stage={p2.relative_to(ROOT).as_posix()}"]
    if not args.skip_flat:
        pf = snap / "flat_predictions_test.parquet"
        shutil.copy(ROOT / "outputs/flat_baseline/predictions_test.parquet", pf)
        runs.insert(0, f"flat={pf.relative_to(ROOT).as_posix()}")
    for f in files:
        if f.endswith("meta.json"):
            shutil.copy(ROOT / f, snap / f.replace("/", "__"))

    # 4. Đánh giá + so sánh
    run("src.evaluation.evaluate", "--pred", p2.relative_to(ROOT).as_posix(),
        "--tag", f"two_stage_test_{args.tag}")
    if not args.skip_flat:
        run("src.evaluation.evaluate", "--pred", pf.relative_to(ROOT).as_posix(),
            "--tag", f"flat_test_{args.tag}")
        run("src.evaluation.compare", "--runs", *runs)

    # 5. Ghi sổ
    reg[args.tag] = {"time": datetime.now().isoformat(timespec="seconds"),
                     "hashes": digest, "feature_set": m1["feature_set"],
                     "stage1_params": m1["params"], "stage2_params": m2["params"]}
    REG.parent.mkdir(exist_ok=True)
    with open(REG, "w", encoding="utf-8") as f:
        json.dump(reg, f, indent=2, ensure_ascii=False)
    print(f"\nXong. Kết quả: reports/tables/*_test_{args.tag}_*.csv | bản sao: {snap}")


if __name__ == "__main__":
    main()