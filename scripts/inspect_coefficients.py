import sys, json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import joblib

model = joblib.load("models/stage2_multiclass/model.joblib")
prep = joblib.load("data/processed/full/common/preprocessing.pkl")
feature_names = prep.get_feature_names_out()

print("Các bước trong Pipeline:", list(model.named_steps.keys()))
svm_step = model.named_steps["svm"]          # đổi tên nếu print ở trên ra khác "svm"

print("coef_ shape:", svm_step.coef_.shape, " | số tên đặc trưng:", len(feature_names))
assert svm_step.coef_.shape[1] == len(feature_names), \
    "Số chiều coef_ không khớp số tên đặc trưng — kiểm tra lại preprocessing.pkl có đúng bộ full không."

for cls in ["PortScan", "DDoS"]:
    idx = list(model.classes_).index(cls)
    coef = svm_step.coef_[idx]
    top = sorted(zip(feature_names, coef), key=lambda x: abs(x[1]), reverse=True)[:15]
    print(f"\n=== {cls} — 15 đặc trưng ảnh hưởng mạnh nhất ===")
    for name, w in top:
        print(f"  {name:35s} {w:+.4f}")