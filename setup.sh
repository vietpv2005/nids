#!/usr/bin/env bash
set -e

# ===== Chọn 1 dòng phù hợp =====
ROOT="/e/nids"            # Git Bash
# ROOT="/mnt/e/nids"      # WSL

mkdir -p "$ROOT" && cd "$ROOT"

# ---------- Thư mục ----------
mkdir -p .github/workflows
mkdir -p configs docs splits scripts tests notebooks dashboard experiments
mkdir -p data/raw/MachineLearningCVE
mkdir -p data/interim/{qa,versions}
mkdir -p data/processed/{common,stage1_binary,stage2_multiclass}
mkdir -p data/exports
mkdir -p src/{data,models,tuning,evaluation,utils}
mkdir -p optuna/{stage1,stage2}
mkdir -p models/{stage1_binary,stage2_multiclass,flat_baseline}
mkdir -p outputs/{stage1_binary,stage2_multiclass,two_stage,flat_baseline}
mkdir -p reports/{tables,figures}

# ---------- File gốc ----------
touch README.md TODO.md requirements.txt Makefile .gitignore

# ---------- configs ----------
touch configs/{data,labels,stage1_binary,stage2_multiclass,pipeline,baseline_flat}.yaml

# ---------- docs ----------
touch docs/{DATA_GUIDE,PREDICTION_SPEC,LABEL_POLICY,EXPERIMENT_LOG}.md docs/git_workflow.md

# ---------- src ----------
touch src/__init__.py
touch src/data/{__init__,load_raw,clean,relabel,split,finalize_training}.py
touch src/models/{__init__,svm_factory,stage1,stage2,flat_baseline,two_stage_pipeline}.py
touch src/tuning/{__init__,objectives,search_spaces,tune_stage1,tune_stage2,threshold}.py
touch src/evaluation/{__init__,metrics,evaluate,error_analysis,cost_benchmark,plots}.py
touch src/utils/{__init__,config,seed,io}.py

# ---------- scripts ----------
touch scripts/{verify_repository,audit_data,validate_predictions,package_common}.py

# ---------- tests ----------
touch tests/{test_clean,test_relabel,test_split_no_leakage,test_preprocessing_fit,test_two_stage_logic,test_prediction_schema}.py

# ---------- notebooks / dashboard / CI ----------
touch notebooks/{01_eda,02_error_analysis}.ipynb
touch dashboard/app.py
touch .github/workflows/ci.yml

# ---------- .gitkeep cho thư mục rỗng (để Git theo dõi được) ----------
for d in data/raw/MachineLearningCVE data/interim/qa data/interim/versions \
         data/processed/common data/processed/stage1_binary data/processed/stage2_multiclass \
         data/exports splits optuna/stage1 optuna/stage2 \
         models/stage1_binary models/stage2_multiclass models/flat_baseline \
         outputs/stage1_binary outputs/stage2_multiclass outputs/two_stage outputs/flat_baseline \
         experiments reports/tables reports/figures; do
  touch "$d/.gitkeep"
done

# ---------- .gitignore ----------
cat > .gitignore << 'EOF'
# Dữ liệu lớn
data/raw/*
data/interim/*
data/processed/*
data/exports/*
!**/.gitkeep

# Model và output
models/*
outputs/*
!models/*/.gitkeep
!outputs/*/.gitkeep

# Optuna: bỏ .db, giữ best_params.json
optuna/**/*.db

# Python
.venv/
__pycache__/
*.pyc
.ipynb_checkpoints/
.pytest_cache/
EOF

# ---------- requirements.txt ----------
cat > requirements.txt << 'EOF'
numpy
pandas
pyarrow
scikit-learn
imbalanced-learn
optuna
joblib
pyyaml
matplotlib
seaborn
pytest
streamlit
EOF

# ---------- Makefile ----------
cat > Makefile << 'EOF'
.PHONY: data tune-s1 tune-s2 train predict evaluate verify

data:
	python -m src.data.load_raw && python -m src.data.clean && \
	python -m src.data.relabel && python -m src.data.split && \
	python -m src.data.finalize_training

tune-s1:
	python -m src.tuning.tune_stage1

tune-s2:
	python -m src.tuning.tune_stage2

train:
	python -m src.models.stage1 --train && python -m src.models.stage2 --train

predict:
	python -m src.models.two_stage_pipeline --predict && \
	python -m src.models.flat_baseline --predict

evaluate:
	python -m src.evaluation.evaluate

verify:
	python scripts/verify_repository.py && python -m pytest -q && \
	python scripts/validate_predictions.py
EOF

echo "Đã tạo xong project tại: $ROOT"
