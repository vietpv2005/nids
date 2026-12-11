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
