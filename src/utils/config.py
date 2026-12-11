from pathlib import Path
import yaml

ROOT = Path(__file__).resolve().parents[2]

def load_config(name: str) -> dict:
    with open(ROOT / "configs" / f"{name}.yaml", encoding="utf-8") as f:
        return yaml.safe_load(f)

def path(p: str) -> Path:
    return ROOT / p

def processed_dir(feature_set: str | None = None, kind: str = "common") -> Path:
    """kind: 'common' (cả 2 tầng) hoặc 'stage2_multiclass'."""
    fs = feature_set or load_config("data")["default_feature_set"]
    return path(f"data/processed/{fs}/{kind}")