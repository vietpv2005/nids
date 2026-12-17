import re
import pandas as pd
from src.utils.config import load_config, path


def normalize_label(s: str) -> str:
    # "Web Attack \x96 Brute Force" -> "Web Attack - Brute Force"
    s = str(s).strip()
    return re.sub(r"\s*[^\x20-\x7E]+\s*", " - ", s)


def main():
    cfg = load_config("data")
    raw_dir = path(cfg["paths"]["raw_dir"])
    files = sorted(raw_dir.glob("*.csv"))
    assert files, f"Không thấy CSV trong {raw_dir}"

    lab = cfg["label_column"]
    frames = []
    for f in files:
        print(f"Đang đọc: {f.name} ...")
        df = pd.read_csv(f, encoding="latin1", low_memory=False)
        df.columns = df.columns.str.strip()
        if lab not in df.columns:
            print(f"--> LỖI Ở FILE NÀY: {f.name} | Các cột hiện có: {list(df.columns)}")
            break

        n_raw = len(df)
        df = df.dropna(how="all")              # bỏ dòng trống hoàn toàn
        df = df.dropna(subset=[lab])           # bỏ dòng không có nhãn
        df["source_file"] = f.name
        print(f"{f.name}: {n_raw:,} dòng đọc, bỏ {n_raw - len(df):,} dòng trống, còn {len(df):,}")
        frames.append(df)

    df = pd.concat(frames, ignore_index=True)
    df[lab] = df[lab].astype(str).map(normalize_label) 
    #Hàm map có cách hoạt động là lấy các phần từ trong danh sách và đưa vào hàm được truyển (normal_label)

    out = path(cfg["paths"]["raw_merged"])
    out.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out, index=False)
    print(f"\nTổng: {len(df):,} dòng -> {out}")
    print(df[lab].value_counts())


if __name__ == "__main__":
    main()