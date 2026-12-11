# NIDS: Phát hiện xâm nhập mạng 2 tầng bằng SVM trên CIC-IDS2017

Tài liệu mô tả cấu trúc mã nguồn, ý nghĩa từng thư mục, nguyên lý thiết kế và trình tự xử lý của dự án.
Số liệu trong tài liệu lấy từ các lần chạy thực tế của dự án (val/test trên cùng một cách chia dữ liệu).

---

## 1. Tổng quan

### 1.1 Bài toán

Phân loại flow mạng (CICFlowMeter) thành 12 nhãn: `BENIGN` và 11 nhóm tấn công.
Hệ thống phải đồng thời:

- phát hiện được tấn công (recall nhị phân cao),
- ít báo động giả (FPR thấp),
- chỉ ra được loại tấn công cụ thể.

### 1.2 Kiến trúc 2 tầng

```
Flow (96 đặc trưng đã tiền xử lý)
        │
        ▼
┌────────────────────────────────────────────┐
│ TẦNG 1: Benign / Attack                    │
│ Nystroem (RBF xấp xỉ, 500) + LinearSVC     │
│ điểm s1 = decision_function                │
│ ngưỡng khóa trên val sao cho FPR ≤ 1%      │
└────────────────────────────────────────────┘
        │
        ├── s1 ≤ ngưỡng ──► BENIGN (kết thúc)
        │
        └── s1 > ngưỡng ──┐
                          ▼
┌────────────────────────────────────────────┐
│ TẦNG 2: 12 lớp (gồm BENIGN)                │
│ LinearSVC one-vs-rest                      │
│ nhãn = argmax decision_function            │
└────────────────────────────────────────────┘
        │
        ├── BENIGN ──► BENIGN (sửa báo động giả của tầng 1)
        └── lớp tấn công ──► nhãn tấn công cụ thể
```

### 1.3 Vì sao thiết kế như vậy

| Quyết định | Lý do |
|---|---|
| Tách 2 tầng | Tầng 1 ưu tiên recall (không bỏ sót), tầng 2 ưu tiên chính xác (xác nhận và phân loại). Mỗi tầng chọn thuật toán và siêu tham số riêng. |
| Ngưỡng tầng 1 theo FPR ≤ 1% thay vì max-F1 | Ngưỡng max-F1 tối ưu cho các lớp lớn và làm Web Attack gần như mất (recall 0,03). Nới ngưỡng cứu recall mà vẫn giới hạn được báo động giả. |
| Đưa `BENIGN` vào tầng 2 | Tầng 1 cố ý báo nhầm khoảng 1% Benign. Nếu tầng 2 chỉ có lớp tấn công, mỗi báo động giả bị buộc gán một loại tấn công. Có lớp BENIGN thì tầng 2 sửa được khoảng 85% các ca này. |
| Benign của tầng 2 lấy từ `stage1_fp` | Chỉ lấy Benign mà tầng 1 báo nhầm trên tập train. Đây đúng là phân phối Benign tầng 2 sẽ gặp lúc chạy thật, khó hơn Benign ngẫu nhiên. |
| Nystroem + LinearSVC thay vì `SVC(rbf)` | SVC RBF chính xác có độ phức tạp khoảng O(n²) đến O(n³), không chạy nổi trên 1,5 triệu dòng. Nystroem xấp xỉ kernel rồi dùng SVM tuyến tính. |
| Tầng 2 dùng Linear | Optuna chọn Linear cho tầng 2: sau khi tầng 1 đã lọc, bài toán phân loại họ tấn công gần như tách tuyến tính được. |

---

## 2. Cấu trúc thư mục

```
nids/
├── README.md
├── TODO.md
├── requirements.txt
├── Makefile                      # khung lệnh, lệnh thật xem mục 6
├── .gitignore
├── .github/workflows/ci.yml
│
├── configs/                      # cấu hình (YAML)
│   ├── data.yaml                 # đường dẫn, seed, tỷ lệ split, cột bỏ, feature_sets
│   ├── labels.yaml               # ánh xạ nhãn gốc -> nhãn dùng, lớp loại khỏi metric chính
│   ├── stage1_binary.yaml        # feature_set, baseline, cách chọn ngưỡng tầng 1
│   ├── stage2_multiclass.yaml    # feature_set, baseline, include_benign
│   ├── pipeline.yaml             # feature_set, reject (Unknown Attack, đang tắt)
│   └── baseline_flat.yaml        # cấu hình mô hình flat 1 tầng để so sánh
│
├── data/                         # không commit
│   ├── raw/                      # 8 file CSV gốc CIC-IDS2017
│   ├── interim/
│   │   ├── raw_merged.parquet    # gộp 8 CSV, chưa làm sạch
│   │   ├── merged.parquet        # đã làm sạch, có sample_id
│   │   ├── relabeled.parquet     # thêm label_raw / label_multi / label_binary
│   │   └── qa/                   # clean_report.json, label_counts_*.csv
│   ├── processed/
│   │   └── <feature_set>/        # full, no_port, decorrelated, selected43
│   │       ├── common/           # train/val/test.parquet, preprocessing.pkl, preprocessing.json
│   │       └── stage2_multiclass/# train/val/test.parquet chỉ gồm mẫu tấn công
│   └── exports/
│
├── splits/                       # commit được (nhỏ)
│   ├── split_ids.parquet         # sample_id -> train / val / test
│   ├── split_counts.csv          # số mẫu mỗi lớp mỗi split
│   └── manifest.json             # seed, phương pháp chia, số mẫu
│
├── src/
│   ├── data/                     # xử lý dữ liệu
│   │   ├── load_raw.py           # đọc và gộp CSV
│   │   ├── clean.py              # làm sạch
│   │   ├── relabel.py            # áp dụng labels.yaml
│   │   ├── split.py              # chia stratified 60/20/20
│   │   ├── preprocessing.py      # signed_log1p, port_bucket, build_preprocessor
│   │   └── finalize_training.py  # chọn đặc trưng, fit tiền xử lý trên train, xuất processed/
│   ├── models/
│   │   ├── svm_factory.py        # build_svm: [Nystroem] + LinearSVC
│   │   ├── stage1.py             # train tầng 1, khóa ngưỡng
│   │   ├── stage2.py             # train tầng 2 (kèm Benign báo nhầm)
│   │   ├── two_stage_pipeline.py # ghép 2 tầng (hàm combine) và xuất prediction
│   │   └── flat_baseline.py      # baseline 1 tầng 12 lớp
│   ├── tuning/
│   │   ├── objectives.py         # stratified_subsample, make_sample_weight
│   │   ├── tune_stage1.py        # Optuna tầng 1
│   │   └── tune_stage2.py        # Optuna tầng 2
│   ├── evaluation/
│   │   ├── metrics.py            # binary_metrics, các hàm chọn ngưỡng
│   │   ├── evaluate.py           # đánh giá end-to-end, lỗi lan truyền
│   │   └── compare.py            # so sánh nhiều cấu hình cạnh nhau
│   ├── utils/
│   │   ├── config.py             # load_config, path, processed_dir
│   │   └── io.py                 # load_split
│   └── predict.py                # NIDSPredictor: dự đoán từ CSV thô
│
├── scripts/
│   ├── run_test.py               # đánh giá TEST một lần, có sổ chống test lặp
│   ├── run_ablation.py           # ablation bộ đặc trưng (val)
│   ├── audit_data.py             # kiểm tra rò rỉ: trùng lặp, gần trùng lặp
│   ├── run_temporal_test.py      # kiểm thử chia theo thời gian
│   ├── check_time_order.py       # kiểm tra thứ tự dòng có theo thời gian không
│   ├── crosstab_demo.py          # bảng nhãn thật x nhãn dự đoán của một file
│   └── show_dropped.py           # liệt kê cột bị loại do tương quan
│
├── tests/                        # pytest
│   ├── test_split_no_leakage.py  # split rời nhau, mọi lớp có mặt ở mọi split
│   ├── test_two_stage_logic.py   # logic ghép 2 tầng
│   └── test_predict.py           # predict.py khớp pipeline, xử lý lỗi đầu vào
│
├── optuna/
│   ├── stage1/                   # study.db (không commit), best_params.json, trials.csv
│   └── stage2/
│
├── models/                       # mô hình đã fit, không commit
│   ├── stage1_binary/            # model.joblib, meta.json (ngưỡng đã khóa)
│   ├── stage2_multiclass/
│   └── flat_baseline/
│
├── outputs/                      # prediction theo từng cấu hình
│   ├── two_stage/predictions_{val,test}.parquet
│   └── flat_baseline/predictions_{val,test}.parquet
│
├── experiments/                  # kết quả thí nghiệm có đóng băng
│   ├── test_runs.json            # sổ các lần chạy test (mã băm model)
│   ├── test_<tag>/               # bản sao prediction và meta của mỗi lần test
│   ├── ablation/<feature_set>/   # result.json và model của từng bộ đặc trưng
│   └── temporal/                 # kết quả test chia theo thời gian
│
├── reports/
│   ├── tables/                   # CSV/JSON metric, confusion, lỗi lan truyền, ablation
│   └── figures/
│
├── notebooks/                    # chỉ khám phá, không chứa logic chính
└── dashboard/                    # Streamlit (chưa làm)
```

### Ghi chú về các file chưa có nội dung

Script tạo cây thư mục đã sinh ra một số file rỗng chưa dùng đến:
`src/evaluation/{error_analysis,cost_benchmark,plots}.py`, `src/tuning/{search_spaces,threshold}.py`,
`src/utils/seed.py`, `src/models/__init__`... Không gian tìm kiếm Optuna hiện nằm trực tiếp trong
`tune_stage1.py` và `tune_stage2.py`, việc chọn ngưỡng nằm trong `metrics.py`. `Makefile` chỉ là khung.

---

## 3. Dữ liệu và tiền xử lý

### 3.1 Nguồn dữ liệu

CIC-IDS2017, bản có 85 cột (có `Flow ID`, `Source IP`, `Destination IP`, `Timestamp`), 8 file CSV theo ngày,
tổng 2.830.743 dòng.

### 3.2 Làm sạch (`load_raw.py`, `clean.py`)

| Bước | Việc làm | Số liệu |
|---|---|---|
| Nạp | Đọc `latin-1`, bỏ khoảng trắng đầu tên cột, bỏ dòng trống hoàn toàn, chuẩn hóa nhãn Web Attack (`\x96` thành `-`) | 2.830.743 dòng |
| Bỏ cột định danh | `Flow ID`, `Source IP`, `Destination IP`, `Source Port`, `Fwd Header Length.1` | Tránh mô hình học thuộc địa chỉ của máy tấn công trong testbed |
| Giữ làm metadata | `Timestamp`, `source_file` (không dùng làm đặc trưng) | Dùng cho kiểm thử theo thời gian |
| Ép kiểu số, Inf thành NaN | Chỉ trên cột đặc trưng | |
| Loại NaN/Inf | Chủ yếu ở `Flow Bytes/s`, `Flow Packets/s` | 2.867 dòng |
| Loại trùng lặp | Theo đặc trưng và nhãn, **trước khi chia tập** | 306.848 dòng |
| Gán `sample_id` | ID ổn định cho mọi split và prediction | |
| Kết quả | 78 đặc trưng gốc | **2.521.028 dòng** |

### 3.3 Chính sách nhãn (`configs/labels.yaml`)

| Nhãn gốc | Nhãn dùng | Lý do |
|---|---|---|
| Web Attack Brute Force, XSS, Sql Injection | `Web Attack` | Khó tách bằng đặc trưng flow; SQL Injection chỉ 21 mẫu |
| Infiltration (36), Heartbleed (11) | `Rare Attack` | Quá ít mẫu để học và đánh giá (khoảng 29/9/9 mẫu mỗi split) |
| Các nhãn còn lại | Giữ nguyên | |

`Rare Attack` bị loại khỏi macro-F1 chính (`exclude_from_main_metric`) và chỉ báo cáo riêng.
Ba cột nhãn trong dữ liệu: `label_raw` (gốc), `label_multi` (12 lớp), `label_binary` (0 = Benign, 1 = Attack).

### 3.4 Chia tập (`split.py`)

- Chia ngẫu nhiên **stratified theo `label_multi`**, tỷ lệ 60/20/20, seed 42.
- Train 1.512.616 / val 504.206 / test 504.206.
- Stratify theo nhãn đa lớp để lớp hiếm có mặt ở cả 3 tập.
- Mọi bộ đặc trưng dùng chung `splits/split_ids.parquet`, nên test luôn là cùng một tập mẫu.

### 3.5 Tiền xử lý (`preprocessing.py`, `finalize_training.py`)

Mọi thống kê học từ dữ liệu chỉ được **fit trên train**, sau đó áp dụng cho val và test.

| Nhóm đặc trưng | Xử lý |
|---|---|
| Cột hằng số (8 cột) | Xác định trên train rồi loại |
| Đặc trưng số (68 cột) | `signed_log1p` rồi `StandardScaler` |
| `Destination Port` | Gom nhóm (23 cổng phổ biến, `other_low`, `registered`, `ephemeral`) rồi one-hot |
| `Protocol` | One-hot |
| **Tổng sau xử lý** | **96 đặc trưng** (bộ `full`) |

`signed_log1p` và `port_bucket` nằm trong module riêng để `joblib` nạp lại được `preprocessing.pkl`.

### 3.6 Các bộ đặc trưng (`feature_sets` trong `data.yaml`)

| Bộ | Nội dung | Số đặc trưng sau xử lý |
|---|---|---|
| `full` | Tất cả cột số + Port + Protocol (cấu hình chính) | 96 |
| `no_port` | Bỏ `Destination Port` | 71 |
| `decorrelated` | Bỏ 25 cột số có tương quan \|r\| > 0,98 (tính trên train, sau log) | 71 |
| `selected43` | 43 cột số chọn tay từ pipeline cũ | 71 |

Mỗi bộ ghi ra thư mục riêng `data/processed/<feature_set>/`, nên chạy bộ mới không ghi đè bộ cũ.

---

## 4. Mô hình

### 4.1 `svm_factory.build_svm`

```
[Nystroem(rbf, gamma, n_components)]  (nếu use_kernel = true)
        ↓
LinearSVC(C, class_weight, penalty, max_iter)
```

Dữ liệu đã được tiền xử lý ở bước trước nên pipeline chỉ gồm phần SVM.

### 4.2 Tầng 1 (`stage1.py`)

| Mục | Giá trị (sau Optuna) |
|---|---|
| Mô hình | Nystroem RBF (gamma 0,00675, 500 thành phần) + LinearSVC |
| C | 56,2 |
| Trọng số mẫu | `sw_alpha` = 0,447: w ∝ (1/tần suất lớp)^α, tính theo `label_multi` |
| Dữ liệu fit | 500.000 dòng train, stratified theo `label_multi` |
| Ngưỡng | Chọn trên **val**: recall cao nhất với FPR ≤ 1% (khoảng −0,41) |
| Lưu | `models/stage1_binary/model.joblib` và `meta.json` (tham số, ngưỡng đã khóa) |

Trọng số theo `label_multi` (không chỉ theo nhị phân) là cần thiết vì Benign/Attack cân bằng
vẫn để DoS Hulk/DDoS át các lớp tấn công nhỏ như Bot.

### 4.3 Tầng 2 (`stage2.py`)

| Mục | Giá trị |
|---|---|
| Mô hình | LinearSVC one-vs-rest, C = 74,2, `class_weight = balanced` |
| Dữ liệu train | Mọi mẫu tấn công train (khoảng 255k) **cộng** Benign bị tầng 1 báo nhầm trên train (khoảng 12k) |
| Lớp | 12 lớp, gồm `BENIGN` |
| Dự đoán | `argmax` của `decision_function` |

**Phụ thuộc quan trọng:** pool Benign báo nhầm sinh ra từ tầng 1 và ngưỡng đang dùng.
Mỗi lần đổi tầng 1 (mô hình hoặc ngưỡng) phải **train lại tầng 2**.

### 4.4 Ghép 2 tầng (`two_stage_pipeline.combine`)

Hàm thuần (không đọc file), dùng chung cho pipeline, `predict.py` và ablation:

1. `is_attack = s1_score > ngưỡng`
2. Các mẫu `is_attack` đi qua tầng 2, các mẫu còn lại là `BENIGN`
3. Tầng 2 có thể trả `BENIGN` (sửa báo động giả)
4. Tùy chọn `reject`: điểm tầng 2 thấp hơn ngưỡng thì gán `Unknown Attack` (đang tắt)

### 4.4 Baseline flat (`flat_baseline.py`)

LinearSVC 12 lớp trên toàn bộ train, `sw_alpha` = 0. Điểm Benign/Attack là
`max(điểm các lớp tấn công) − điểm BENIGN`, ngưỡng chọn trên val theo FPR ≤ 1% để so công bằng với tầng 1.
Flat **không có bước sửa báo động giả**, đây là khác biệt chính so với 2 tầng.

---

## 5. Tối ưu siêu tham số (Optuna)

| | Tầng 1 (`tune_stage1.py`) | Tầng 2 (`tune_stage2.py`) |
|---|---|---|
| Objective | Trung bình recall các lớp tấn công (bỏ `Rare Attack`) tại FPR ≤ 1% trên val | Macro-F1 (bỏ `Rare Attack`, `BENIGN`) trên các mẫu val mà tầng 1 báo Attack |
| Không gian | `use_kernel`, `C`, `sw_alpha`, `gamma`, `n_components` | `use_kernel`, `C`, `class_weight`, `gamma`, `n_components` |
| Dữ liệu tune | 200k dòng train (stratified), val giữ toàn bộ mẫu tấn công và 100k Benign | 120k dòng train tầng 2 (mặc định) |
| Trial đầu | Baseline (Linear, C=1) để có mốc so sánh | Baseline tầng 2 |
| Lưu | `study.db` (không commit), `best_params.json`, `trials.csv` | tương tự |
| Kết quả | Mean recall 0,912 lên 0,971 (Bot 0,29 lên 0,74) | Chọn Linear, C = 74,2 |

Thứ tự bắt buộc: **tune tầng 1, train lại tầng 1, tune tầng 2, train lại tầng 2.**

---

## 6. Trình tự chạy

Chạy từ thư mục gốc `nids/`, dùng `python -m` (không `cd` vào `src`).

### 6.1 Chuẩn bị dữ liệu

```bash
python -m src.data.load_raw          # raw_merged.parquet
python -m src.data.clean             # merged.parquet + qa/
python -m src.data.relabel           # relabeled.parquet
python -m src.data.split             # splits/
python -m src.data.finalize_training # processed/full/  (thêm --feature-set X cho bộ khác)
```

### 6.2 Tối ưu và huấn luyện

```bash
python -m src.tuning.tune_stage1 --trials 30
python -m src.models.stage1 --train --params optuna/stage1/best_params.json

python -m src.tuning.tune_stage2 --trials 30 --train-rows 80000
python -m src.models.stage2 --train --params optuna/stage2/best_params.json
```

### 6.3 Dự đoán và đánh giá trên val

```bash
python -m src.models.two_stage_pipeline --predict --split val
python -m src.evaluation.evaluate --pred outputs/two_stage/predictions_val.parquet --tag two_stage_val

python -m src.models.flat_baseline --train
python -m src.evaluation.compare --runs flat=outputs/flat_baseline/predictions_val.parquet \
                                        two_stage=outputs/two_stage/predictions_val.parquet
```

### 6.4 Đánh giá test (chỉ một lần cho cấu hình đã khóa)

```bash
python scripts/run_test.py --tag final_v1
```

### 6.5 Kiểm tra độ tin cậy

```bash
python scripts/run_ablation.py                 # ablation 3 bộ đặc trưng (val)
python scripts/audit_data.py                   # trùng lặp, gần trùng lặp
python scripts/run_temporal_test.py            # chia theo thời gian
python scripts/check_time_order.py             # thứ tự dòng có theo thời gian không
python -m pytest -q
```

### 6.6 Dự đoán từ CSV thô

```bash
python -m src.predict "đường/dẫn/file.csv" --out outputs/demo_predictions.csv
```

---

## 7. Đánh giá

### 7.1 Định dạng prediction

`outputs/two_stage/predictions_<split>.parquet`:

| Cột | Ý nghĩa |
|---|---|
| `sample_id`, `split` | ID mẫu khớp với `splits/split_ids.parquet` |
| `y_true_binary`, `y_true_multi` | Nhãn thật |
| `s1_score`, `s1_threshold`, `s1_pred` | Điểm, ngưỡng và dự đoán tầng 1 |
| `s2_pred`, `s2_score` | Dự đoán tầng 2 (rỗng nếu tầng 1 báo Benign) |
| `y_pred_final` | Nhãn cuối: `BENIGN`, nhãn tấn công hoặc `Unknown Attack` |

Flat baseline xuất cùng định dạng nên `evaluate.py` và `compare.py` dùng chung.

### 7.2 `evaluate.py` báo cáo gì

- **Nhị phân end-to-end:** precision, recall, F1, FPR, ma trận nhầm lẫn.
- **Từng lớp:** precision, recall, F1, support. Macro-F1 gồm và không gồm `BENIGN`, bỏ `Rare Attack`.
- **Lỗi lan truyền:** với mỗi lớp tấn công, tỷ lệ mất ở tầng 1 (`lost_at_s1`), sai ở tầng 2 (`wrong_at_s2`), đúng (`correct`).
- **Benign:** số báo động giả của tầng 1, số được tầng 2 sửa, số báo động giả cuối cùng.

Kết quả lưu ở `reports/tables/<tag>_{per_class,error_propagation,confusion,summary}`.

### 7.3 Vì sao không dùng accuracy

Benign chiếm khoảng 83% dữ liệu và các lớp nhỏ (Bot, Web Attack) chiếm dưới 1% tấn công.
Accuracy và F1 gộp đều che mất các lớp này, nên dự án dùng **macro-F1 trên các lớp tấn công**,
recall từng lớp và FPR.

---

## 8. Nguyên tắc chống rò rỉ và đảm bảo tái hiện

1. **Làm sạch và loại trùng trước khi chia tập.**
2. **Mọi thứ học từ dữ liệu chỉ fit trên train:** scaler, encoder, danh sách cột hằng số, ngưỡng tương quan.
3. **Chọn tham số và ngưỡng bằng val, chạy test đúng một lần.** `run_test.py` ghi mã băm model vào
   `experiments/test_runs.json` và từ chối test lại cùng cấu hình (trừ `--force`).
4. **Khóa ngưỡng trong `meta.json`**, mọi bước sau đọc từ đây, không tự chọn lại.
5. **Chia stratified theo `label_multi`**, cùng seed (42), cùng `split_ids.parquet` cho mọi bộ đặc trưng.
6. **`--split test` bắt buộc kèm `--confirm-test`.**
7. Ablation và test theo thời gian **không ghi vào `models/` và `outputs/`**; `run_ablation.py` sao lưu và khôi phục
   mô hình final.

---

## 9. Kết quả chính

### 9.1 Test (`final_v1`, chạy một lần)

| Chỉ số | 2 tầng | Flat |
|---|---|---|
| Macro-F1 (chỉ tấn công, bỏ Rare) | **0,9473** | 0,8736 |
| Macro-F1 (gồm BENIGN) | **0,9520** | 0,8846 |
| FPR cuối | **0,143%** | 0,969% |
| Báo động giả | **599** | 4.061 |
| Recall nhị phân | 0,9944 | 0,9977 |
| Bot (recall / F1) | 0,653 / 0,631 | 0,656 / 0,540 |

Tầng 2 sửa 3.470 trong 4.069 báo động giả của tầng 1 (khoảng 85%). Flat thắng nhẹ ở recall, 2 tầng thắng ở precision.

### 9.2 Ablation bộ đặc trưng (val, cùng siêu tham số của `full`)

| Bộ | Macro-F1 | FPR | Web Attack F1 | Nhận xét |
|---|---|---|---|---|
| `full` | **0,9434** | **0,148%** | **0,964** | Cấu hình chính |
| `decorrelated` | 0,9335 | 0,191% | 0,922 | Giảm 26% đặc trưng, fit nhanh gần gấp đôi |
| `no_port` | 0,9185 | 0,332% | 0,926 | Cổng đích giúp, nhưng mô hình không chỉ dựa vào cổng |
| `selected43` | 0,9009 | 0,206% | 0,602 | Danh sách chọn tay làm mất khả năng phát hiện Web Attack |

### 9.3 Kiểm tra rò rỉ

- Không có trùng ID giữa các tập. Khoảng 1,1% dòng test giống hệt dòng train trong không gian đặc trưng của mô hình.
- Flow có bản sao gần trong train **không** được đoán đúng nhiều hơn flow mới (0,9961 so với 0,9984),
  nên chia ngẫu nhiên không thổi phồng điểm qua đường gần-trùng-lặp.
- Test chia theo thời gian (60/20/20 trong từng nhóm file và nhãn): macro-F1 giảm từ 0,947 xuống **0,841**,
  chủ yếu do Bot (recall 0,65 xuống 0), cùng DoS slowloris và Slowhttptest.

---

## 10. Dự đoán từ CSV (`src/predict.py`)

`NIDSPredictor` nạp mô hình một lần rồi dự đoán cho DataFrame hoặc file CSV theo khối (200k dòng).

| Tình huống | Hành vi |
|---|---|
| Thiếu cột bắt buộc | Báo `MissingColumnsError`, nêu tên cột thiếu |
| Dòng có NaN/Inf/không phải số | Giữ lại với `prediction = "INVALID"`, số dòng kết quả luôn bằng số dòng đầu vào |
| Cột thừa, tên cột có khoảng trắng | Bỏ qua cột thừa, tự chuẩn hóa tên cột |
| File có cột `Label` | Giữ `true_label` để đối chiếu, hàm `evaluate()` tính metric |

Đầu ra gồm `prediction`, `is_attack`, `s1_score`, `s1_pred`, `s2_pred`, `s2_score`.
Logic ghép 2 tầng dùng lại đúng `combine`, và `tests/test_predict.py` kiểm tra kết quả khớp pipeline đã đánh giá.

---

## 11. Hạn chế đã biết

- **Bot** là lớp yếu nhất: recall 0,65, precision 0,61. Khoảng 19% bị tầng 1 bỏ sót, 15% bị tầng 2 phân sai,
  và một số Benign bị gán nhầm thành Bot. Khi chia theo thời gian, Bot bị bỏ sót gần hết.
- **Rare Attack** (Infiltration, Heartbleed) chỉ khoảng 9 mẫu mỗi tập val và test, không có ý nghĩa thống kê.
- **Dữ liệu mô phỏng.** Mỗi tấn công nằm trong một ngày, một công cụ, một cấu hình. Test theo thời gian đo độ bền trong
  cùng một đợt thu thập, không đo khả năng áp dụng sang mạng khác.
- **Đặc trưng gắn với CICFlowMeter của CIC-IDS2017.** Dữ liệu trích bằng công cụ khác hoặc traffic thật có thể
  cho kết quả sai mà không có cảnh báo.
- **Siêu tham số của các bộ ablation** lấy từ `full`, chưa tune riêng từng bộ.
- **Ngưỡng và Optuna chọn trên val**, nên số liệu val hơi lạc quan hơn test. Số báo cáo chính thức là test.

---

## 12. Việc còn lại

| Việc | Ghi chú |
|---|---|
| `cost_benchmark.py` | Thời gian suy luận và kích thước model |
| Biểu đồ báo cáo | Confusion matrix, recall theo lớp (`plots.py`) |
| Giao diện Streamlit | Trang tổng quan, tải CSV, đánh giá, bảng flow đáng ngờ |
| Báo cáo và slide | Kèm phần hạn chế ở mục 11 |

---

## 13. Bài học kỹ thuật khi chạy trên Windows

- Luôn mở file JSON/YAML với `encoding="utf-8"` (mặc định `cp1252` lỗi với tiếng Việt).
- Chạy script dưới dạng module từ thư mục gốc: `python -m src.xxx`.
- `joblib` chỉ nạp lại được pipeline nếu các hàm tuỳ biến (`signed_log1p`, `port_bucket`) nằm trong module import được.
- Truyền trọng số mẫu vào pipeline bằng tên có tiền tố bước: `svm__sample_weight`.
- Nystroem 500 chiều trên toàn bộ train tốn RAM lớn (hàng chục GB), nên fit trên subsample và tính điểm theo khối.
