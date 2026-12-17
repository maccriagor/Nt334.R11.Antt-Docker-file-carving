# Docker `json-file` Log Carver

Công cụ Digital Forensics cho phép trích xuất và tái hiện các file log của Docker container từ disk image **không phụ thuộc vào metadata của hệ thống tập tin**, được tối ưu hóa bằng kiến trúc lai **Python / C (`ctypes`)**.

Dự án được xây dựng dựa trên kiến trúc và thuật toán trong bài báo nghiên cứu:
> **A novel file carving algorithm for docker container logs recorded by json-file logging driver**  
> *Song Ge, Ming Xu, Tong Qiao, Ning Zheng — Forensic Science International: Digital Investigation (2021)*

---

## Cấu trúc thư mục

Dự án được tổ chức theo kiến trúc module hóa gồm bộ sinh dữ liệu đa kịch bản, file điều phối chính, 4 module xử lý lõi bằng Python và kernel tính khoảng cách tăng tốc bằng C:

```text
.
├── generate_sample.py   # Sinh 5 bộ ảnh đĩa giả lập (1_standard -> 5_adversarial_long) & ground truth
├── main.py              # Điều phối luồng chạy (--mode fast/baseline), đo thời gian từng giai đoạn
├── scanner.py           # Quét sector/cluster, lọc nhiễu bằng Discriminator và phân loại (List_1..3)
├── indexer.py           # Tách từ/câu/thông điệp (xử lý mã ANSI), dựng Prefix/Suffix Trees & lazy m-VP tree
├── reassembler.py       # Ghép nối mảnh vỡ 4 pha, tính điểm SOC (18 thành phần), cắt tỉa ứng viên & bỏ phiếu xung đột
├── fast_kernel.py       # Cầu nối ctypes và bộ nhớ đệm (int32 token sequences) gọi kernel C
├── fast_dist.c          # Kernel C tính nhanh khoảng cách Levenshtein ở mức từ
└── evaluator.py         # Xuất file log khôi phục và tính toán Precision (PR) / Recall (RR)
```

---

## Luồng xử lý (Pipeline)

```text
[sample_disk.img] ──▶ main.py (--mode fast)
                        ├── 1. scanner.py     ──▶ Phân loại List_1, List_2, List_3
                        ├── 2. indexer.py     ──▶ Lập chỉ mục Prefix/Suffix Trees & lazy m-VP Tree
                        │        └── fast_kernel.py ──▶ fast_dist.c (C-accelerated edit distance)
                        ├── 3. reassembler.py ──▶ Ghép nối 4 pha, cắt tỉa (attrs/time/seam) & chấm điểm SOC
                        └── 4. evaluator.py   ──▶ Xuất recovered.log & Đối chiếu Ground Truth
```

---

## Môi trường & Cài đặt

* **Hệ điều hành:** Ubuntu 26.04 (hoặc Linux 64-bit).
* **Ngôn ngữ:** Python 3.12+ (chỉ sử dụng thư viện chuẩn) và `gcc` để biên dịch kernel C (`fast_dist.c`).

### Biên dịch kernel tăng tốc (tùy chọn nhưng khuyến nghị cho `--mode fast`)
```bash
gcc -O3 -shared -fPIC fast_dist.c -o fast_dist.so
```

---

## Hướng dẫn sử dụng

### Bước 1: Sinh bộ dữ liệu kiểm thử (5 Kịch bản Forensics)
Chạy `generate_sample.py` để tạo đồng thời cả 5 bộ ảnh đĩa giả lập trong thư mục `bench/` (mỗi kịch bản nằm trong một thư mục con riêng):

```bash
python3 generate_sample.py --case all --outdir bench
```

Các kịch bản kiểm thử được hỗ trợ:
* `1_standard` (`20 MB`, fill `45%`): Hành vi gốc, 1–3 mảnh/file, căn theo cluster `4096 B`.
* `2_heavy_frag` (`32 MB`, fill `50%`): Phân mảnh nặng (8–20 mảnh nhỏ/file, xáo trộn ngẫu nhiên).
* `3_overwritten` (`32 MB`, fill `50%`): 4–10 mảnh/file, ghi đè 20–30% mảnh bằng dữ liệu rác.
* `4_multi_tenant` (`40 MB`, fill `55%`): 12–16 container chạy đồng thời, trùng lặp cửa sổ thời gian, trộn có/không `attrs`.
* `5_adversarial_long` (`40 MB`, fill `55%`): Thông điệp dài 40–65 KB bị cắt giữa thân (tạo dày đặc `List_3` Case `a/b/c`), 50% mảnh đặt lệch sector `512 B` và ~40% nhiễu JSON giả (`ndjson_app`, `json_lookalike`).

Mỗi thư mục con sinh ra 4 file:
* `sample_disk.img`: Ảnh đĩa thô giả lập (đầu vào duy nhất cho chương trình carving).
* `ground_truth.log`: Toàn bộ các dòng log hợp lệ còn nguyên vẹn trên đĩa.
* `ground_truth_case_c.log`: Các dòng log chứa khối phi cấu trúc cô lập (Case `c` — giới hạn lý thuyết của thuật toán gốc).
* `disk_map.json`: Bản đồ tọa độ (`disk_offset`, `cut_location`, `overwritten`, `sector_shift`) phục vụ kiểm chứng.

### Bước 2: Chạy chương trình Carving
Khởi chạy pipeline khôi phục log và đánh giá độ chính xác:

```bash
python3 main.py \
  --image bench/1_standard/sample_disk.img \
  --step-size 4096 \
  --mode fast \
  --output ./recovered_logs \
  --ground-truth bench/1_standard/ground_truth.log
```

**Các tham số dòng lệnh chính:**
* `--image`: Đường dẫn tới file ảnh đĩa thô (`.img`).
* `--step-size`: Kích thước bước quét theo byte (`512` B mức sector hoặc `4096` B mức cluster `ext4`).
* `--mode`: Chế độ thực thi (`fast` sử dụng C kernel + cắt tỉa ứng viên).
* `--output`: Thư mục lưu file log sau khi khôi phục.
* `--ground-truth`: Đường dẫn file đáp án chuẩn để tính tỷ lệ Precision / Recall (tùy chọn).

---

## Tiến độ đồ án (Roadmap)

* [x] **Giai đoạn 1:** Xây dựng bộ sinh dữ liệu giả lập đa kịch bản phân mảnh (`generate_sample.py` — 5 test cases).
* [x] **Giai đoạn 2:** Hoàn thiện kiến trúc module tái hiện đầy đủ thuật toán gốc của Ge et al. (2021) (Baseline).
* [x] **Giai đoạn 3:** Đo đạc hiệu năng (`cProfile`) và tối ưu tốc độ bằng C kernel (`fast_dist.c`, `ctypes`), cache chuỗi token `int32`, dựng cây `m-VP` lười (lazy), phân vùng theo `attrs`/thời gian và kiểm tra biên 10 dòng (seam-gating).
* [x] **Giai đoạn 4:** Kiểm thử toàn diện trên ma trận 5 kịch bản (bao gồm so sánh `4096 B` vs. `512 B` trên dữ liệu lệch sector).

---

## Kết quả thực nghiệm

### 1. Hiệu năng: Baseline (Pure Python) vs. Optimized (`--mode fast`)

Đo trên cùng ảnh đĩa `sample_disk.img` (`20 MB`, `--step-size 4096`):

| Giai đoạn / Chỉ số | Baseline (Pure Python) | Optimized (`--mode fast`) | Tốc độ cải thiện |
| :--- | :---: | :---: | :---: |
| **Scanner** | `0.302 s` | `0.315 s` | Không đổi (`O(n)`) |
| **Indexer (`m-VP` trees)** | `123.527 s` | **`10.719 s`** | **`11.5x`** |
| **Phase 1 (Spatial)** | `410.824 s` | **`44.998 s`** | **`9.1x`** |
| **Phase 2 (Temporal)** | `244.720 s` | **`9.107 s`** | **`26.9x`** |
| **Phase 3 (Structured)** | `205.322 s` | **`4.593 s`** | **`44.7x`** |
| **Phase 4 (All blocks)** | `187.356 s` | **`0.131 s`** | **`1,430x`** |
| **Evaluator** | `0.144 s` | `0.119 s` | Không đổi |
| **Tổng thời gian** | **`1,172.198 s` (~19.5 phút)** | **`69.993 s` (~1.2 phút)** | **`16.7x` (`-94.0%`)** |
| **Precision (PR) / Recall (RR)** | `99.98%` / `96.28%` | **`99.98%` / `96.28%`** | **Không suy giảm độ chính xác** |

> Ở bước quét mịn nhất `--step-size 512` (40,960 block trên ảnh 20 MB), bản tối ưu chạy trong **`283.982 s` (~4.7 phút)** với Precision **`99.98%`** và Recall **`98.39%`** (từ mức `10+ giờ` không khả thi trên bản thuần Python).

### 2. Ma trận kiểm thử 5 kịch bản (`--mode fast`)

| Test Case | Bước quét | Precision (PR) | Recall (RR) | Thời gian thực thi | Nhận xét chính |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **`1_standard`** | `4096 B` | **99.98%** | **96.74%** | `71.843 s` | Mốc tham chiếu (1–3 mảnh/file, căn cluster `4096 B`). |
| **`2_heavy_frag`** | `4096 B` | **99.97%** | **98.59%** | `54.752 s` | 8–20 mảnh nhỏ/file, xáo trộn toàn bộ; Phase 2–3 khôi phục chuẩn. |
| **`3_overwritten`** | `4096 B` | **99.84%** | **96.24%** | `95.908 s` | 25.1% mảnh bị ghi đè; `SOC` từ chối ghép sai qua vùng mất dữ liệu. |
| **`4_multi_tenant`** | `4096 B` | **99.95%** | **98.37%** | `98.303 s` | 14 container đồng thời, trộn có/không `attrs` trong cùng cửa sổ thời gian. |
| **`5_adversarial_long`** | `4096 B` | `97.69%` | `86.02%` | `249.844 s` | Bỏ sót một phần đầu mảnh do 49% mảnh đặt lệch sector `512 B`. |
| **`5_adversarial_long`** | `512 B` | **99.83%** | **90.54%** | `764.929 s` | Khớp đúng biên sector `512 B`: tăng **+4.52% RR** và **+2.14% PR**. |
