# Hệ thống hỗ trợ phát hiện lỗ hổng trên hợp đồng thông minh

Ứng dụng web (Flask) phân tích mã nguồn Solidity theo ba chế độ:

- **Pattern Matching:** luật biểu thức chính quy (`detector.py`).
- **Machine Learning:** TF-IDF (1-2 gram, tối đa 5.000 đặc trưng) và 4 đặc trưng đếm từ khoá, phân loại bằng Random Forest 200 cây.
- **Hybrid:** `S = 0,8 × S_ML + 0,2 × S_PM`, ngưỡng 0,5, với `S_ML = 1 - P(Safe)`.

Slither được dùng làm công cụ đối chiếu khi đánh giá.

Sáu nhãn: Safe, Reentrancy, Access_Control, Timestamp, Tx_Origin, Unchecked_External_Call.

Kết quả chỉ mang tính hỗ trợ rà soát, không thay thế kiểm toán bảo mật.

## Cài đặt và chạy

Danh sách thư viện được xuất từ môi trường Windows.

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
python app.py
```

Mở http://127.0.0.1:5000

## Huấn luyện và đánh giá

```
python ml/train.py
python ml/benchmark.py test_benchmark_all
```

Các lệnh này ghi đè mô hình và tệp kết quả hiện có.

## Kết quả trên bộ `test_benchmark_all`

98 hợp đồng (43 có lỗ hổng, 55 an toàn), đánh giá nhị phân, theo `benchmark_results_test_benchmark_all.csv`:

| Chế độ | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Pattern | 88,78% | 88,10% | 86,05% | 87,06% |
| ML | 91,84% | 87,23% | 95,35% | 91,11% |
| Hybrid 80/20 | 93,88% | 87,76% | 100% | 93,48% |

Phân loại đa lớp (ML): macro F1 0,72.

## Cấu trúc

| Đường dẫn | Nội dung |
|---|---|
| `app.py`, `ds_block.py` | Ứng dụng web và khối xử lý |
| `detector.py` | Pattern Matching |
| `ml/` | Tiền xử lý, đặc trưng, huấn luyện, đánh giá |
| `models/pipeline.pkl` | Mô hình đã huấn luyện |
| `dataset/` | Dữ liệu |
| `test_benchmark*/` | Các bộ kiểm thử |

## Nguồn tham khảo và giấy phép

Dự án có tham khảo https://github.com/Harshanandhan/smart-contract-ai-detector (giấy phép MIT, xem `LICENSE`).
