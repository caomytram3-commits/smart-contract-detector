import os
import joblib
import numpy as np
from scipy.sparse import hstack

try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code

# Đường dẫn đến mô hình và vectorizer đã lưu
MODEL_PATH = "models/random_forest.pkl"
VECTORIZER_PATH = "models/tfidf.pkl"


class VulnerabilityPredictor:
    def __init__(self, model_path=MODEL_PATH, vectorizer_path=VECTORIZER_PATH):
        # 1. Nạp Model và TF-IDF đã huấn luyện
        if not os.path.exists(model_path) or not os.path.exists(vectorizer_path):
            raise FileNotFoundError("Không tìm thấy model hoặc vectorizer trong thư mục models/. Hãy chạy ml/train.py trước!")
        
        self.model = joblib.load(model_path)
        self.vectorizer = joblib.load(vectorizer_path)
        self.classes = self.model.classes_

    def _extract_keyword_features(self, texts):
        """Trích xuất đặc trưng từ khóa thủ công (phải đồng bộ hoàn toàn với ml/train.py)"""
        features = []
        for code in texts:
            code_lower = code.lower()
            has_tx_origin = 1.0 if 'tx.origin' in code_lower else 0.0
            has_timestamp = 1.0 if ('block.timestamp' in code_lower or 'now' in code_lower) else 0.0
            has_reentrancy = 1.0 if ('call.value' in code_lower or '.call{' in code_lower or 'call.gas' in code_lower) else 0.0
            has_modifier = 1.0 if 'modifier' in code_lower else 0.0
            features.append([has_tx_origin, has_timestamp, has_reentrancy, has_modifier])
        return np.array(features)

    def predict_from_code(self, raw_code: str, threshold: float = 0.4) -> dict:
        """
        Dự đoán lỗ hổng từ chuỗi mã nguồn Solidity:
        Raw code -> Preprocess -> TF-IDF + Keywords -> Random Forest -> Prediction + Confidence
        """
        # Bước 1: Tiền xử lý (Xóa comment, chuẩn hóa chữ thường)
        cleaned_code = preprocess_code(raw_code)
        if not cleaned_code:
            return {"error": "Mã nguồn rỗng hoặc không hợp lệ sau khi làm sạch."}

        # Bước 2: Trích xuất đặc trưng số bằng TF-IDF và Keyword features
        X_vec = self.vectorizer.transform([cleaned_code])
        X_keywords = self._extract_keyword_features([cleaned_code])
        
        # Kết hợp ma trận đặc trưng đồng bộ với lúc train
        features = hstack([X_vec, X_keywords])
        
        # Bước 3: Tính toán phân bố xác suất của các lớp (Confidence)
        probabilities = self.model.predict_proba(features)[0]
        
        # Bước 4: Lấy nhãn có xác suất cao nhất
        max_idx = np.argmax(probabilities)
        top_label = self.classes[max_idx]
        top_confidence = probabilities[max_idx]

        # Tổng hợp xác suất theo từng nhãn (%)
        class_distribution = {
            cls: round(float(prob) * 100, 2)
            for cls, prob in zip(self.classes, probabilities)
        }
        sorted_distribution = dict(
            sorted(class_distribution.items(), key=lambda item: item[1], reverse=True)
        )

        return {
            "prediction": top_label if top_confidence >= threshold else "Uncertain",
            "confidence": round(float(top_confidence) * 100, 2),
            "is_reliable": bool(top_confidence >= threshold),
            "probabilities": sorted_distribution
        }

    def predict_from_file(self, file_path: str, threshold: float = 0.4) -> dict:
        """Đọc file .sol từ ổ đĩa và thực hiện dự đoán"""
        if not os.path.exists(file_path):
            return {"error": f"Không tìm thấy file: {file_path}"}

with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            code = f.read()

        result = self.predict_from_code(code, threshold=threshold)
        result["file"] = file_path
        return result


if __name__ == "__main__":
    print("=" * 60)
    print("    KIỂM THỬ MODULE DỰ ĐOÁN ĐỘC LẬP (PREDICT)")
    print("=" * 60)
    
    try:
        predictor = VulnerabilityPredictor()

        # Kiểm tra trực tiếp trên 2 file mẫu có sẵn ở thư mục gốc
        test_files = ["vulnerable.sol", "secure.sol"]

        for file_name in test_files:
            if os.path.exists(file_name):
                print(f"\n[+] Phân tích file: {file_name}")
                res = predictor.predict_from_file(file_name)
                
                print(f"    ├─ Dự đoán lỗ hổng (Prediction) : {res['prediction']}")
                print(f"    ├─ Độ tin cậy (Confidence)      : {res['confidence']}%")
                print(f"    └─ Chi tiết phân bố xác suất các lớp:")
                for label, prob in res["probabilities"].items():
                    print(f"        * {label:<16}: {prob:>6.2f}%")
            else:
                print(f"[!] Không tìm thấy file {file_name} ở thư mục gốc để test.")
    except Exception as e:
        print(f"[!] Lỗi khi khởi tạo predictor: {e}")