import os
import joblib
from typing import Dict, Any
from ml.preprocess import preprocess_code
from detector import PatternDetector, SlitherDetector, SLITHER_AVAILABLE

class CombinedDetector:
    def __init__(self, model_path="models/random_forest.pkl", tfidf_path="models/tfidf.pkl"):
        if not os.path.exists(model_path) or not os.path.exists(tfidf_path):
            raise FileNotFoundError("Chưa tìm thấy model. Hãy đảm bảo đã train xong!")
        self.model = joblib.load(model_path)
        self.vectorizer = joblib.load(tfidf_path)

    def analyze(self, filepath: str) -> Dict[str, Any]:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            raw_code = f.read()
        return self.analyze_code(raw_code, filename=os.path.basename(filepath), filepath=filepath)

    def analyze_code(self, raw_code: str, filename: str = "contract.sol", filepath: str = None) -> Dict[str, Any]:
        has_reentrancy_protection = "nonReentrant" in raw_code or "locked" in raw_code

        # 1. KẾT QUẢ ĐỘC LẬP TỪ MACHINE LEARNING (Random Forest + TF-IDF)
        clean_code = preprocess_code(raw_code)
        features = self.vectorizer.transform([clean_code])
        probs = self.model.predict_proba(features)[0]
        
        classes = self.model.classes_
        probabilities = {cls: round(float(prob * 100), 2) for cls, prob in zip(classes, probs)}
        
        ml_best_class = classes[probs.argmax()]
        ml_confidence = float(max(probs) * 100)

        # 2. KẾT QUẢ ĐỘC LẬP TỪ PATTERN MATCHING
        raw_pattern_findings = PatternDetector.detect(raw_code)
        
        pattern_findings = []
        for item in raw_pattern_findings:
            if item["type"] == "Reentrancy" and has_reentrancy_protection:
                continue
            pattern_findings.append(item)

        # 3. KẾT QUẢ ĐỘC LẬP TỪ SLITHER (Nếu có)
        slither_findings = []
        if SLITHER_AVAILABLE and filepath and os.path.exists(filepath):
            try:
                slither_findings = SlitherDetector.analyze(filepath)
            except Exception:
                slither_findings = []

        # 4. TỔNG HỢP KẾT QUẢ LAI (HYBRID PIPELINE FUSION & SCORING)
        detected_vulnerabilities = []
        if pattern_findings:
            for item in pattern_findings:
                detected_vulnerabilities.append({
                    "type": item["type"],
                    "severity": item["severity"],
                    "line": item["line"],
                    "snippet": item["code_snippet"],
                    "cwe": item.get("cwe", "N/A"),
                    "source": "Pattern Matching"
                })

        # XÂY DỰNG QUYẾT ĐỊNH VÀ ĐIỂM TIN CẬY CHO MÔ HÌNH LAI (HYBRID SCORE & DECISION)
        # Nguyên tắc: Kết hợp thông minh giữa tọa độ định vị cục bộ và ngữ cảnh toàn cục của ML
        has_pattern = len(pattern_findings) > 0
        
        if has_pattern:
            severities = [v["severity"] for v in pattern_findings]
            if "CRITICAL" in severities:
                final_risk = "CRITICAL"
                # Hybrid Score = Kết hợp trọng số định vị tĩnh + xác suất ML
                hybrid_confidence = min(98.5, ml_confidence + 50.0)
            elif "HIGH" in severities:
                final_risk = "HIGH"
                hybrid_confidence = min(90.0, ml_confidence + 40.0)
            else:
                final_risk = "MEDIUM"
                hybrid_confidence = min(75.0, ml_confidence + 30.0)
            
            ml_prediction = pattern_findings[0]["type"]
        else:
            if not has_reentrancy_protection and ml_best_class in ["Reentrancy", "Access_Control", "Tx_Origin", "Timestamp"] and ml_confidence >= 35.0:
                final_risk = "HIGH" if ml_confidence >= 60.0 else "MEDIUM"
                hybrid_confidence = ml_confidence
                ml_prediction = ml_best_class
                detected_vulnerabilities.append({
                    "type": ml_best_class,
                    "severity": final_risk,
                    "line": "N/A (Global Context)",
                    "snippet": f"Phát hiện đặc trưng rủi ro qua không gian vector Machine Learning",
                    "cwe": "N/A",
                    "source": "Machine Learning Context"
                })
            else:
                final_risk = "SAFE"
                hybrid_confidence = round(100.0 - ml_confidence, 2)
                ml_prediction = "Safe"

        # Đóng gói kết quả
        ml_independent_result = {
            "prediction": ml_best_class,
            "confidence": round(ml_confidence, 2),
            "probabilities": probabilities,
            "confidence_str": f"{ml_confidence:.2f}%"
        }

        pattern_independent_result = {
            "count": len(pattern_findings),
            "findings": pattern_findings
        }

        slither_independent_result = {
            "count": len(slither_findings),
            "findings": slither_findings
        }

        return {
            "filename": filename,
            "total_lines": len(raw_code.split('\n')),
            "risk_level": final_risk,
            "final_risk": final_risk,
            "hybrid_confidence": round(hybrid_confidence, 2), # Điểm tin cậy độc lập của mô hình lai
            "hybrid_confidence_str": f"{hybrid_confidence:.2f}%",
            "ml_prediction": ml_prediction,
            "confidence": round(ml_confidence, 2),
            "probabilities": probabilities,
            "ml_result": ml_independent_result,
            "pattern_result": pattern_independent_result,
            "slither_result": slither_independent_result,
            "vulnerabilities": detected_vulnerabilities,
            "total_vulnerabilities": detected_vulnerabilities,
            "vulnerability_count": len(detected_vulnerabilities)
        }

if __name__ == "__main__":
    detector = CombinedDetector()
    print("=" * 60)
    print("KIỂM TRA HỆ THỐNG LAI (COMBINED PIPELINE)")
    print("=" * 60)