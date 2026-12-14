import os
import pandas as pd

try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code

# Đường dẫn thư mục
RAW_DATA_DIR = "dataset/raw"
OUTPUT_CSV_PATH = "dataset/processed/dataset.csv"

# Ánh xạ tên thư mục sang nhãn chuẩn (Class Label)
LABEL_MAPPING = {
    "safe": "Safe",
    "reentrancy": "Reentrancy",
    "access_control": "Access_Control",
    "timestamp": "Timestamp",
    "tx_origin": "Tx_Origin",
    "unchecked_external_call": "Unchecked_External_Call"
}

def build_dataset():
    data = []

    # Duyệt qua từng thư mục nhãn
    for folder_name, label in LABEL_MAPPING.items():
        folder_path = os.path.join(RAW_DATA_DIR, folder_name)

        if not os.path.exists(folder_path):
            print(f"[!] Thư mục {folder_path} không tồn tại. Bỏ qua.")
            continue

        files = [f for f in os.listdir(folder_path) if f.endswith(".sol")]
        print(f"[*] Đang xử lý nhãn '{label}' ({len(files)} files)...")

        for file_name in files:
            file_path = os.path.join(folder_path, file_name)
            try:
                with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                    raw_code = f.read()
                    cleaned_code = preprocess_code(raw_code)

                    if cleaned_code:
                        data.append({
                            "code": cleaned_code,
                            "label": label,
                            "file": file_name       # lưu tên tệp để truy vết / chia theo hợp đồng
                        })
            except Exception as e:
                print(f"[!] Lỗi đọc file {file_path}: {e}")

    # Tạo DataFrame, bỏ các mẫu trùng hoàn toàn (cùng mã đã chuẩn hóa)
    df = pd.DataFrame(data)

    if df.empty:
        print("[!] Không tìm thấy dữ liệu file .sol nào trong dataset/raw/!")
        return

    before = len(df)
    df = df.drop_duplicates(subset="code").reset_index(drop=True)
    if before != len(df):
        print(f"[*] Đã loại {before - len(df)} mẫu trùng hoàn toàn.")

    os.makedirs(os.path.dirname(OUTPUT_CSV_PATH), exist_ok=True)
    df.to_csv(OUTPUT_CSV_PATH, index=False, encoding="utf-8")

    print("\n" + "="*50)
    print(f"[+] Tạo dataset thành công: {OUTPUT_CSV_PATH}")
    print(f"[+] Tổng số mẫu: {len(df)}")
    print("--- THỐNG KÊ SỐ LƯỢNG MẪU THEO TỪNG NHÃN ---")
    print(df["label"].value_counts())
    print("="*50)

if __name__ == "__main__":
    build_dataset()