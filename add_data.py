import os
import glob
import pandas as pd

csv_path = "dataset/processed/dataset.csv"
synth_dir = "test_benchmark_synth"

# Đọc tập train hiện tại
df_train = pd.read_csv(csv_path)

new_rows = []
# Duyệt qua các file .sol trong thư mục test_benchmark_synth
for filepath in glob.glob(os.path.join(synth_dir, "*.sol")):
    filename = os.path.basename(filepath)
    
    # Tự động nhận diện nhãn dựa vào tên file
    filename_lower = filename.lower()
    if "tx_origin" in filename_lower:
        label = "Tx_Origin"
    elif "timestamp" in filename_lower:
        label = "Timestamp"
    elif "safe" in filename_lower:
        label = "Safe"
    elif "reentrancy" in filename_lower:
        label = "Reentrancy"
    elif "access_control" in filename_lower:
        label = "Access_Control"
    else:
        continue
        
    # Đọc nội dung code hợp đồng
    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
        code = f.read()
        
    new_rows.append({"code": code, "label": label})

if new_rows:
    df_new = pd.DataFrame(new_rows)
    # Ghép thêm các mẫu viết tay vào tập train
    df_train = pd.concat([df_train, df_new], ignore_index=True)
    df_train.to_csv(csv_path, index=False, encoding="utf-8")
    print(f"[+] Đã bổ sung thành công {len(new_rows)} mẫu viết tay vào {csv_path}!")
else:
    print("[!] Không tìm thấy file hợp lệ trong thư mục synth.")