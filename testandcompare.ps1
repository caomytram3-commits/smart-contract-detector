# Chay tai thu muc goc du an (D:\Do an\Smart-contract-ai-detector), da kich hoat venv.
# Cua so khac phai dang chay: python app.py
# Ket qua duoc ghi vao ket_qua_kiem_thu.txt (gui tep nay lai cho minh).
param([string]$rid = "")
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Start-Transcript -Path .\ket_qua_kiem_thu.txt -Force | Out-Null
$base = "http://127.0.0.1:5000"
# de trong: script tu thu tai 06_Reentrancy_EtherBank.sol de lay ma. Neu tu lay loi, dien ma trong URL /report/<ma>
$out  = Join-Path $env:TEMP "tc"; New-Item -ItemType Directory -Force $out | Out-Null

Write-Host "===== B0: ten truong tai tep trong app.py ====="
Select-String -Path .\app.py -Pattern "request\.files|\.endswith|\.sol|allowed|flash\(" | ForEach-Object { "app.py:$($_.LineNumber): $($_.Line.Trim())" }
$field = "file"
$m = Select-String -Path .\app.py -Pattern "request\.files(?:\.getlist)?[\(\[]\s*['""](\w+)['""]" | Select-Object -First 1
if ($m) { $field = $m.Matches[0].Groups[1].Value }
"Ten truong dung de tai tep: $field"

Write-Host "`n===== TC01: lay ma bao cao ====="
if (-not $rid) {
  $src = Get-ChildItem -Recurse -File -Filter "06_Reentrancy_EtherBank.sol" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($src) {
    $u = curl.exe -s -L -o "$out\tc01.html" -w "%{url_effective}" -F "${field}=@$($src.FullName)" "$base/analyze"
    "URL sau khi phan tich: $u"
    if ($u -match "/report/([^/?#]+)") { $rid = $Matches[1] }
  } else { "Khong tim thay 06_Reentrancy_EtherBank.sol trong du an." }
}
"Ma bao cao (rid): $rid"
if (-not $rid) { Write-Host "CHUA CO MA: tai 06_Reentrancy_EtherBank.sol len tren trinh duyet, roi chay lai: .\testandcompare.ps1 -rid 06_Reentrancy_EtherBank.sol"; Stop-Transcript | Out-Null; return }

Write-Host "`n===== TC04: xuat JSON mot tep ====="
try {
  $r = Invoke-WebRequest "$base/api/report/${rid}?download=1" -OutFile "$out\tc04.json" -PassThru -UseBasicParsing
  "HTTP $($r.StatusCode) | Content-Disposition: $($r.Headers['Content-Disposition'])"
  "Cac khoa JSON: " + ((Get-Content "$out\tc04.json" -Raw -Encoding UTF8 | ConvertFrom-Json).PSObject.Properties.Name -join ", ")
} catch { "LOI: $($_.Exception.Message)" }

Write-Host "`n===== TC05: xuat JSON tong hop ====="
try {
  $r = Invoke-WebRequest "$base/api/report?download=1" -OutFile "$out\tc05.json" -PassThru -UseBasicParsing
  "HTTP $($r.StatusCode) | Content-Disposition: $($r.Headers['Content-Disposition'])"
  $j = Get-Content "$out\tc05.json" -Raw -Encoding UTF8 | ConvertFrom-Json
  "Cac khoa JSON: " + ($j.PSObject.Properties.Name -join ", ")
  foreach ($p in $j.PSObject.Properties) { if ($p.Value -is [System.Array]) { "  $($p.Name): $($p.Value.Count) phan tu" } }
} catch { "LOI: $($_.Exception.Message)" }

Write-Host "`n===== TC06: xem lai bao cao da luu ====="
try {
  $r = Invoke-WebRequest "$base/report/$rid" -UseBasicParsing
  "HTTP $($r.StatusCode) | co ten tep EtherBank: $($r.Content -match 'EtherBank') | co ma nguon (withdraw): $($r.Content -match 'withdraw')"
} catch { "LOI: $($_.Exception.Message)" }

Write-Host "`n===== TC07: gui khi chua chon tep ====="
curl.exe -s -i -c "$out\cj.txt" -X POST "$base/analyze" | Select-String "HTTP/|Location"
"Thong bao (alert) hien thi o trang chinh sau khi bi chuyen huong:"
curl.exe -s -b "$out\cj.txt" "$base/" | Select-String "alert" | Select-Object -First 3 | ForEach-Object { $_.Line.Trim() }

Write-Host "`n===== TC08: tai tep .txt ====="
"pragma solidity ^0.8.0; contract A { }" | Out-File "$out\tc08.txt" -Encoding ascii
$u = curl.exe -s -L -c "$out\cj8.txt" -b "$out\cj8.txt" -o "$out\tc08.html" -w "HTTP %{http_code} | URL cuoi: %{url_effective}" -F "${field}=@$out\tc08.txt" "$base/analyze"
$u
"Trang tra ve co ket qua phan tich (S_ML/Hybrid): " + [bool](Select-String -Path "$out\tc08.html" -Pattern "Hybrid|S_ML" -Quiet)
"Thong bao (alert) trong trang tra ve:"
Select-String -Path "$out\tc08.html" -Pattern "alert" | Select-Object -First 3 | ForEach-Object { $_.Line.Trim() }
"Tep .txt co bi luu vao uploads/ khong:"
Get-ChildItem -Recurse -File -Filter "tc08.txt" -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }

Write-Host "`n===== TC09: lam thu cong ====="
"Mo http://127.0.0.1:5000/comparison, gan Ground Truth cho cac tep da tai len, chup anh bang chi so."

# ===== PHAN 2: doi chieu moi truong, ma bam, so tep (Phu luc A va F) =====
Write-Host "`n===== Ma bam (so voi Bang F.2) ====="
Get-FileHash detector.py, detector_frozen.py, models\pipeline.pkl, dataset\processed\dataset_clean.csv -Algorithm SHA256 -ErrorAction SilentlyContinue | Format-Table Hash, Path -AutoSize
Select-String -Path ds_block.py -Pattern "DS_DETECTOR_SHA256_FROZEN|DS_THRESHOLD|DS_W_ML|DS_REVIEW" | ForEach-Object { $_.Line.Trim() }
Write-Host "===== Phien ban moi truong (so voi muc A.3) ====="
python --version
pip show flask scikit-learn slither-analyzer 2>$null | Select-String "^Name|^Version"
solc --version 2>$null | Select-String "Version"
Write-Host "===== So mau huan luyen (phai la 253) ====="
(Import-Csv dataset\processed\dataset_clean.csv).Count
Write-Host "===== Thu muc benchmark va so tep .sol (so voi Bang A.1: 56, 36, 42, 98) ====="
Get-ChildItem -Directory -Filter "test_benchmark*" | ForEach-Object { "$($_.Name): $((Get-ChildItem $_.FullName -Filter *.sol -Recurse).Count) tep" }
Write-Host "===== Tep ma nguon (so voi Bang A.1) ====="
Get-ChildItem -File *.py | Select-Object -ExpandProperty Name
Get-ChildItem ml -File *.py | ForEach-Object { "ml\" + $_.Name }
Get-ChildItem -Directory | Select-Object -ExpandProperty Name
Stop-Transcript | Out-Null
Write-Host "`nXONG. Gui minh tep ket_qua_kiem_thu.txt (nam o thu muc goc du an)."