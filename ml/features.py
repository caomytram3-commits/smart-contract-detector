"""
Đặt file này trong thư mục ml/. Train, benchmark và web app đều import từ đây
=> đặc trưng lúc train và lúc dự đoán luôn giống nhau (hết lỗi 5000 vs 5004).
"""
import re

import numpy as np
from sklearn.base import BaseEstimator, TransformerMixin


def strip_comments(src: str) -> str:
    """Xóa // và /* */, giữ nguyên số dòng, không đụng vào chuỗi "..." / '...'."""
    out, i, n = [], 0, len(src)
    state = "code"  # code | line | block | dq | sq
    while i < n:
        c, nxt = src[i], src[i + 1] if i + 1 < n else ""
        if state == "code":
            if c == "/" and nxt == "/":
                state = "line"; i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; i += 2; continue
            if c == '"':
                state = "dq"
            elif c == "'":
                state = "sq"
            out.append(c)
        elif state == "line":
            if c == "\n":
                out.append(c); state = "code"
        elif state == "block":
            if c == "*" and nxt == "/":
                state = "code"; i += 2; continue
            if c == "\n":
                out.append(c)
        else:  # dq / sq
            out.append(c)
            if c == "\\":
                out.append(nxt); i += 2; continue
            if (state == "dq" and c == '"') or (state == "sq" and c == "'"):
                state = "code"
        i += 1
    return "".join(out)


def normalize(src: str) -> str:
    """Xoa comment va ha chu thuong: dung chung cho moi mau (ke ca mau chua qua preprocess_code)."""
    return strip_comments(str(src)).lower()


class KeywordCounts(BaseEstimator, TransformerMixin):
    """4 đặc trưng đếm từ khóa, tính trên code ĐÃ xóa comment, dùng ranh giới từ
    (bản cũ dùng text.count('now') nên tính nhầm 'know', 'send' trong 'msg.sender'...)."""

    PATTERNS = [
        r"\btx\.origin\b",
        r"\bblock\.timestamp\b|\bnow\b",
        r"\.call\b|\.transfer\b|\.send\b",
        r"\bowner\b|\bmsg\.sender\b",
    ]

    def fit(self, X, y=None):
        return self

    def transform(self, X):
        rows = []
        for text in X:
            code = normalize(text)
            rows.append([len(re.findall(p, code)) for p in self.PATTERNS])
        return np.array(rows, dtype=float)