"""
File: src/sql_parser.py
Mục đích: Sử dụng `sqlparse` phân tích câu lệnh SQL thành đúng 9 đặc trưng số
          phục vụ huấn luyện và suy luận phát hiện lạm quyền nội bộ:
          1. cmd_type         : Loại câu lệnh (0: OTHER/UNKNOWN, 1: SELECT,
                               2: INSERT, 3: UPDATE, 4: DELETE, 5: DDL)
          2. table_id         : Bảng mục tiêu (0: KHÁC/TEST_DDL, 1: CUSTOMERS,
                               2: ACCOUNTS, 3: TRANSACTIONS, 4: EMPLOYEES)
          3. has_where        : Có mệnh đề WHERE hay không (1 hoặc 0)
          4. is_select_all    : Có chọn toàn bộ cột `SELECT *` hay không (1 hoặc 0)
          5. hour             : Giờ trong ngày (0..23) trích từ timestamp
          6. role_id          : Mã vai trò (0: UNKNOWN, 1: CSKH, 2: KETOAN, 3: DEV)
          7. query_length     : Độ dài chuỗi câu lệnh SQL (số ký tự)
          8. sensitive_access : Có truy cập cột/bảng nhạy cảm như SALARY hoặc
                               EMPLOYEES hay không (1 hoặc 0)
          9. query_frequency  : Số truy vấn của cùng `username` trong cửa sổ
                               60 giây gần nhất (tính thống nhất cho cả dữ
                               liệu mô phỏng và Audit Log thực tế)

Cách chạy kiểm thử từ thư mục gốc dự án:
    python -m src.sql_parser
"""

from collections import defaultdict, deque
from datetime import datetime
import os
import re
from typing import Iterable, Union
import pandas as pd
import sqlparse
from sqlparse import sql as sql_tokens
from sqlparse import tokens as T


FEATURE_COLUMNS = [
    "cmd_type",
    "table_id",
    "has_where",
    "is_select_all",
    "hour",
    "role_id",
    "query_length",
    "sensitive_access",
    "query_frequency",
]

TABLE_ID_MAP = {
    "CUSTOMERS": 1,
    "ACCOUNTS": 2,
    "TRANSACTIONS": 3,
    "EMPLOYEES": 4,
}

ROLE_ID_MAP = {
    "CSKH": 1,
    "USER_CSKH": 1,
    "KETOAN": 2,
    "USER_KETOAN": 2,
    "DEV": 3,
    "USER_DEV": 3,
}

DDL_KEYWORDS = {"CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME", "COMMENT"}


def parse_timestamp_to_dt(ts_value: Union[str, datetime]) -> datetime:
    """Chuyển đổi timestamp dạng chuỗi hoặc datetime sang đối tượng `datetime`."""
    if isinstance(ts_value, datetime):
        return ts_value
    text = str(ts_value).strip()
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%Y/%m/%d %H:%M:%S",
        "%d-%b-%y %I.%M.%S.%f %p",
    ):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return datetime.fromisoformat(text)


def _detect_cmd_type(parsed_stmt: sql_tokens.Statement, raw_sql: str) -> int:
    """Xác định loại câu lệnh SQL bằng sqlparse."""
    stmt_type = parsed_stmt.get_type()
    if stmt_type == "SELECT":
        return 1
    if stmt_type == "INSERT":
        return 2
    if stmt_type == "UPDATE":
        return 3
    if stmt_type == "DELETE":
        return 4

    # Kiểm tra các từ khóa DDL/DML phổ biến khi get_type() trả về UNKNOWN
    first_token = parsed_stmt.token_first(skip_ws=True, skip_cm=True)
    first_word = (
        first_token.value.upper()
        if first_token is not None
        else raw_sql.strip().split()[0].upper()
        if raw_sql.strip()
        else ""
    )
    if first_word in DDL_KEYWORDS:
        return 5
    if first_word == "SELECT":
        return 1
    if first_word == "INSERT":
        return 2
    if first_word == "UPDATE":
        return 3
    if first_word == "DELETE":
        return 4
    return 0


def _detect_table_id(raw_sql: str, obj_name: str = "") -> int:
    """Xác định mã bảng mục tiêu ưu tiên theo `obj_name` rồi đến nội dung SQL."""
    normalized_obj = (obj_name or "").strip().upper()
    if normalized_obj in TABLE_ID_MAP:
        return TABLE_ID_MAP[normalized_obj]

    upper_sql = raw_sql.upper()
    # Ưu tiên bắt tên bảng sau FROM / INTO / UPDATE
    match = re.search(r"\b(?:FROM|INTO|UPDATE)\s+(?:[A-Z0-9_]+\.)?([A-Z0-9_]+)\b", upper_sql)
    if match and match.group(1) in TABLE_ID_MAP:
        return TABLE_ID_MAP[match.group(1)]

    for tbl_name, tbl_id in TABLE_ID_MAP.items():
        if re.search(rf"\b{tbl_name}\b", upper_sql):
            return tbl_id
    return 0


def _detect_has_where(parsed_stmt: sql_tokens.Statement, raw_sql: str) -> int:
    """Kiểm tra câu lệnh có chứa mệnh đề WHERE hay không."""
    for token in parsed_stmt.flatten():
        if token.ttype in T.Keyword and token.value.upper() == "WHERE":
            return 1
    if re.search(r"\bWHERE\b", raw_sql.upper()):
        return 1
    return 0


def _detect_is_select_all(parsed_stmt: sql_tokens.Statement, raw_sql: str) -> int:
    """Kiểm tra có cú pháp chọn tất cả cột `SELECT *` (không tính `COUNT(*)`) hay không."""
    compact = re.sub(r"\s+", " ", raw_sql.upper()).strip()
    if re.search(r"\bSELECT\s+(?:DISTINCT\s+)?\*", compact):
        return 1
    for token in parsed_stmt.flatten():
        if token.ttype == T.Wildcard and token.value.strip() == "*":
            if not re.search(r"\bCOUNT\s*\(\s*\*\s*\)", compact):
                return 1
    return 0


def _detect_role_id(role: str = "", username: str = "") -> int:
    """Ánh xạ vai trò / tên người dùng sang mã số đặc trưng."""
    r = (role or "").strip().upper()
    if r in ROLE_ID_MAP:
        return ROLE_ID_MAP[r]
    u = (username or "").strip().upper()
    if u in ROLE_ID_MAP:
        return ROLE_ID_MAP[u]
    return 0


def _detect_sensitive_access(
    parsed_stmt: sql_tokens.Statement, raw_sql: str, table_id: int, obj_name: str = ""
) -> int:
    """Kiểm tra truy cập cột/bảng nhạy cảm (EMPLOYEES hoặc cột SALARY)."""
    if table_id == 4 or (obj_name or "").strip().upper() == "EMPLOYEES":
        return 1
    for token in parsed_stmt.flatten():
        if token.value.upper() in {"SALARY", "EMPLOYEES"}:
            return 1
    upper_sql = raw_sql.upper()
    if re.search(r"\b(?:SALARY|EMPLOYEES)\b", upper_sql):
        return 1
    return 0


class QueryFrequencyTracker:
    """
    Theo dõi số truy vấn của từng `username` trong cửa sổ trượt 60 giây gần nhất.
    Áp dụng thống nhất cho cả dữ liệu mô phỏng (dataset.csv) và Audit Log thực tế.
    """

    def __init__(self, window_seconds: int = 60) -> None:
        self.window_seconds = window_seconds
        self._history: dict[str, deque[datetime]] = defaultdict(deque)

    def record_and_count(self, username: str, event_time: datetime) -> int:
        """
        Ghi nhận thời điểm truy vấn hiện tại của `username`, loại bỏ các mốc cũ
        ngoài cửa sổ 60 giây (`event_time - t > 60s`), và trả về tổng số lần
        truy vấn của user này trong cửa sổ 60 giây gần nhất (bao gồm lần hiện tại).
        """
        user_key = (username or "UNKNOWN").strip().upper()
        dq = self._history[user_key]

        while dq and (event_time - dq[0]).total_seconds() > self.window_seconds:
            dq.popleft()

        dq.append(event_time)
        return len(dq)


def extract_sql_features(
    sql_text: str,
    timestamp: Union[str, datetime],
    username: str = "",
    role: str = "",
    obj_name: str = "",
    freq_tracker: QueryFrequencyTracker | None = None,
) -> dict[str, int]:
    """
    Phân tích 1 bản ghi truy vấn SQL thành dict chứa đúng 9 đặc trưng số.
    Nếu truyền `freq_tracker`, tính `query_frequency` theo cửa sổ 60 giây gần nhất;
    nếu không truyền, mặc định `query_frequency = 1`.
    """
    clean_sql = (sql_text or "").strip()
    dt = parse_timestamp_to_dt(timestamp)
    formatted_sql = sqlparse.format(clean_sql, reindent=False, strip_comments=True).strip()
    statements = sqlparse.parse(formatted_sql or clean_sql)
    parsed_stmt = statements[0] if statements else sql_tokens.Statement([])

    cmd_type = _detect_cmd_type(parsed_stmt, clean_sql)
    table_id = _detect_table_id(clean_sql, obj_name=obj_name)
    has_where = _detect_has_where(parsed_stmt, clean_sql)
    is_select_all = _detect_is_select_all(parsed_stmt, clean_sql)
    hour = int(dt.hour)
    role_id = _detect_role_id(role=role, username=username)
    query_length = int(len(clean_sql))
    sensitive_access = _detect_sensitive_access(
        parsed_stmt, clean_sql, table_id=table_id, obj_name=obj_name
    )

    if freq_tracker is not None:
        query_frequency = int(freq_tracker.record_and_count(username=username, event_time=dt))
    else:
        query_frequency = 1

    return {
        "cmd_type": cmd_type,
        "table_id": table_id,
        "has_where": has_where,
        "is_select_all": is_select_all,
        "hour": hour,
        "role_id": role_id,
        "query_length": query_length,
        "sensitive_access": sensitive_access,
        "query_frequency": query_frequency,
    }


def parse_dataframe(df: pd.DataFrame, window_seconds: int = 60) -> pd.DataFrame:
    """
    Chuyển toàn bộ DataFrame log/dataset (có các cột `timestamp, username, role,
    sql_text, obj_name`) thành DataFrame gồm đúng 9 đặc trưng số theo thứ tự
    `FEATURE_COLUMNS`.
    """
    tracker = QueryFrequencyTracker(window_seconds=window_seconds)
    feature_rows: list[dict[str, int]] = []

    for row in df.itertuples(index=False):
        feats = extract_sql_features(
            sql_text=getattr(row, "sql_text", ""),
            timestamp=getattr(row, "timestamp", datetime.now()),
            username=getattr(row, "username", ""),
            role=getattr(row, "role", ""),
            obj_name=getattr(row, "obj_name", ""),
            freq_tracker=tracker,
        )
        feature_rows.append(feats)

    return pd.DataFrame(feature_rows, columns=FEATURE_COLUMNS)


def parse_csv_file(csv_path: str, window_seconds: int = 60) -> pd.DataFrame:
    """Đọc file CSV (như `data/dataset.csv`) và xuất DataFrame 9 đặc trưng số."""
    df = pd.read_csv(csv_path, encoding="utf-8")
    return parse_dataframe(df, window_seconds=window_seconds)


def _run_self_test(sample_rows: Iterable[dict]) -> None:
    """Khối tự kiểm thử chức năng trích xuất 9 đặc trưng và cửa sổ 60 giây."""
    tracker = QueryFrequencyTracker(window_seconds=60)
    print("=== KIỂM THỬ MODULE src/sql_parser.py (9 ĐẶC TRƯNG SỐ) ===")
    for idx, item in enumerate(sample_rows, start=1):
        feats = extract_sql_features(
            sql_text=item["sql_text"],
            timestamp=item["timestamp"],
            username=item["username"],
            role=item["role"],
            obj_name=item["obj_name"],
            freq_tracker=tracker,
        )
        assert list(feats.keys()) == FEATURE_COLUMNS, "Sai danh sách hoặc thứ tự 9 đặc trưng!"
        print(f"Mẫu #{idx} [{item['username']} @ {item['timestamp']}]: {feats}")

    dataset_path = os.path.join("data", "dataset.csv")
    if os.path.exists(dataset_path):
        feat_df = parse_csv_file(dataset_path)
        print(f"\n[OK] Đã parse '{dataset_path}' -> shape={feat_df.shape}")
        print(feat_df.head(5).to_string(index=False))
    else:
        print(f"\n[INFO] Chưa thấy '{dataset_path}', hãy chạy `python -m src.generate_data` trước.")


if __name__ == "__main__":
    demo_samples = [
        {
            "timestamp": "2026-11-10 09:00:00",
            "username": "USER_CSKH",
            "role": "CSKH",
            "sql_text": "SELECT CUSTOMER_ID, FULL_NAME FROM CUSTOMERS WHERE CUSTOMER_ID = 12",
            "obj_name": "CUSTOMERS",
        },
        {
            "timestamp": "2026-11-10 09:00:25",
            "username": "USER_CSKH",
            "role": "CSKH",
            "sql_text": "SELECT * FROM EMPLOYEES",
            "obj_name": "EMPLOYEES",
        },
        {
            "timestamp": "2026-11-10 09:01:35",
            "username": "USER_CSKH",
            "role": "CSKH",
            "sql_text": "SELECT ACCOUNT_ID, BALANCE FROM ACCOUNTS WHERE ACCOUNT_ID = 5",
            "obj_name": "ACCOUNTS",
        },
        {
            "timestamp": "2026-11-10 23:15:10",
            "username": "USER_DEV",
            "role": "DEV",
            "sql_text": "DELETE FROM TRANSACTIONS",
            "obj_name": "TRANSACTIONS",
        },
    ]
    _run_self_test(demo_samples)