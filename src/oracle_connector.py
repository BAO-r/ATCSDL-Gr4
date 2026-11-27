"""
File: src/oracle_connector.py
Mục đích: Kết nối Oracle Database 11g ở Thick Mode bằng thông tin đọc từ file
          `.env`, truy vấn log mới từ `DBA_AUDIT_TRAIL` cho 4 bảng nghiệp vụ
          (`CUSTOMERS`, `ACCOUNTS`, `TRANSACTIONS`, `EMPLOYEES`) và các sự kiện
          DDL (như `TEST_DDL` / thao tác DDL) với cửa sổ gối đầu 10 giây gần
          nhất, chống trùng lặp bằng `set` trong RAM + lưu cặp `SESSIONID + ENTRYID`
          vào `data/processed_logs.json`.

Cách chạy kiểm thử từ thư mục gốc dự án:
    python -m src.oracle_connector
"""

from datetime import datetime, timedelta
import json
import os
from typing import Any
from dotenv import load_dotenv
import oracledb


PROCESSED_LOGS_PATH = os.path.join("data", "processed_logs.json")
BUSINESS_TABLES = ("CUSTOMERS", "ACCOUNTS", "TRANSACTIONS", "EMPLOYEES")


def get_oracle_monitor_config() -> dict[str, Any]:
    """
    Đọc cấu hình kết nối Oracle 11g từ file `.env`.
    Ưu tiên tài khoản giám sát chuyên dụng `ORACLE_MONITOR_USER` /
    `ORACLE_MONITOR_PASSWORD` (mặc định `SEC_MONITOR`), tuyệt đối không dùng
    `SYSTEM` cho ứng dụng giám sát.
    """
    load_dotenv()

    lib_dir = os.getenv("ORACLE_CLIENT_LIB_DIR", "").strip()
    monitor_user = os.getenv("ORACLE_MONITOR_USER", "").strip()
    monitor_password = os.getenv("ORACLE_MONITOR_PASSWORD", "").strip()

    if not monitor_user:
        fallback_user = os.getenv("ORACLE_USER", "SEC_MONITOR").strip()
        monitor_user = "SEC_MONITOR" if fallback_user.upper() == "SYSTEM" else fallback_user
    if not monitor_password:
        monitor_password = os.getenv("ORACLE_PASSWORD", "").strip()

    dsn = os.getenv("ORACLE_DSN", "localhost:1521/XE").strip()
    overlap_seconds = int(os.getenv("AUDIT_OVERLAP_SECONDS", "10"))
    processed_path = (
        os.getenv("PROCESSED_LOGS_PATH", PROCESSED_LOGS_PATH).strip() or PROCESSED_LOGS_PATH
    )

    missing = [
        name
        for name, val in [
            ("ORACLE_CLIENT_LIB_DIR", lib_dir),
            ("ORACLE_MONITOR_USER / ORACLE_USER", monitor_user),
            ("ORACLE_MONITOR_PASSWORD / ORACLE_PASSWORD", monitor_password),
            ("ORACLE_DSN", dsn),
        ]
        if not val
    ]
    if missing:
        raise ValueError(
            f"Thiếu cấu hình bắt buộc trong file .env: {', '.join(missing)}"
        )

    return {
        "lib_dir": lib_dir,
        "user": monitor_user,
        "password": monitor_password,
        "dsn": dsn,
        "overlap_seconds": overlap_seconds,
        "processed_logs_path": processed_path,
    }


def ensure_thick_mode(lib_dir: str) -> None:
    """Khởi tạo Thick Mode của `oracledb` trỏ tới thư mục Oracle Client/XE."""
    try:
        oracledb.init_oracle_client(lib_dir=lib_dir)
    except oracledb.ProgrammingError as exc:
        if "already been initialized" not in str(exc).lower():
            raise


def build_log_key(session_id: Any, entry_id: Any) -> str:
    """Tạo khóa định danh duy nhất theo cặp `SESSIONID + ENTRYID`."""
    return f"{str(session_id).strip()}_{str(entry_id).strip()}"


class ProcessedLogStore:
    """
    Quản lý danh sách cặp `SESSIONID + ENTRYID` đã xử lý bằng `set` trong RAM
    để tra cứu nhanh O(1) và đồng bộ xuống file `data/processed_logs.json`.
    """

    def __init__(self, json_path: str = PROCESSED_LOGS_PATH) -> None:
        self.json_path = json_path
        self._seen_keys: set[str] = set()
        self._load_from_disk()

    def _load_from_disk(self) -> None:
        """Nạp các khóa đã xử lý từ file JSON nếu tồn tại."""
        if not os.path.exists(self.json_path):
            self._seen_keys = set()
            return

        try:
            with open(self.json_path, mode="r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, list):
                self._seen_keys = {str(item).strip() for item in data if str(item).strip()}
            elif isinstance(data, dict) and isinstance(data.get("processed_keys"), list):
                self._seen_keys = {
                    str(item).strip() for item in data["processed_keys"] if str(item).strip()
                }
        except (json.JSONDecodeError, OSError):
            self._seen_keys = set()

    def save_to_disk(self) -> None:
        """Ghi toàn bộ tập khóa `SESSIONID + ENTRYID` hiện tại ra file JSON."""
        parent_dir = os.path.dirname(self.json_path)
        if parent_dir:
            os.makedirs(parent_dir, exist_ok=True)
        payload = {
            "updated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "count": len(self._seen_keys),
            "processed_keys": sorted(self._seen_keys),
        }
        with open(self.json_path, mode="w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False, indent=2)

    def is_processed(self, log_key: str) -> bool:
        """Kiểm tra nhanh trong `set` RAM xem khóa đã được xử lý chưa."""
        return log_key in self._seen_keys

    def mark_processed(self, log_key: str, persist: bool = True) -> None:
        """Thêm khóa mới vào `set` RAM và lưu ra file JSON nếu `persist=True`."""
        if not log_key:
            return
        self._seen_keys.add(log_key)
        if persist:
            self.save_to_disk()

    def mark_many_processed(self, log_keys: list[str], persist: bool = True) -> None:
        """Thêm nhiều khóa mới vào `set` RAM và ghi file JSON một lần."""
        added = False
        for key in log_keys:
            if key and key not in self._seen_keys:
                self._seen_keys.add(key)
                added = True
        if added and persist:
            self.save_to_disk()

    @property
    def count(self) -> int:
        return len(self._seen_keys)


class OracleAuditConnector:
    """Bộ kết nối Oracle 11g và đọc audit log từ `DBA_AUDIT_TRAIL`."""

    def __init__(
        self,
        config: dict[str, Any] | None = None,
        overlap_seconds: int | None = None,
        processed_store: ProcessedLogStore | None = None,
    ) -> None:
        self.config = config or get_oracle_monitor_config()
        self.overlap_seconds = (
            overlap_seconds
            if overlap_seconds is not None
            else int(self.config.get("overlap_seconds", 10))
        )
        self.processed_store = processed_store or ProcessedLogStore(
            self.config.get("processed_logs_path", PROCESSED_LOGS_PATH)
        )
        ensure_thick_mode(self.config["lib_dir"])

    def connect(self) -> oracledb.Connection:
        """Tạo kết nối mới tới Oracle 11g bằng tài khoản giám sát."""
        return oracledb.connect(
            user=self.config["user"],
            password=self.config["password"],
            dsn=self.config["dsn"],
        )

    @staticmethod
    def _infer_role_from_username(username: str) -> str:
        """Suy ra tên role gọn từ tên tài khoản Oracle."""
        u = (username or "").strip().upper()
        if "CSKH" in u:
            return "CSKH"
        if "KETOAN" in u:
            return "KETOAN"
        if "DEV" in u:
            return "DEV"
        return "UNKNOWN"

    @staticmethod
    def _read_lob_or_str(val: Any) -> str:
        """Chuyển giá trị cột VARCHAR2 hoặc CLOB/LOB của Oracle thành `str`."""
        if val is None:
            return ""
        if hasattr(val, "read"):
            return str(val.read())
        return str(val)

    def fetch_new_audit_logs(
        self,
        since_time: datetime | None = None,
        lookback_minutes: int = 15,
        mark_as_processed: bool = True,
    ) -> tuple[list[dict[str, Any]], datetime]:
        """
        Truy vấn `DBA_AUDIT_TRAIL` cho 4 bảng nghiệp vụ và sự kiện DDL với khung
        gối đầu `overlap_seconds` (mặc định 10 giây) tính từ mốc `since_time`.
        Loại bỏ các bản ghi đã có cặp `SESSIONID + ENTRYID` trong `ProcessedLogStore`.

        Trả về: `(danh_sach_log_moi, moc_thoi_gian_quet_tiep_theo)`
        """
        now_dt = datetime.now()
        base_anchor = since_time if since_time is not None else (
            now_dt - timedelta(minutes=lookback_minutes)
        )
        query_start = base_anchor - timedelta(seconds=self.overlap_seconds)

        sql_query = """
            SELECT
                SESSIONID,
                ENTRYID,
                TIMESTAMP,
                USERNAME,
                OBJ_NAME,
                OWNER,
                ACTION_NAME,
                SQL_TEXT,
                RETURNCODE
            FROM DBA_AUDIT_TRAIL
            WHERE TIMESTAMP >= :start_ts
              AND (
                    UPPER(OBJ_NAME) IN ('CUSTOMERS', 'ACCOUNTS', 'TRANSACTIONS', 'EMPLOYEES', 'TEST_DDL')
                 OR UPPER(ACTION_NAME) LIKE 'CREATE%'
                 OR UPPER(ACTION_NAME) LIKE 'ALTER%'
                 OR UPPER(ACTION_NAME) LIKE 'DROP%'
                 OR UPPER(ACTION_NAME) LIKE 'TRUNCATE%'
              )
            ORDER BY TIMESTAMP ASC, SESSIONID ASC, ENTRYID ASC
        """

        new_logs: list[dict[str, Any]] = []
        newly_seen_keys: list[str] = []
        latest_ts: datetime = base_anchor

        conn = None
        try:
            conn = self.connect()
            cursor = conn.cursor()
            cursor.execute(sql_query, {"start_ts": query_start})
            rows = cursor.fetchall()

            for row in rows:
                session_id = row[0]
                entry_id = row[1]
                ts_val = row[2]
                db_user = self._read_lob_or_str(row[3]).strip()
                obj_name = self._read_lob_or_str(row[4]).strip()
                owner = self._read_lob_or_str(row[5]).strip()
                action_name = self._read_lob_or_str(row[6]).strip()
                sql_text = self._read_lob_or_str(row[7]).strip()
                returncode = row[8]

                if isinstance(ts_val, datetime):
                    ts_dt = ts_val
                    if ts_dt > latest_ts:
                        latest_ts = ts_dt
                    ts_str = ts_dt.strftime("%Y-%m-%d %H:%M:%S")
                else:
                    ts_str = (
                        str(ts_val)
                        if ts_val is not None
                        else now_dt.strftime("%Y-%m-%d %H:%M:%S")
                    )

                effective_sql = sql_text if sql_text else f"{action_name} ON {obj_name}".strip()

                log_key = build_log_key(session_id, entry_id)
                if self.processed_store.is_processed(log_key):
                    continue

                newly_seen_keys.append(log_key)
                new_logs.append(
                    {
                        "log_key": log_key,
                        "session_id": session_id,
                        "entry_id": entry_id,
                        "timestamp": ts_str,
                        "username": db_user or "UNKNOWN",
                        "role": self._infer_role_from_username(db_user),
                        "obj_name": obj_name or "UNKNOWN",
                        "owner": owner,
                        "action_name": action_name,
                        "sql_text": effective_sql,
                        "returncode": returncode,
                    }
                )

            if mark_as_processed and newly_seen_keys:
                self.processed_store.mark_many_processed(newly_seen_keys, persist=True)

        finally:
            if conn is not None:
                conn.close()

        next_since = max(latest_ts, now_dt)
        return new_logs, next_since


def _run_connector_test() -> None:
    """Chạy kiểm thử thực tế kết nối Oracle 11g và đọc log từ DBA_AUDIT_TRAIL."""
    print("=== KIỂM THỬ MODULE src/oracle_connector.py ===")
    connector = OracleAuditConnector(overlap_seconds=10)
    print(
        f"[INFO] Đã kết nối cấu hình Thick Mode | User giám sát: "
        f"{connector.config['user']} | DSN: {connector.config['dsn']} | "
        f"Khung gối đầu: {connector.overlap_seconds}s"
    )
    print(
        f"[INFO] Số khóa SESSIONID+ENTRYID đã lưu trong RAM/JSON: "
        f"{connector.processed_store.count}"
    )

    new_logs, next_anchor = connector.fetch_new_audit_logs(
        since_time=None,
        lookback_minutes=60,
        mark_as_processed=True,
    )
    print(f"[OK] Đã quét DBA_AUDIT_TRAIL -> tìm thấy {len(new_logs)} bản ghi log mới.")
    print(f"[INFO] Mốc thời gian quét tiếp theo: {next_anchor.strftime('%Y-%m-%d %H:%M:%S')}")

    for item in new_logs[:10]:
        print(
            f"  - [{item['log_key']}] {item['timestamp']} | {item['username']} "
            f"({item['role']}) | {item['action_name']} {item['obj_name']} | "
            f"SQL: {item['sql_text'][:80]}"
        )

    dup_logs, _ = connector.fetch_new_audit_logs(
        since_time=datetime.now() - timedelta(minutes=60),
        lookback_minutes=60,
        mark_as_processed=True,
    )
    print(
        f"[CHECK CHỐNG TRÙNG LẶP] Số log trùng bị bỏ qua ở lần quét kế tiếp: "
        f"{len(dup_logs)} bản ghi mới."
    )


if __name__ == "__main__":
    _run_connector_test()