"""
File: src/session_manager.py
Mục đích: Truy vấn `V_$SESSION` trên Oracle 11g để tìm đúng cặp `(SID, SERIAL#)`
          của phiên vi phạm và chỉ thực thi lệnh:
          `ALTER SYSTEM KILL SESSION 'sid, serial#' IMMEDIATE`
          khi có xác nhận rõ ràng (`confirmed=True`) từ phía quản trị viên trên Web.

Cách chạy kiểm thử từ thư mục gốc dự án:
    python -m src.session_manager
"""

from typing import Any
import oracledb

from src.oracle_connector import ensure_thick_mode, get_oracle_monitor_config


SESSION_VIEW_CANDIDATES = ("V_$SESSION", "SYS.V_$SESSION", "V$SESSION")


class SessionManager:
    """Quản lý truy vấn phiên hoạt động trên `V_$SESSION` và Kill Session có xác nhận."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = config or get_oracle_monitor_config()
        ensure_thick_mode(self.config["lib_dir"])

    def _connect(self) -> oracledb.Connection:
        """Mở kết nối tới Oracle 11g bằng tài khoản giám sát `SEC_MONITOR`."""
        return oracledb.connect(
            user=self.config["user"],
            password=self.config["password"],
            dsn=self.config["dsn"],
        )

    def _query_session_rows(
        self,
        cursor: oracledb.Cursor,
        clean_user: str,
        audsid_int: int | None = None,
    ) -> list[tuple[Any, ...]]:
        """
        Truy vấn bảng/view phiên của Oracle (`V_$SESSION` / `SYS.V_$SESSION` /
        `V$SESSION`), tự động thử view dự phòng nếu gặp `ORA-00942`.
        """
        last_err: oracledb.DatabaseError | None = None

        for view_name in SESSION_VIEW_CANDIDATES:
            try:
                if audsid_int is not None:
                    cursor.execute(
                        f"""
                        SELECT
                            SID,
                            SERIAL#,
                            USERNAME,
                            STATUS,
                            MACHINE,
                            PROGRAM,
                            MODULE,
                            AUDSID,
                            TO_CHAR(LOGON_TIME, 'YYYY-MM-DD HH24:MI:SS') AS LOGON_TIME_STR
                        FROM {view_name}
                        WHERE UPPER(USERNAME) = :username
                          AND AUDSID = :audsid
                        ORDER BY LOGON_TIME DESC
                        """,
                        {"username": clean_user, "audsid": audsid_int},
                    )
                    matched = cursor.fetchall()
                    if matched:
                        return matched

                cursor.execute(
                    f"""
                    SELECT
                        SID,
                        SERIAL#,
                        USERNAME,
                        STATUS,
                        MACHINE,
                        PROGRAM,
                        MODULE,
                        AUDSID,
                        TO_CHAR(LOGON_TIME, 'YYYY-MM-DD HH24:MI:SS') AS LOGON_TIME_STR
                    FROM {view_name}
                    WHERE UPPER(USERNAME) = :username
                      AND TYPE = 'USER'
                    ORDER BY LOGON_TIME DESC
                    """,
                    {"username": clean_user},
                )
                return cursor.fetchall()
            except oracledb.DatabaseError as exc:
                if "ORA-00942" in str(exc):
                    last_err = exc
                    continue
                raise

        if last_err is not None:
            raise last_err
        return []

    def find_sessions_by_username(
        self,
        username: str,
        audsid: int | str | None = None,
    ) -> list[dict[str, Any]]:
        """
        Truy vấn `V_$SESSION` để tìm các phiên đang hoạt động của `username`
        (và ưu tiên khớp `AUDSID` nếu có). Trả về danh sách chứa `sid`, `serial#`,
        `username`, `status`, `machine`, `program`, `module`, `logon_time`.
        """
        clean_user = (username or "").strip().upper()
        if not clean_user:
            raise ValueError("Tên tài khoản `username` không được để trống khi truy vấn V_$SESSION.")

        audsid_int: int | None = None
        if audsid is not None and str(audsid).strip() != "":
            try:
                audsid_int = int(str(audsid).strip())
            except ValueError:
                audsid_int = None

        sessions: list[dict[str, Any]] = []
        conn = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            rows = self._query_session_rows(
                cursor=cursor,
                clean_user=clean_user,
                audsid_int=audsid_int,
            )

            for r in rows:
                sid_val = int(r[0])
                serial_val = int(r[1])
                sessions.append(
                    {
                        "sid": sid_val,
                        "serial": serial_val,
                        "session_spec": f"{sid_val}, {serial_val}",
                        "username": str(r[2] or ""),
                        "status": str(r[3] or ""),
                        "machine": str(r[4] or ""),
                        "program": str(r[5] or ""),
                        "module": str(r[6] or ""),
                        "audsid": r[7],
                        "logon_time": str(r[8] or ""),
                    }
                )

        finally:
            if conn is not None:
                conn.close()

        return sessions

    def kill_session(
        self,
        sid: int,
        serial: int,
        confirmed: bool = False,
    ) -> dict[str, Any]:
        """
        Thực thi `ALTER SYSTEM KILL SESSION 'sid, serial#' IMMEDIATE` CHỈ KHI
        `confirmed=True` (quản trị viên đã bấm xác nhận trên giao diện Web).
        Tuyệt đối không tự động ngắt kết nối khi `confirmed` là `False`.
        """
        if not confirmed:
            return {
                "killed": False,
                "blocked_by_guard": True,
                "sid": int(sid),
                "serial": int(serial),
                "sql_command": f"ALTER SYSTEM KILL SESSION '{int(sid)}, {int(serial)}' IMMEDIATE",
                "message": (
                    "Chưa thực hiện Kill Session: yêu cầu quản trị viên bấm xác nhận "
                    "trên Web (`confirmed=True`)."
                ),
            }

        sid_int = int(sid)
        serial_int = int(serial)
        kill_sql = f"ALTER SYSTEM KILL SESSION '{sid_int}, {serial_int}' IMMEDIATE"

        conn = None
        try:
            conn = self._connect()
            cursor = conn.cursor()
            cursor.execute(kill_sql)
            return {
                "killed": True,
                "blocked_by_guard": False,
                "sid": sid_int,
                "serial": serial_int,
                "sql_command": kill_sql,
                "message": f"Đã thực thi thành công lệnh: {kill_sql}",
            }
        except oracledb.DatabaseError as exc:
            err_msg = str(exc)
            if "ORA-00030" in err_msg:
                return {
                    "killed": False,
                    "blocked_by_guard": False,
                    "sid": sid_int,
                    "serial": serial_int,
                    "sql_command": kill_sql,
                    "message": f"Phiên ({sid_int}, {serial_int}) không còn tồn tại trên Oracle (ORA-00030).",
                }
            raise
        finally:
            if conn is not None:
                conn.close()


def _run_session_manager_test() -> None:
    """Kiểm thử truy vấn V_$SESSION và kiểm tra cơ chế chặn Kill khi chưa xác nhận."""
    print("=== KIỂM THỬ MODULE src/session_manager.py ===")
    manager = SessionManager()

    for target_user in ("USER_CSKH", "USER_KETOAN", "USER_DEV"):
        active_sessions = manager.find_sessions_by_username(target_user)
        print(f"[INFO] Các phiên hiện tại của {target_user}: {len(active_sessions)}")
        for s in active_sessions:
            print(
                f"  - SID={s['sid']}, SERIAL#={s['serial']} | Status={s['status']} "
                f"| Machine={s['machine']} | Logon={s['logon_time']}"
            )

    guard_res = manager.kill_session(sid=9999, serial=9999, confirmed=False)
    print(f"[CHECK GUARD confirmed=False] -> {guard_res['message']}")


if __name__ == "__main__":
    _run_session_manager_test()