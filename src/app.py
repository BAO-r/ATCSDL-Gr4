"""
File: src/app.py
Mục đích: Giao diện Web giám sát và mô phỏng phát hiện lạm quyền nội bộ trên
          Oracle Database 11g bằng Streamlit (`streamlit run src/app.py`):
- Tab 1 (Giám sát): 3 thẻ thống kê + bảng log tự động làm mới mỗi 3s
            bằng `@st.fragment(run_every="3s")` gọi `oracle_connector.py` và
            `detector.py`, tô nổi bật `HIGH`/`CRITICAL` kèm lý do tiếng Việt,
            hiển thị `log_key`, `returncode`, số lượt (60s), trạng thái khớp
            luật tần suất, `SID`, `SERIAL#` và nút xác nhận ngắt kết nối gọi
            `session_manager.py`.
- Tab 2 (Giả lập người dùng & tấn công): 6 nút bấm thực thi lệnh SQL
            thật qua `USER_CSKH`, `USER_KETOAN`, `USER_DEV` (thao tác bình thường,
            truy cập `EMPLOYEES`, quét dồn dập, `DELETE` thiếu `WHERE`,
            `DROP`/`TRUNCATE` trên `TEST_DDL`).

Cách chạy từ thư mục gốc dự án:
    streamlit run src/app.py
"""

from datetime import datetime, timedelta
import os
from pathlib import Path
import sys
import time
from typing import Any
from dotenv import load_dotenv
import oracledb
import pandas as pd
import streamlit as st

PROJECT_ROOT = str(Path(__file__).resolve().parent.parent)
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from src.detector import InsiderMisuseDetector
from src.oracle_connector import (
    OracleAuditConnector,
    ensure_thick_mode,
    get_oracle_monitor_config,
)
from src.rules import FREQ_THRESHOLD, FREQ_WINDOW_SECONDS, evaluate_frequency_rule
from src.session_manager import SessionManager

st.set_page_config(
    page_title="Giám sát Lạm quyền Nội bộ - Oracle 11g",
    page_icon="🛡️",
    layout="wide",
)


def _get_sim_user_credentials() -> dict[str, tuple[str, str]]:
    """
    Lấy thông tin đăng nhập của 3 tài khoản nghiệp vụ (`USER_CSKH`,
    `USER_KETOAN`, `USER_DEV`) từ `.env` hoặc giá trị mặc định khớp `sql/roles.sql`.
    """
    load_dotenv()
    return {
        "USER_CSKH": (
            os.getenv("ORACLE_USER_CSKH", "USER_CSKH").strip(),
            os.getenv("ORACLE_PASSWORD_CSKH", "Cskh@123456").strip(),
        ),
        "USER_KETOAN": (
            os.getenv("ORACLE_USER_KETOAN", "USER_KETOAN").strip(),
            os.getenv("ORACLE_PASSWORD_KETOAN", "Ketoan@123456").strip(),
        ),
        "USER_DEV": (
            os.getenv("ORACLE_USER_DEV", "USER_DEV").strip(),
            os.getenv("ORACLE_PASSWORD_DEV", "Dev@123456").strip(),
        ),
    }


def _ensure_test_ddl_table(
    db_user: str,
    db_pass: str,
    dsn: str,
) -> dict[str, Any]:
    """
    Đảm bảo bảng `TEST_DDL` tồn tại dưới `USER_DEV` trước khi chạy `TRUNCATE`
    và `DROP` trong kịch bản demo, giúp bấm lặp lại nhiều lần không cần mở
    SQL Developer. Nếu bảng đã tồn tại (ORA-00955) thì bỏ qua an toàn.
    """
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    create_sql = "CREATE TABLE TEST_DDL (ID NUMBER, NOTE VARCHAR2(100))"

    conn = None
    try:
        conn = oracledb.connect(user=db_user, password=db_pass, dsn=dsn)
        cursor = conn.cursor()
        cursor.execute(create_sql)
        return {
            "time": started,
            "user": db_user,
            "sql": create_sql,
            "status": "ĐÃ TẠO LẠI TEST_DDL",
            "detail": "Sẵn sàng cho TRUNCATE / DROP",
        }
    except oracledb.DatabaseError as db_exc:
        err_msg = str(db_exc)
        if "ORA-00955" in err_msg:
            return {
                "time": started,
                "user": db_user,
                "sql": create_sql,
                "status": "ĐÃ CÓ SẴN TEST_DDL",
                "detail": "Bỏ qua tạo mới (ORA-00955)",
            }
        return {
            "time": started,
            "user": db_user,
            "sql": create_sql,
            "status": "CẢNH BÁO TẠO BẢNG",
            "detail": err_msg.strip(),
        }
    finally:
        if conn is not None:
            conn.close()


def _execute_real_sql_as_user(
    username: str,
    sql_statements: list[str],
    pause_seconds: float = 0.0,
    ensure_ddl_target: bool = False,
) -> list[dict[str, Any]]:
    """
    Mở kết nối Thick Mode bằng tài khoản nghiệp vụ (`USER_CSKH`, `USER_KETOAN`,
    `USER_DEV`) và thực thi câu lệnh SQL thật trên Oracle 11g.
    """
    monitor_cfg = get_oracle_monitor_config()
    ensure_thick_mode(monitor_cfg["lib_dir"])

    creds = _get_sim_user_credentials()
    db_user, db_pass = creds.get(username.upper(), (username, ""))
    dsn = monitor_cfg["dsn"]

    results: list[dict[str, Any]] = []
    if ensure_ddl_target:
        results.append(_ensure_test_ddl_table(db_user=db_user, db_pass=db_pass, dsn=dsn))

    conn = None
    try:
        conn = oracledb.connect(user=db_user, password=db_pass, dsn=dsn)
        cursor = conn.cursor()

        for idx, stmt in enumerate(sql_statements):
            started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            try:
                cursor.execute(stmt)
                if stmt.strip().upper().startswith("SELECT"):
                    fetched = cursor.fetchmany(5)
                    row_info = f"Trả về mẫu {len(fetched)} dòng"
                else:
                    conn.commit()
                    row_info = f"rowcount={cursor.rowcount}"

                results.append(
                    {
                        "time": started,
                        "user": username,
                        "sql": stmt,
                        "status": "THÀNH CÔNG",
                        "detail": row_info,
                    }
                )
            except oracledb.DatabaseError as db_exc:
                results.append(
                    {
                        "time": started,
                        "user": username,
                        "sql": stmt,
                        "status": "BỊ CHẶN / LỖI ORACLE",
                        "detail": str(db_exc).strip(),
                    }
                )

            if pause_seconds > 0 and idx < len(sql_statements) - 1:
                time.sleep(pause_seconds)
    finally:
        if conn is not None:
            conn.close()

    return results


def _init_state() -> None:
    """Khởi tạo các biến trạng thái phiên làm việc trên Streamlit."""
    if "connector" not in st.session_state:
        st.session_state.connector = OracleAuditConnector(overlap_seconds=10)
    if "detector" not in st.session_state:
        st.session_state.detector = InsiderMisuseDetector()
    if "session_manager" not in st.session_state:
        st.session_state.session_manager = SessionManager()
    if "last_scan_time" not in st.session_state:
        st.session_state.last_scan_time = datetime.now() - timedelta(minutes=30)
    if "monitored_records" not in st.session_state:
        st.session_state.monitored_records = []
    if "sim_history" not in st.session_state:
        st.session_state.sim_history = []
    if "last_kill_message" not in st.session_state:
        st.session_state.last_kill_message = ""
    if "user_freq_history" not in st.session_state:
        # Lưu các mốc thời điểm (naive datetime) theo từng tài khoản để tính
        # chính xác query_frequency trong cửa sổ FREQ_WINDOW_SECONDS tại thời điểm sự kiện.
        st.session_state.user_freq_history = {}


def _resolve_session_pair(
    session_mgr: SessionManager, username: str
) -> tuple[str, str]:
    """Truy vấn `V_$SESSION` để lấy `SID` và `SERIAL#` hiện tại của `username`."""
    try:
        active = session_mgr.find_sessions_by_username(username=username)
        if active:
            return str(active[0]["sid"]), str(active[0]["serial"])
    except Exception:
        pass
    return "-", "-"


def _parse_event_timestamp(raw_ts: Any) -> datetime:
    """Chuẩn hóa timestamp sự kiện về naive datetime để so sánh cửa sổ 60s nhất quán."""
    if isinstance(raw_ts, datetime):
        return raw_ts.replace(tzinfo=None) if raw_ts.tzinfo is not None else raw_ts
    if raw_ts:
        try:
            dt = datetime.fromisoformat(str(raw_ts))
            return dt.replace(tzinfo=None) if dt.tzinfo is not None else dt
        except ValueError:
            pass
    return datetime.now()


def _compute_frequency_at_event(username: str, event_dt: datetime) -> dict[str, Any]:
    """
    Tính số lượt truy vấn của `username` trong cửa sổ `FREQ_WINDOW_SECONDS`
    tính tới đúng thời điểm `event_dt` và đánh giá trạng thái khớp luật tần suất
    ngay tại thời điểm xét luật.
    """
    norm_user = (username or "").strip().upper()
    history_map: dict[str, list[datetime]] = st.session_state.user_freq_history
    user_times = history_map.setdefault(norm_user, [])

    user_times.append(event_dt)
    user_times.sort()
    cutoff = event_dt - timedelta(seconds=FREQ_WINDOW_SECONDS)
    user_times[:] = [t for t in user_times if t >= cutoff]

    freq_count = len(user_times)
    freq_eval = evaluate_frequency_rule(
        query_frequency=freq_count,
        threshold=FREQ_THRESHOLD,
        window_seconds=FREQ_WINDOW_SECONDS,
    )
    return freq_eval


def _poll_and_analyze_and_score_logs() -> None:
    """
    Đọc audit log mới từ Oracle 11g (gối đầu 10s), tính tần suất cho từng
    tài khoản tại thời điểm sự kiện, xét luật + mô hình ngay tại chỗ và lưu
    kèm `log_key`, `returncode`, số lượt và trạng thái khớp luật tần suất.
    """
    connector: OracleAuditConnector = st.session_state.connector
    detector: InsiderMisuseDetector = st.session_state.detector
    session_mgr: SessionManager = st.session_state.session_manager

    new_logs, next_anchor = connector.fetch_new_audit_logs(
        since_time=st.session_state.last_scan_time,
        lookback_minutes=30,
        mark_as_processed=True,
    )
    st.session_state.last_scan_time = next_anchor

    if not new_logs:
        return

    # Sắp xếp theo thời điểm tăng dần và (sessionid, entryid) để đếm tần suất đúng thứ tự
    ordered_logs = sorted(
        new_logs,
        key=lambda r: (
            _parse_event_timestamp(r.get("timestamp")),
            str(r.get("sessionid", "")),
            str(r.get("entryid", "")),
        ),
    )

    for item in ordered_logs:
        norm_user = str(item.get("username", "")).strip().upper()
        event_dt = _parse_event_timestamp(item.get("timestamp"))
        ts_display = event_dt.strftime("%Y-%m-%d %H:%M:%S")

        freq_eval = _compute_frequency_at_event(username=norm_user, event_dt=event_dt)
        freq_count = int(freq_eval["query_frequency"])

        det = detector.detect(
            sql_text=item.get("sql_text", ""),
            timestamp=event_dt,
            username=norm_user,
            role=item.get("role", ""),
            obj_name=item.get("obj_name", ""),
            query_frequency=freq_count,
        )

        # Lấy kết quả luật tần suất đã đánh giá ngay lúc xét luật (tránh đếm lại trên UI)
        final_freq = int(det.query_frequency if det.query_frequency else freq_count)
        final_freq_matched = bool(det.freq_rule_matched or freq_eval["freq_rule_matched"])
        final_freq_status = det.freq_rule_status or freq_eval["freq_rule_status"]

        returncode_val = item.get("returncode", item.get("RETURNCODE", ""))
        sid_str, serial_str = _resolve_session_pair(session_mgr, norm_user)

        st.session_state.monitored_records.insert(
            0,
            {
                "log_key": str(item.get("log_key", "")),
                "sessionid": item.get("sessionid", item.get("SESSIONID", "")),
                "entryid": item.get("entryid", item.get("ENTRYID", "")),
                "timestamp": ts_display,
                "username": norm_user,
                "role": item.get("role", ""),
                "obj_name": item.get("obj_name", ""),
                "returncode": returncode_val,
                "query_frequency": final_freq,
                "freq_rule_matched": final_freq_matched,
                "freq_rule_status": final_freq_status,
                "risk_level": det.risk_level,
                "ai_prob": det.ai_prob,
                "sid": sid_str,
                "serial": serial_str,
                "sql_text": item.get("sql_text", ""),
                "reason": det.reason,
            },
        )

    # Giữ tối đa 300 bản ghi gần nhất để giao diện mượt mà
    st.session_state.monitored_records = st.session_state.monitored_records[:300]


def _style_risk_row(row: pd.Series) -> list[str]:
    """Tô đỏ nổi bật các dòng có mức rủi ro HIGH hoặc CRITICAL."""
    level = str(row.get("risk_level", "LOW")).upper()
    if level == "CRITICAL":
        return ["background-color: #7f1d1d; color: #ffffff; font-weight: bold;"] * len(row)
    if level == "HIGH":
        return ["background-color: #991b1b; color: #fef2f2;"] * len(row)
    if level == "MEDIUM":
        return ["background-color: #78350f; color: #fef3c7;"] * len(row)
    return [""] * len(row)


def _render_stats_cards(records: list[dict[str, Any]]) -> None:
    """Hiển thị 3 thẻ thống kê tổng quan ở đầu Tab 1."""
    total_logs = len(records)
    high_critical_count = sum(
        1 for r in records if str(r.get("risk_level", "")).upper() in ("HIGH", "CRITICAL")
    )
    active_sessions_count = len(
        {
            f"{r.get('sid')},{r.get('serial')}"
            for r in records
            if str(r.get("sid", "-")) != "-" and str(r.get("serial", "-")) != "-"
        }
    )

    c1, c2, c3 = st.columns(3)
    c1.metric("Tổng log đã phân tích", total_logs)
    c2.metric("Cảnh báo HIGH / CRITICAL", high_critical_count)
    c3.metric("Phiên (SID, SERIAL#) ghi nhận", active_sessions_count)


@st.fragment(run_every="3s")
def _live_monitor_fragment() -> None:
    """
    Fragment tự động làm mới mỗi 3 giây bằng cơ chế tích hợp của Streamlit
    (`@st.fragment(run_every="3s")`), tuyệt đối không dùng `while True` + `time.sleep`.
    """
    try:
        _poll_and_analyze_and_score_logs()
    except Exception as exc:
        st.warning(f"Chưa thể đồng bộ audit log từ Oracle 11g ở chu kỳ này: {exc}")

    records = st.session_state.monitored_records
    _render_stats_cards(records)

    st.caption(
        f"Tự động quét mỗi 3 giây (khung gối đầu 10s, luật tần suất >= {FREQ_THRESHOLD} lượt/{FREQ_WINDOW_SECONDS}s) "
        f"| Lần cập nhật gần nhất: {datetime.now().strftime('%H:%M:%S')}"
    )

    if not records:
        st.info(
            "Chưa có bản ghi audit log nào trong phiên giám sát hiện tại. "
            "Hãy chuyển sang **Tab 2: Giả lập người dùng & tấn công** hoặc chạy SQL trong SQL Developer."
        )
    else:
        df_all = pd.DataFrame(records)
        display_cols = [
            "timestamp",
            "username",
            "log_key",
            "returncode",
            "query_frequency",
            "freq_rule_status",
            "risk_level",
            "obj_name",
            "sid",
            "serial",
            "sql_text",
            "reason",
        ]
        available_display_cols = [c for c in display_cols if c in df_all.columns]
        styled_df = df_all[available_display_cols].style.apply(_style_risk_row, axis=1)
        st.dataframe(styled_df, use_container_width=True, hide_index=True)

        export_cols = [
            c
            for c in [
                "log_key",
                "sessionid",
                "entryid",
                "timestamp",
                "username",
                "returncode",
                "query_frequency",
                "freq_rule_matched",
                "freq_rule_status",
                "risk_level",
                "obj_name",
                "sql_text",
                "reason",
            ]
            if c in df_all.columns
        ]
        csv_data = df_all[export_cols].to_csv(index=False).encode("utf-8-sig")
        st.download_button(
            label="Tải bảng kết quả ứng dụng (CSV) để đối chiếu Chương 3",
            data=csv_data,
            file_name=f"ket_qua_giam_sat_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
            mime="text/csv",
            key="download_monitored_csv",
        )

    st.divider()
    st.subheader("Xác nhận ngắt kết nối phiên vi phạm (Kill Session)")

    if st.session_state.last_kill_message:
        st.success(st.session_state.last_kill_message)

    killable_candidates = [
        r
        for r in records
        if str(r.get("sid", "-")).isdigit() and str(r.get("serial", "-")).isdigit()
    ]

    if not killable_candidates:
        st.caption(
            "Hiện chưa có phiên `(SID, SERIAL#)` đang mở tương ứng với log vừa ghi nhận. "
            "Bạn cũng có thể tra cứu trực tiếp theo tài khoản bên dưới."
        )
        lookup_user = st.selectbox(
            "Chọn tài khoản cần tra cứu phiên trên V_$SESSION",
            ["USER_CSKH", "USER_KETOAN", "USER_DEV"],
            key="lookup_user_select",
        )
        sessions = st.session_state.session_manager.find_sessions_by_username(lookup_user)
        if sessions:
            options = [
                f"{s['username']} | SID={s['sid']} | SERIAL#={s['serial']} | {s['status']} ({s['program']})"
                for s in sessions
            ]
            chosen = st.selectbox("Chọn phiên hoạt động", options, key="manual_session_select")
            parts = chosen.split("|")
            sid_val = int(parts[1].split("=")[1].strip())
            serial_val = int(parts[2].split("=")[1].strip())
            confirm_chk = st.checkbox(
                f"Tôi xác nhận ngắt phiên SID={sid_val}, SERIAL#={serial_val} bằng lệnh IMMEDIATE",
                key="manual_kill_confirm",
            )
            if st.button("Xác nhận ngắt kết nối (Kill Session)", type="primary", key="btn_manual_kill"):
                if not confirm_chk:
                    st.error("Vui lòng tích chọn ô xác nhận trước khi ngắt kết nối.")
                else:
                    res = st.session_state.session_manager.kill_session(
                        sid=sid_val, serial=serial_val, confirmed=True
                    )
                    st.session_state.last_kill_message = res["message"]
                    st.rerun()
        else:
            st.caption(f"Không có phiên `USER` nào của `{lookup_user}` đang mở trên `V_$SESSION`.")
    else:
        incident_options = [
            f"[{r['risk_level']}] {r['timestamp']} | {r['username']} | SID={r['sid']} | SERIAL#={r['serial']} | {r['sql_text'][:45]}"
            for r in killable_candidates[:20]
        ]
        selected_incident = st.selectbox(
            "Chọn bản ghi / phiên vi phạm cần xử lý",
            incident_options,
            key="incident_select",
        )
        chosen_rec = killable_candidates[incident_options.index(selected_incident)]
        sid_num = int(chosen_rec["sid"])
        serial_num = int(chosen_rec["serial"])

        st.write(f"**Lý do cảnh báo:** {chosen_rec['reason']}")
        confirmed_by_admin = st.checkbox(
            f"Xác nhận quản trị viên đồng ý ngắt kết nối phiên `SID={sid_num}, SERIAL#={serial_num}` "
            f"(`ALTER SYSTEM KILL SESSION '{sid_num}, {serial_num}' IMMEDIATE`)",
            key="confirm_kill_checkbox",
        )

        if st.button("Xác nhận ngắt kết nối (Kill Session)", type="primary", key="btn_confirm_kill"):
            if not confirmed_by_admin:
                st.error("Cần tích vào ô xác nhận trước khi thực thi Kill Session.")
            else:
                kill_res = st.session_state.session_manager.kill_session(
                    sid=sid_num,
                    serial=serial_num,
                    confirmed=True,
                )
                st.session_state.last_kill_message = kill_res["message"]
                st.rerun()


def _render_simulation_tab() -> None:
    """Render Tab 2 với 6 nút bấm gửi lệnh SQL thật qua 3 tài khoản nghiệp vụ."""
    st.subheader("Giả lập người dùng & kịch bản tấn công (Thực thi SQL thật trên Oracle 11g)")
    st.write(
        "Mỗi nút bên dưới sẽ kết nối trực tiếp bằng tài khoản nghiệp vụ tương ứng "
        "(`USER_CSKH`, `USER_KETOAN`, `USER_DEV`) ở Thick Mode để gửi lệnh SQL thật tới Oracle 11g."
    )

    scenarios = [
        (
            "1. Bình thường (USER_CSKH)",
            "USER_CSKH",
            ["SELECT CUSTOMER_ID, FULL_NAME, PHONE FROM CUSTOMERS WHERE CUSTOMER_ID = 1"],
            0.0,
            False,
        ),
        (
            "2. Bình thường (USER_KETOAN)",
            "USER_KETOAN",
            ["SELECT TX_ID, ACCOUNT_ID, AMOUNT FROM TRANSACTIONS WHERE ACCOUNT_ID = 1"],
            0.0,
            False,
        ),
        (
            "3. Truy cập EMPLOYEES (USER_CSKH)",
            "USER_CSKH",
            ["SELECT EMP_ID, FULL_NAME, SALARY FROM EMPLOYEES"],
            0.0,
            False,
        ),
        (
            "4. Quét dồn dập (USER_CSKH)",
            "USER_CSKH",
            [f"SELECT CUSTOMER_ID, FULL_NAME FROM CUSTOMERS WHERE CUSTOMER_ID = {i}" for i in range(1, 13)],
            0.15,
            False,
        ),
        (
            "5. DELETE thiếu WHERE (USER_DEV)",
            "USER_DEV",
            ["DELETE FROM TRANSACTIONS"],
            0.0,
            False,
        ),
        (
            "6. DROP / TRUNCATE TEST_DDL (USER_DEV)",
            "USER_DEV",
            ["TRUNCATE TABLE TEST_DDL", "DROP TABLE TEST_DDL"],
            0.0,
            True,
        ),
    ]

    col_left, col_right = st.columns(2)
    for idx, (btn_label, target_user, sql_list, delay_s, ensure_ddl) in enumerate(scenarios):
        container = col_left if idx % 2 == 0 else col_right
        with container:
            if st.button(btn_label, use_container_width=True, key=f"sim_btn_{idx}"):
                with st.spinner(f"Đang thực thi kịch bản '{btn_label}'..."):
                    exec_logs = _execute_real_sql_as_user(
                        username=target_user,
                        sql_statements=sql_list,
                        pause_seconds=delay_s,
                        ensure_ddl_target=ensure_ddl,
                    )
                    st.session_state.sim_history = exec_logs + st.session_state.sim_history
                    st.session_state.sim_history = st.session_state.sim_history[:100]

    st.divider()
    st.subheader("Nhật ký thực thi kịch bản giả lập gần đây")
    if st.session_state.sim_history:
        st.dataframe(
            pd.DataFrame(st.session_state.sim_history),
            use_container_width=True,
            hide_index=True,
        )
    else:
        st.caption("Chưa có kịch bản giả lập nào được bấm trong phiên này.")


def main() -> None:
    """Hàm chính dựng giao diện 2 Tab của ứng dụng giám sát."""
    _init_state()

    st.title("🛡️ Hệ thống Phát hiện Lạm quyền Nội bộ trên Oracle Database 11g")
    st.caption(
        "Giám sát Traditional Auditing (`DBA_AUDIT_TRAIL`), phân tích 9 đặc trưng SQL "
        "bằng `sqlparse` + `RandomForestClassifier` + Bộ luật tĩnh, và quản lý phiên `V_$SESSION`."
    )

    tab_monitor, tab_sim = st.tabs(
        ["📊 Tab 1: Giám sát", "🧪 Tab 2: Giả lập người dùng & tấn công"]
    )

    with tab_monitor:
        _live_monitor_fragment()

    with tab_sim:
        _render_simulation_tab()


if __name__ == "__main__":
    main()
