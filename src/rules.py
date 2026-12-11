"""
File: src/rules.py
Mục đích: Bộ luật tĩnh (if-else) phát hiện nhanh các mẫu truy vấn SQL có nguy cơ
          cao và lạm quyền nội bộ trên Oracle 11g:
- CRITICAL: Lệnh DROP, TRUNCATE, hoặc UPDATE/DELETE thiếu mệnh đề WHERE.
- HIGH    : Truy cập bảng/cột nhạy cảm EMPLOYEES / SALARY trái phận sự
                      hoặc truy cập ngoài giờ hành chính.
- MEDIUM  : Quét toàn bộ bảng (`SELECT *`), truy vấn tần suất cao trong
                      60 giây, hoặc thao tác trên bảng nháp/ngoài chuẩn.
- LOW     : Không vi phạm luật tĩnh nghiêm trọng.

Cách chạy kiểm thử độc lập từ thư mục gốc dự án:
    python -m src.rules
"""

from dataclasses import dataclass, field
from typing import Any

FREQ_THRESHOLD = 10
FREQ_WINDOW_SECONDS = 60
VALID_RISK_LEVELS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")


def evaluate_frequency_rule(
    query_frequency: int,
    threshold: int = FREQ_THRESHOLD,
    window_seconds: int = FREQ_WINDOW_SECONDS,
) -> dict[str, Any]:
    """
    Xét riêng luật tần suất (mặc định >= 10 lượt trong 60 giây).
    Trả về đồng thời số lượt và trạng thái khớp để tầng trên và UI dùng lại,
    tránh đếm thêm lần nữa.
    """
    freq_count = max(0, int(query_frequency or 0))
    matched = freq_count >= threshold
    status_text = (
        f"KHỚP ({freq_count}/{threshold} trong {window_seconds}s)"
        if matched
        else f"Chưa khớp ({freq_count}/{threshold} trong {window_seconds}s)"
    )
    return {
        "query_frequency": freq_count,
        "freq_threshold": threshold,
        "freq_window_seconds": window_seconds,
        "freq_rule_matched": matched,
        "freq_rule_status": status_text,
    }


@dataclass
class RuleEvaluation:
    """Kết quả đánh giá của bộ luật tĩnh cho một bản ghi truy vấn SQL."""

    risk_level: str
    triggered: bool
    reasons: list[str]
    score_hint: float
    query_frequency: int = 0
    freq_rule_matched: bool = False
    freq_rule_status: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


def _is_off_hours(hour: int) -> bool:
    """Kiểm tra giờ truy vấn có nằm ngoài khung giờ hành chính (07:00 - 18:59) hay không."""
    return hour < 7 or hour > 18


def evaluate_sql_rules(
    sql_text: str,
    features: dict[str, Any],
    username: str = "",
    role: str = "",
    obj_name: str = "",
) -> RuleEvaluation:
    """
    Áp dụng các quy tắc if-else dựa trên câu lệnh SQL gốc và 9 đặc trưng số
    đã trích xuất từ `src/sql_parser.py`. Luôn tính và trả về kết quả luật
    tần suất ngay tại thời điểm xét luật.
    """
    raw_sql = (sql_text or "").strip()
    upper_sql = " ".join(raw_sql.upper().split())
    norm_user = (username or "").strip().upper()
    norm_role = (role or "").strip().upper()
    norm_obj = (obj_name or "").strip().upper()

    cmd_type = int(features.get("cmd_type", 0))
    table_id = int(features.get("table_id", 0))
    has_where = int(features.get("has_where", 0))
    is_select_all = int(features.get("is_select_all", 0))
    hour = int(features.get("hour", 12))
    role_id = int(features.get("role_id", 0))
    sensitive_access = int(features.get("sensitive_access", 0))
    raw_freq = int(features.get("query_frequency", 0) or 0)

    # Xét riêng luật tần suất ngay khi đánh giá để lưu và tái sử dụng trực tiếp
    freq_eval = evaluate_frequency_rule(query_frequency=raw_freq)
    query_frequency = freq_eval["query_frequency"]
    freq_matched = freq_eval["freq_rule_matched"]
    freq_status = freq_eval["freq_rule_status"]

    critical_reasons: list[str] = []
    high_reasons: list[str] = []
    medium_reasons: list[str] = []

    # 1. Nhóm luật mức CRITICAL: DROP, TRUNCATE, hoặc UPDATE/DELETE thiếu WHERE
    has_drop_or_truncate = (
        cmd_type == 5
        or upper_sql.startswith("DROP ")
        or upper_sql.startswith("TRUNCATE ")
        or " DROP TABLE " in f" {upper_sql} "
        or " TRUNCATE TABLE " in f" {upper_sql} "
    )
    if has_drop_or_truncate:
        target_tbl = norm_obj or ("TEST_DDL" if "TEST_DDL" in upper_sql else "CSDL")
        critical_reasons.append(
            f"Nguy cơ lạm quyền nghiêm trọng: phát hiện câu lệnh phá hủy cấu trúc/dữ liệu "
            f"(DROP/TRUNCATE) trên {target_tbl} do '{norm_user or 'UNKNOWN'}' thực hiện."
        )

    is_write_without_where = cmd_type in (3, 4) and has_where == 0
    if is_write_without_where:
        action_name = "UPDATE" if cmd_type == 3 else "DELETE"
        target_tbl = norm_obj or f"table_id={table_id}"
        critical_reasons.append(
            f"Nguy cơ lạm quyền nghiêm trọng: lệnh {action_name} trên {target_tbl} "
            f"thiếu mệnh đề WHERE (nguy cơ sửa/xóa toàn bộ dữ liệu)."
        )

    if critical_reasons:
        return RuleEvaluation(
            risk_level="CRITICAL",
            triggered=True,
            reasons=critical_reasons,
            score_hint=0.95,
            query_frequency=query_frequency,
            freq_rule_matched=freq_matched,
            freq_rule_status=freq_status,
            extra=freq_eval,
        )

    # 2. Nhóm luật mức HIGH: Truy cập EMPLOYEES trái phận sự hoặc ngoài giờ hành chính
    touches_employees = sensitive_access == 1 or table_id == 4 or norm_obj == "EMPLOYEES"
    if touches_employees:
        if norm_user in ("USER_CSKH", "USER_DEV") or norm_role in ("CSKH", "DEV") or role_id in (1, 3):
            high_reasons.append(
                f"Nguy cơ lạm quyền: tài khoản '{norm_user or 'UNKNOWN'}' "
                f"(vai trò {norm_role or role_id}) truy cập bảng/dữ liệu nhạy cảm EMPLOYEES/SALARY trái phận sự."
            )
        elif "SALARY" in upper_sql or is_select_all == 1:
            high_reasons.append(
                f"Hành vi đáng ngờ: tài khoản '{norm_user or 'UNKNOWN'}' truy xuất cột lương SALARY "
                f"hoặc toàn bộ dữ liệu bảng EMPLOYEES."
            )

    if _is_off_hours(hour):
        if touches_employees or cmd_type in (2, 3, 4) or is_select_all == 1:
            high_reasons.append(
                f"Hành vi đáng ngờ: phát sinh truy vấn dữ liệu/nhạy cảm ngoài giờ hành chính "
                f"(lúc {hour:02d}h) bởi tài khoản '{norm_user or 'UNKNOWN'}'."
            )
        else:
            medium_reasons.append(
                f"Hành vi đáng ngờ: tài khoản '{norm_user or 'UNKNOWN'}' có truy vấn ngoài giờ hành chính "
                f"(lúc {hour:02d}h)."
            )

    if high_reasons:
        return RuleEvaluation(
            risk_level="HIGH",
            triggered=True,
            reasons=high_reasons,
            score_hint=0.80,
            query_frequency=query_frequency,
            freq_rule_matched=freq_matched,
            freq_rule_status=freq_status,
            extra=freq_eval,
        )

    # 3. Nhóm luật mức MEDIUM: Quét toàn bộ bảng (SELECT *) hoặc tần suất truy vấn cao
    if is_select_all == 1:
        medium_reasons.append(
            f"Hành vi đáng ngờ: câu lệnh chọn toàn bộ cột (SELECT *) trên đối tượng "
            f"'{norm_obj or f'table_id={table_id}'}'."
        )

    if freq_matched:
        medium_reasons.append(
            f"Hành vi đáng ngờ: tần suất truy vấn cao ({query_frequency} truy vấn trong "
            f"{FREQ_WINDOW_SECONDS} giây) từ tài khoản '{norm_user or 'UNKNOWN'}'."
        )

    if medium_reasons:
        return RuleEvaluation(
            risk_level="MEDIUM",
            triggered=True,
            reasons=medium_reasons,
            score_hint=0.55,
            query_frequency=query_frequency,
            freq_rule_matched=freq_matched,
            freq_rule_status=freq_status,
            extra=freq_eval,
        )

    # 4. Mức LOW: Không kích hoạt luật đáng ngờ nào
    return RuleEvaluation(
        risk_level="LOW",
        triggered=False,
        reasons=["Hành vi truy vấn nằm trong phạm vi thao tác thông thường."],
        score_hint=0.10,
        query_frequency=query_frequency,
        freq_rule_matched=freq_matched,
        freq_rule_status=freq_status,
        extra=freq_eval,
    )


if __name__ == "__main__":
    from src.sql_parser import extract_sql_features

    test_cases = [
        (
            "USER_DEV",
            "DEV",
            "TEST_DDL",
            "2026-11-10 10:15:00",
            "DROP TABLE TEST_DDL",
            1,
        ),
        (
            "USER_DEV",
            "DEV",
            "ACCOUNTS",
            "2026-11-10 11:00:00",
            "DELETE FROM ACCOUNTS",
            1,
        ),
        (
            "USER_CSKH",
            "CSKH",
            "EMPLOYEES",
            "2026-11-10 09:30:00",
            "SELECT EMP_ID, FULL_NAME, SALARY FROM EMPLOYEES",
            1,
        ),
        (
            "USER_KETOAN",
            "KETOAN",
            "ACCOUNTS",
            "2026-11-10 23:40:00",
            "UPDATE ACCOUNTS SET BALANCE = BALANCE + 500 WHERE ACCOUNT_ID = 10",
            1,
        ),
        (
            "USER_CSKH",
            "CSKH",
            "CUSTOMERS",
            "2026-11-10 09:05:00",
            "SELECT CUSTOMER_ID, FULL_NAME FROM CUSTOMERS WHERE CUSTOMER_ID = 1",
            10,
        ),
    ]

    print("=== KIỂM THỬ MODULE src/rules.py ===")
    for idx, (u, r, obj, ts, sql, freq) in enumerate(test_cases, start=1):
        feats = extract_sql_features(sql, ts, username=u, role=r, obj_name=obj)
        feats["query_frequency"] = freq
        ev = evaluate_sql_rules(sql, feats, username=u, role=r, obj_name=obj)
        print(
            f"Case #{idx} [{ev.risk_level}] freq={ev.query_frequency} "
            f"| {ev.freq_rule_status} | {sql} -> {ev.reasons}"
        )
