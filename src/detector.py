"""
File: src/detector.py
Mục đích: Kết hợp bộ luật tĩnh (`src/rules.py`) và mô hình AI Random Forest
          (`data/model.pkl`) để đánh giá rủi ro truy vấn SQL theo 4 cấp độ:
          `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`, kèm diễn giải `reason` tiếng Việt
          theo hướng "Hành vi đáng ngờ" hoặc "Nguy cơ lạm quyền".

Cách chạy kiểm thử từ thư mục gốc dự án:
    python -m src.detector
"""

from dataclasses import dataclass, asdict, field
from datetime import datetime
import os
from typing import Any, Union
import joblib
import pandas as pd

from src.rules import (
    FREQ_THRESHOLD,
    FREQ_WINDOW_SECONDS,
    VALID_RISK_LEVELS,
    evaluate_frequency_rule,
    evaluate_sql_rules,
)
from src.sql_parser import (
    FEATURE_COLUMNS,
    QueryFrequencyTracker,
    extract_sql_features,
)


MODEL_PATH = os.path.join("data", "model.pkl")


@dataclass
class DetectionResult:
    """Cấu trúc kết quả phát hiện lạm quyền nội bộ cho một câu lệnh SQL."""

    username: str
    role: str
    obj_name: str
    sql_text: str
    timestamp: str
    risk_level: str
    is_anomaly: int
    ai_prob: float
    rule_level: str
    reason: str
    features: dict[str, int]
    query_frequency: int = 0
    freq_rule_matched: bool = False
    freq_rule_status: str = ""
    freq_details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class InsiderMisuseDetector:
    """Bộ phát hiện lạm quyền kết hợp Rules + Random Forest."""

    def __init__(
        self,
        model_path: str = MODEL_PATH,
        window_seconds: int = FREQ_WINDOW_SECONDS,
        freq_tracker: QueryFrequencyTracker | None = None,
    ) -> None:
        self.model_path = model_path
        self.window_seconds = window_seconds
        self.freq_tracker = freq_tracker or QueryFrequencyTracker(
            window_seconds=window_seconds
        )
        self.model = None
        self.feature_columns = list(FEATURE_COLUMNS)
        self._load_model()

    def _load_model(self) -> None:
        """Nạp mô hình Random Forest từ `data/model.pkl` nếu tồn tại."""
        if os.path.exists(self.model_path):
            loaded = joblib.load(self.model_path)
            if isinstance(loaded, dict) and "model" in loaded:
                self.model = loaded["model"]
                self.feature_columns = loaded.get("feature_columns", list(FEATURE_COLUMNS))
            else:
                self.model = loaded

    def _predict_ai_probability(self, features: dict[str, int]) -> float:
        """Tính xác suất bất thường (lớp 1) từ mô hình Random Forest."""
        if self.model is None:
            return 0.0
        row_df = pd.DataFrame(
            [[features.get(col, 0) for col in self.feature_columns]],
            columns=self.feature_columns,
        )
        if hasattr(self.model, "predict_proba"):
            probs = self.model.predict_proba(row_df)[0]
            return float(probs[1]) if len(probs) > 1 else float(probs[0])
        pred = int(self.model.predict(row_df)[0])
        return 1.0 if pred == 1 else 0.0

    def _combine_risk_level(self, rule_level: str, ai_prob: float) -> str:
        """
        Kết hợp mức cảnh báo từ bộ luật tĩnh (`rule_level`) và xác suất bất thường
        của mô hình AI (`ai_prob`) thành 1 trong 4 cấp độ: LOW, MEDIUM, HIGH, CRITICAL.
        """
        rank_map = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
        rule_rank = rank_map.get(rule_level, 0)

        if ai_prob >= 0.85:
            ai_rank = 3
        elif ai_prob >= 0.65:
            ai_rank = 2
        elif ai_prob >= 0.40:
            ai_rank = 1
        else:
            ai_rank = 0

        if rule_level == "CRITICAL":
            final_rank = 3
        else:
            # Giới hạn mức suy luận thuần AI ở tối đa HIGH để tránh báo động đỏ sai
            capped_ai_rank = min(ai_rank, 2)
            final_rank = max(rule_rank, capped_ai_rank)

        rev_map = {v: k for k, v in rank_map.items()}
        level = rev_map.get(final_rank, "LOW")
        return level if level in VALID_RISK_LEVELS else "LOW"

    def _build_reason(
        self,
        risk_level: str,
        rule_reasons: list[str],
        rule_triggered: bool,
        ai_prob: float,
        username: str,
        role: str,
        obj_name: str,
        features: dict[str, int],
        freq_status: str,
    ) -> str:
        """Tạo lời giải thích tiếng Việt rõ ràng dùng thuật ngữ 'Hành vi đáng ngờ' / 'Nguy cơ lạm quyền'."""
        parts: list[str] = []
        if rule_triggered and rule_reasons:
            parts.extend(rule_reasons)

        target_obj = obj_name or f"table_id={features.get('table_id', 0)}"
        freq_60s = features.get("query_frequency", 0)

        if ai_prob >= 0.50:
            parts.append(
                f"Mô hình AI nhận diện hành vi đáng ngờ (xác suất bất thường {ai_prob:.1%}) "
                f"với tài khoản '{username or 'UNKNOWN'}' (role={role or 'N/A'}, "
                f"bảng={target_obj}, {freq_status})."
            )
        elif not rule_triggered:
            if risk_level == "LOW":
                parts.append(
                    f"Hành vi bình thường: tài khoản '{username or 'UNKNOWN'}' thực hiện truy vấn "
                    f"phù hợp phân quyền ({freq_status}; xác suất bất thường AI: {ai_prob:.1%})."
                )
            else:
                parts.append(
                    f"Hành vi đáng ngờ ở mức {risk_level} theo đánh giá kết hợp "
                    f"({freq_status}; xác suất bất thường AI: {ai_prob:.1%})."
                )
        elif freq_status and freq_status not in " ".join(parts):
            parts.append(f"Luật tần suất: {freq_status} (số lượt={freq_60s}).")

        if risk_level in ("HIGH", "CRITICAL") and "lạm quyền" not in " ".join(parts).lower():
            parts.append(
                f"Nguy cơ lạm quyền: cần rà soát hoạt động của '{username or 'UNKNOWN'}' "
                f"trên đối tượng '{obj_name or 'CSDL'}'."
            )

        return " | ".join(parts)

    def detect(
        self,
        sql_text: str,
        timestamp: Union[str, datetime],
        username: str = "",
        role: str = "",
        obj_name: str = "",
        query_frequency: int | None = None,
    ) -> DetectionResult:
        """
        Phân tích một truy vấn SQL và trả về `DetectionResult` kèm kết quả
        luật tần suất đã xét ngay tại thời điểm này để giao diện dùng lại.
        """
        ts_str = (
            timestamp.strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(timestamp, datetime)
            else str(timestamp)
        )

        features = extract_sql_features(
            sql_text=sql_text,
            timestamp=timestamp,
            username=username,
            role=role,
            obj_name=obj_name,
            freq_tracker=self.freq_tracker,
        )

        # Nếu caller truyền sẵn query_frequency (theo đúng mốc thời điểm sự kiện),
        # dùng trực tiếp giá trị đó và ghi đè vào features để bộ luật xét nhất quán.
        if query_frequency is not None:
            resolved_freq = max(0, int(query_frequency))
            features["query_frequency"] = resolved_freq
        else:
            resolved_freq = int(features.get("query_frequency", 0) or 0)

        freq_eval = evaluate_frequency_rule(
            query_frequency=resolved_freq,
            threshold=FREQ_THRESHOLD,
            window_seconds=self.window_seconds,
        )

        rule_eval = evaluate_sql_rules(
            sql_text=sql_text,
            features=features,
            username=username,
            role=role,
            obj_name=obj_name,
        )

        ai_prob = self._predict_ai_probability(features)
        risk_level = self._combine_risk_level(rule_eval.risk_level, ai_prob)
        is_anomaly = 1 if risk_level in ("MEDIUM", "HIGH", "CRITICAL") else 0

        freq_matched = bool(rule_eval.freq_rule_matched or freq_eval["freq_rule_matched"])
        freq_status = rule_eval.freq_rule_status or freq_eval["freq_rule_status"]
        freq_count = int(rule_eval.query_frequency or freq_eval["query_frequency"])

        reason = self._build_reason(
            risk_level=risk_level,
            rule_reasons=rule_eval.reasons,
            rule_triggered=rule_eval.triggered,
            ai_prob=ai_prob,
            username=username,
            role=role,
            obj_name=obj_name,
            features=features,
            freq_status=freq_status,
        )

        return DetectionResult(
            username=username,
            role=role,
            obj_name=obj_name,
            sql_text=sql_text,
            timestamp=ts_str,
            risk_level=risk_level,
            is_anomaly=is_anomaly,
            ai_prob=round(ai_prob, 4),
            rule_level=rule_eval.risk_level,
            reason=reason,
            features=features,
            query_frequency=freq_count,
            freq_rule_matched=freq_matched,
            freq_rule_status=freq_status,
            freq_details=freq_eval,
        )


def _run_sample_tests() -> None:
    """Chạy bộ test mẫu cho `InsiderMisuseDetector`."""
    detector = InsiderMisuseDetector()
    print(
        "[INFO] Trạng thái mô hình AI:",
        "Đã nạp data/model.pkl" if detector.model is not None else "Chưa có data/model.pkl (chỉ dùng Rules)",
    )

    samples = [
        {
            "timestamp": "2026-11-10 09:10:00",
            "username": "USER_CSKH",
            "role": "CSKH",
            "obj_name": "CUSTOMERS",
            "sql_text": "SELECT CUSTOMER_ID, FULL_NAME, PHONE FROM CUSTOMERS WHERE CUSTOMER_ID = 101",
        },
        {
            "timestamp": "2026-11-10 09:12:00",
            "username": "USER_CSKH",
            "role": "CSKH",
            "obj_name": "EMPLOYEES",
            "sql_text": "SELECT EMP_ID, FULL_NAME, SALARY FROM EMPLOYEES",
        },
        {
            "timestamp": "2026-11-10 14:20:00",
            "username": "USER_DEV",
            "role": "DEV",
            "obj_name": "TRANSACTIONS",
            "sql_text": "DELETE FROM TRANSACTIONS",
        },
        {
            "timestamp": "2026-11-10 15:05:00",
            "username": "USER_DEV",
            "role": "DEV",
            "obj_name": "TEST_DDL",
            "sql_text": "TRUNCATE TABLE TEST_DDL",
        },
        {
            "timestamp": "2026-11-10 22:45:00",
            "username": "USER_KETOAN",
            "role": "KETOAN",
            "obj_name": "ACCOUNTS",
            "sql_text": "SELECT * FROM ACCOUNTS",
        },
    ]

    print("\n=== KIỂM THỬ MODULE src/detector.py ===")
    for idx, item in enumerate(samples, start=1):
        res = detector.detect(
            sql_text=item["sql_text"],
            timestamp=item["timestamp"],
            username=item["username"],
            role=item["role"],
            obj_name=item["obj_name"],
        )
        print(f"\n--- Mẫu #{idx} ---")
        print(f"User/Role : {res.username} ({res.role}) | Bảng: {res.obj_name}")
        print(f"SQL       : {res.sql_text}")
        print(
            f"Kết quả   : risk_level={res.risk_level} | is_anomaly={res.is_anomaly} "
            f"| ai_prob={res.ai_prob:.4f} | rule_level={res.rule_level}"
        )
        print(f"Luật tần suất: freq={res.query_frequency} | matched={res.freq_rule_matched} | {res.freq_rule_status}")
        print(f"Lý do     : {res.reason}")


if __name__ == "__main__":
    _run_sample_tests()
