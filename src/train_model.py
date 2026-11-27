"""
File: src/train_model.py
Mục đích: Đọc `data/dataset.csv`, gọi `src/sql_parser.py` để trích xuất đúng 9
          đặc trưng số, chia tập train/test tỷ lệ 80/20 theo nhóm kịch bản/mẫu
          SQL (`GroupShuffleSplit`) nhằm tránh rò rỉ dữ liệu, huấn luyện
          `RandomForestClassifier`, lưu mô hình vào `data/model.pkl`, và xuất 2
          biểu đồ đánh giá vào thư mục `reports/`:
          - `reports/confusion_matrix.png`
          - `reports/metrics.png`

Cách chạy từ thư mục gốc dự án:
    python -m src.train_model
"""

import os
import re
import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit

from src.sql_parser import FEATURE_COLUMNS, parse_dataframe


DATASET_PATH = os.path.join("data", "dataset.csv")
MODEL_PATH = os.path.join("data", "model.pkl")
REPORTS_DIR = "reports"
CONFUSION_MATRIX_PATH = os.path.join(REPORTS_DIR, "confusion_matrix.png")
METRICS_CHART_PATH = os.path.join(REPORTS_DIR, "metrics.png")


def build_sql_scenario_group(row: pd.Series) -> str:
    """
    Tạo nhãn nhóm kịch bản/mẫu SQL chuẩn hóa (chuẩn hóa số và chuỗi literal)
    để chia train/test theo nhóm, tránh các biến thể cùng một mẫu SQL rơi
    đồng thời vào cả train và test gây rò rỉ dữ liệu.
    """
    sql_norm = str(row.get("sql_text", "")).upper()
    # Chuẩn hóa chuỗi trong nháy đơn và các số literal thành placeholder
    sql_norm = re.sub(r"'[^']*'", "'<STR>'", sql_norm)
    sql_norm = re.sub(r"\b\d+(?:\.\d+)?\b", "<NUM>", sql_norm)
    sql_norm = re.sub(r"\s+", " ", sql_norm).strip()

    role_norm = str(row.get("role", "")).strip().upper()
    obj_norm = str(row.get("obj_name", "")).strip().upper()
    return f"{role_norm}|{obj_norm}|{sql_norm}"


def plot_confusion_matrix(cm: np.ndarray, output_path: str) -> None:
    """Vẽ và lưu biểu đồ Confusion Matrix ra file PNG."""
    plt.figure(figsize=(6.5, 5.5), dpi=150)
    sns.heatmap(
        cm,
        annot=True,
        fmt="d",
        cmap="Blues",
        cbar=True,
        xticklabels=["Bình thường (0)", "Bất thường (1)"],
        yticklabels=["Bình thường (0)", "Bất thường (1)"],
    )
    plt.title("Ma trận nhầm lẫn (Confusion Matrix) - Random Forest")
    plt.xlabel("Nhãn dự đoán (Predicted)")
    plt.ylabel("Nhãn thực tế (Actual)")
    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def plot_metrics_bar(metrics: dict[str, float], output_path: str) -> None:
    """Vẽ và lưu biểu đồ các chỉ số đánh giá mô hình ra file PNG."""
    labels = ["Accuracy", "Precision", "Recall (Lớp 1)", "F1-Score"]
    values = [
        metrics["accuracy"],
        metrics["precision"],
        metrics["recall_class_1"],
        metrics["f1_score"],
    ]
    colors = ["#2563EB", "#0D9488", "#D97706", "#7C3AED"]

    plt.figure(figsize=(7.5, 5.0), dpi=150)
    bars = plt.bar(labels, values, color=colors, width=0.52)
    plt.ylim(0.0, 1.12)
    plt.ylabel("Giá trị (0.0 - 1.0)")
    plt.title("Các chỉ số đánh giá mô hình Random Forest (Tập Test)")
    plt.grid(axis="y", linestyle="--", alpha=0.4)

    for bar, val in zip(bars, values):
        plt.text(
            bar.get_x() + bar.get_width() / 2.0,
            val + 0.025,
            f"{val:.4f}",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="bold",
        )

    plt.tight_layout()
    plt.savefig(output_path, dpi=150)
    plt.close()


def train_and_evaluate(
    dataset_path: str = DATASET_PATH,
    model_path: str = MODEL_PATH,
    reports_dir: str = REPORTS_DIR,
) -> dict[str, float]:
    """Đọc dữ liệu, trích xuất đặc trưng, chia theo nhóm 80/20, huấn luyện và lưu kết quả."""
    if not os.path.exists(dataset_path):
        raise FileNotFoundError(
            f"Không tìm thấy '{dataset_path}'. Hãy chạy `python -m src.generate_data` trước."
        )

    df = pd.read_csv(dataset_path, encoding="utf-8")
    required_cols = {"timestamp", "username", "role", "sql_text", "obj_name", "label"}
    missing_cols = required_cols - set(df.columns)
    if missing_cols:
        raise ValueError(f"File '{dataset_path}' thiếu các cột: {sorted(missing_cols)}")

    # Trích xuất đúng 9 đặc trưng số thông qua src/sql_parser.py
    X_all = parse_dataframe(df, window_seconds=60)[FEATURE_COLUMNS]
    y_all = df["label"].astype(int).to_numpy()
    groups = df.apply(build_sql_scenario_group, axis=1).to_numpy()

    # Chia train/test 80/20 theo nhóm kịch bản/mẫu SQL để tránh rò rỉ dữ liệu
    splitter = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(splitter.split(X_all, y_all, groups=groups))

    X_train, y_train = X_all.iloc[train_idx], y_all[train_idx]
    X_test, y_test = X_all.iloc[test_idx], y_all[test_idx]

    clf = RandomForestClassifier(
        n_estimators=200,
        max_depth=16,
        min_samples_split=4,
        min_samples_leaf=2,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

    metrics = {
        "accuracy": float(accuracy_score(y_test, y_pred)),
        "precision": float(precision_score(y_test, y_pred, pos_label=1, zero_division=0)),
        "recall_class_1": float(recall_score(y_test, y_pred, pos_label=1, zero_division=0)),
        "f1_score": float(f1_score(y_test, y_pred, pos_label=1, zero_division=0)),
    }

    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    artifact = {
        "model": clf,
        "feature_columns": FEATURE_COLUMNS,
        "metrics": metrics,
        "confusion_matrix": cm.tolist(),
    }
    joblib.dump(artifact, model_path)

    cm_file = os.path.join(reports_dir, "confusion_matrix.png")
    metrics_file = os.path.join(reports_dir, "metrics.png")
    plot_confusion_matrix(cm, cm_file)
    plot_metrics_bar(metrics, metrics_file)

    print("=== KẾT QUẢ HUẤN LUYỆN RANDOM FOREST (CHIA NHÓM 80/20) ===")
    print(f"Tổng mẫu: {len(df)} | Train: {len(X_train)} | Test: {len(X_test)}")
    print(f"Số nhóm kịch bản/mẫu SQL: {len(np.unique(groups))}")
    print(f"Accuracy       : {metrics['accuracy']:.4f}")
    print(f"Precision      : {metrics['precision']:.4f}")
    print(f"Recall (lớp 1) : {metrics['recall_class_1']:.4f}")
    print(f"F1-Score       : {metrics['f1_score']:.4f}")
    print("Confusion Matrix [rows=actual 0,1 | cols=pred 0,1]:")
    print(cm)
    print(f"[OK] Đã lưu mô hình tại: {model_path}")
    print(f"[OK] Đã xuất biểu đồ tại: {cm_file} và {metrics_file}")

    return metrics


def main() -> None:
    """Điểm vào chạy huấn luyện mô hình."""
    train_and_evaluate()


if __name__ == "__main__":
    main()