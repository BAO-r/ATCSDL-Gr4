# Phát hiện Lạm quyền Nội bộ trên Oracle Database 11g

Hệ thống giám sát và phát hiện hành vi lạm quyền nội bộ (Insider Misuse Detection) trên **Oracle Database 11g Express Edition (XE)** sử dụng **Python 3.10+**, **Thick Mode (`python-oracledb`)**, **`sqlparse`**, **`scikit-learn` (`RandomForestClassifier`)**, bộ luật tĩnh (`Rules`), và giao diện **Streamlit**.

---

## 1. Kiến trúc & Công nghệ sử dụng

* **Ngôn ngữ & Giao diện:** Python 3.10+, Streamlit (`@st.fragment(run_every="3s")`).
* **Cơ sở dữ liệu:** Oracle Database 11g XE kết nối **Thick Mode** qua `oracledb.init_oracle_client(lib_dir=...)` lấy từ `.env`; thao tác/kiểm tra trực quan qua **Oracle SQL Developer**.
* **Thư viện chính:** `oracledb`, `sqlparse`, `pandas`, `scikit-learn`, `streamlit`, `faker`, `matplotlib`, `seaborn`, `joblib`, `python-dotenv`.
* **Cơ chế Audit & Phiên:** Traditional Auditing (`AUDIT_TRAIL = db, extended`) đọc log từ `DBA_AUDIT_TRAIL` (khung gối đầu 10 giây, chống trùng lặp `SESSIONID + ENTRYID` bằng `set` trong RAM + `data/processed_logs.json`), truy vấn `V_$SESSION` và chỉ thực thi `ALTER SYSTEM KILL SESSION 'sid, serial#' IMMEDIATE` khi quản trị viên xác nhận trên Web.

---

## 2. Cấu trúc thư mục dự án

```text
nsider-misuse-oracle/
├── .env
├── README.md
├── data/
│   ├── dataset.csv
│   ├── model.pkl
│   └── processed_logs.json
├── reports/
│   ├── confusion_matrix.png
│   └── metrics.png
├── sql/
│   ├── schema.sql
│   ├── roles.sql
│   └── audit_setup.sql
└── src/
    ├── __init__.py
    ├── seed_db.py
    ├── generate_data.py
    ├── sql_parser.py
    ├── rules.py
    ├── train_model.py
    ├── detector.py
    ├── oracle_connector.py
    ├── session_manager.py
    └── app.py