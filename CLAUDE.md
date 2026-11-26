# QUY TẮC DỰ ÁN: PHÁT HIỆN LẠM QUYỀN NỘI BỘ TRÊN ORACLE 11G
## 1. Công nghệ & Môi trường bắt buộc (TUYỆT ĐỐI KHÔNG THÊM CÔNG NGHỆ KHÁC)- Ngôn ngữ: Python 3.10+- CSDL: Oracle Database 11g (bắt buộc gọi 
`oracledb.init_oracle_client(lib_dir=...)` lấy đường dẫn từ file `.env` để chạy 
Thick Mode).- Thư viện Python cho phép: `oracledb`, `sqlparse`, `pandas`, `scikit-learn`, 
`streamlit`, `faker`, `matplotlib`, `seaborn`, `joblib`, `python-dotenv`.- CẤM dùng: Docker, React, Node.js, Deep Learning, Isolation Forest, Kafka, Redis.
## 2. Cấu trúc CSDL Oracle 11g & Cơ chế Audit- 4 bảng nghiệp vụ chính: `CUSTOMERS`, `ACCOUNTS`, `TRANSACTIONS`, `EMPLOYEES` 
(bảng `EMPLOYEES` chứa cột `SALARY` là dữ liệu nhạy cảm).- 1 bảng nháp kiểm thử DDL: `TEST_DDL` (thuộc sở hữu của `USER_DEV` để chạy thử 
lệnh `DROP`/`TRUNCATE` mà không làm hỏng 4 bảng chính).- 3 tài khoản người dùng (User/Account) phân quyền GRANT thực tế trên Oracle: 
`USER_CSKH`, `USER_KETOAN`, `USER_DEV`.- 1 tài khoản giám sát riêng cho ứng dụng Python: `SEC_MONITOR` (chỉ có quyền đọc 
`DBA_AUDIT_TRAIL`, `V_$SESSION` và thực thi `ALTER SYSTEM` để Kill Session; không 
dùng `SYSTEM` trong code ứng dụng).- Cơ chế Audit 11g: Dùng Traditional Auditing (`AUDIT_TRAIL = db, extended`), giám 
sát `SELECT, INSERT, UPDATE, DELETE` trên 4 bảng chính và `AUDIT TABLE` cho 
`USER_DEV`. Đọc log từ `DBA_AUDIT_TRAIL`.
## 3. Quy ước dữ liệu, Mô hình AI & Giao diện Web- File huấn luyện `data/dataset.csv` gồm đúng 6 cột: `timestamp, username, role, 
sql_text, obj_name, label` (`0` = bình thường, `1` = bất thường).- Module `src/sql_parser.py` biến câu lệnh SQL thành đúng 9 đặc trưng số: 
`cmd_type`, `table_id`, `has_where`, `is_select_all`, `hour`, `role_id`, 
`query_length`, `sensitive_access`, `query_frequency` (tính số truy vấn của cùng 
user trong cửa sổ 60 giây gần nhất, áp dụng thống nhất cho cả dữ liệu mô phỏng và 
Audit Log thực tế).- Huấn luyện Random Forest (`src/train_model.py`): Chia tập train/test tỷ lệ 80/20 
theo nhóm kịch bản/mẫu SQL để tránh rò rỉ dữ liệu; xuất đầy đủ chỉ số Accuracy, 
Precision, Recall (lớp 1), F1-Score và Confusion Matrix.- Chống trùng lặp log: Quét cửa sổ gối đầu 10 giây, lưu cặp `SESSIONID + ENTRYID` 
đã xử lý vào `data/processed_logs.json`.- Phân 4 cấp độ rủi ro: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`. Dùng thuật ngữ "Hành 
vi đáng ngờ" hoặc "Nguy cơ lạm quyền" trên cảnh báo.- Kill Session: KHÔNG tự động ngắt kết nối; truy vấn chính xác cặp `(SID, 
SERIAL#)` của phiên vi phạm và chỉ ngắt khi quản trị viên bấm nút xác nhận trên 
Web (`ALTER SYSTEM KILL SESSION 'sid, serial#' IMMEDIATE`).- Tự động làm mới Streamlit (`src/app.py`): Bắt buộc dùng 
`@st.fragment(run_every="3s")` cho bảng giám sát log (tuyệt đối không dùng vòng 
lặp `while True` kèm `time.sleep`).
## 4. Quy ước Import, Chạy lệnh & Phong cách xuất code- Thư mục `src/` có file `src/__init__.py`. Mọi lệnh import nội bộ phải viết theo 
dạng `from src.<ten_module> import ...` và chạy từ thư mục gốc bằng lệnh `python 
m src.<ten_module>`.- Viết code đơn giản, dễ hiểu cho sinh viên, comment giải thích chi tiết bằng 
tiếng Việt.- Luôn xuất ĐẦY ĐỦ 100% mã nguồn của từng file (tuyệt đối không viết tắt hay lược 
bớt code cũ), ghi rõ đường dẫn file ở đầu mỗi khối code, kèm lệnh chạy kiểm thử 
trong Terminal.