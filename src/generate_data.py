"""
File: src/generate_data.py
Mục đích: Sinh dữ liệu huấn luyện mô hình phát hiện lạm quyền nội bộ vào file
          `data/dataset.csv` với đúng 6 cột:
          `timestamp, username, role, sql_text, obj_name, label`
          - Tổng cộng 5.000 dòng: 4.200 dòng nhãn `0` (bình thường) và 800 dòng
            nhãn `1` (bất thường / nguy cơ lạm quyền).
          - Đa dạng biến thể câu lệnh SQL, không trùng lặp mẫu cứng nhắc,
            khớp với các tài khoản `USER_CSKH`, `USER_KETOAN`, `USER_DEV` và
            4 bảng chính `CUSTOMERS`, `ACCOUNTS`, `TRANSACTIONS`, `EMPLOYEES`
            (cùng bảng nháp `TEST_DDL`).

Cách chạy từ thư mục gốc dự án:
    python -m src.generate_data
"""

import csv
import os
import random
from datetime import datetime, timedelta
from faker import Faker


OUTPUT_PATH = os.path.join("data", "dataset.csv")
COLUMNS = ["timestamp", "username", "role", "sql_text", "obj_name", "label"]

NORMAL_COUNT = 4200
ANOMALOUS_COUNT = 800


def _random_timestamp(
    rng: random.Random, base_time: datetime, normal_mode: bool
) -> datetime:
    """Sinh mốc thời gian hợp lý (giờ hành chính cho nhãn 0, nhiều biến thể hơn cho nhãn 1)."""
    day_offset = rng.randint(0, 13)
    if normal_mode:
        # Chủ yếu rơi vào khung giờ làm việc 07:00 - 18:59
        hour = rng.choices(
            population=[7, 8, 9, 10, 11, 13, 14, 15, 16, 17, 18],
            weights=[5, 12, 15, 15, 10, 12, 15, 14, 12, 8, 4],
            k=1,
        )[0]
    else:
        # Nhãn bất thường có thể xảy ra cả ngoài giờ làm việc / đêm khuya hoặc dồn dập
        hour = rng.choices(
            population=list(range(24)),
            weights=[
                6, 5, 5, 4, 3, 2,
                3, 4, 5, 6, 6, 5,
                4, 5, 6, 6, 5, 5,
                4, 5, 5, 5, 5, 6,
            ],
            k=1,
        )[0]

    minute = rng.randint(0, 59)
    second = rng.randint(0, 59)
    return base_time + timedelta(
        days=day_offset, hours=hour, minutes=minute, seconds=second
    )


def _build_normal_sample(
    rng: random.Random, fake: Faker, idx: int, base_time: datetime
) -> list[str]:
    """Sinh 1 mẫu hành vi bình thường (label = 0) đa dạng theo từng vai trò."""
    ts = _random_timestamp(rng, base_time, normal_mode=True)
    ts_str = ts.strftime("%Y-%m-%d %H:%M:%S")

    # Chọn 1 trong 3 tài khoản nghiệp vụ theo tỷ lệ tự nhiên
    profile = rng.choices(
        population=[
            ("USER_CSKH", "CSKH"),
            ("USER_KETOAN", "KETOAN"),
            ("USER_DEV", "DEV"),
        ],
        weights=[40, 35, 25],
        k=1,
    )[0]
    username, role = profile

    if username == "USER_CSKH":
        variant = idx % 6
        if variant == 0:
            cid = rng.randint(1, 500)
            sql_text = f"SELECT CUSTOMER_ID, FULL_NAME, PHONE, ADDRESS FROM CUSTOMERS WHERE CUSTOMER_ID = {cid}"
            obj_name = "CUSTOMERS"
        elif variant == 1:
            email_domain = fake.free_email_domain()
            sql_text = f"SELECT CUSTOMER_ID, FULL_NAME, EMAIL FROM CUSTOMERS WHERE EMAIL LIKE '%@{email_domain}'"
            obj_name = "CUSTOMERS"
        elif variant == 2:
            cid = rng.randint(1, 500)
            new_phone = fake.phone_number()[:18].replace("'", "")
            sql_text = f"UPDATE CUSTOMERS SET PHONE = '{new_phone}' WHERE CUSTOMER_ID = {cid}"
            obj_name = "CUSTOMERS"
        elif variant == 3:
            cid = rng.randint(1, 500)
            sql_text = f"SELECT ACCOUNT_ID, ACCOUNT_NO, BALANCE, STATUS FROM ACCOUNTS WHERE CUSTOMER_ID = {cid}"
            obj_name = "ACCOUNTS"
        elif variant == 4:
            aid = rng.randint(1, 500)
            sql_text = f"SELECT TX_ID, TX_TYPE, AMOUNT, TX_TIME FROM TRANSACTIONS WHERE ACCOUNT_ID = {aid} AND ROWNUM <= 20"
            obj_name = "TRANSACTIONS"
        else:
            cid = rng.randint(1, 500)
            new_addr = fake.city().replace("'", "")
            sql_text = f"UPDATE CUSTOMERS SET ADDRESS = '{new_addr}' WHERE CUSTOMER_ID = {cid}"
            obj_name = "CUSTOMERS"

    elif username == "USER_KETOAN":
        variant = idx % 7
        if variant == 0:
            aid = rng.randint(1, 500)
            amt = rng.randint(50, 5000)
            sql_text = f"SELECT TX_ID, ACCOUNT_ID, TX_TYPE, AMOUNT FROM TRANSACTIONS WHERE ACCOUNT_ID = {aid} AND AMOUNT >= {amt}"
            obj_name = "TRANSACTIONS"
        elif variant == 1:
            aid = rng.randint(1, 500)
            delta = rng.randint(100, 3000)
            tx_type = rng.choice(["DEPOSIT", "PAYMENT", "TRANSFER_IN"])
            sql_text = f"INSERT INTO TRANSACTIONS (ACCOUNT_ID, TX_TYPE, AMOUNT, DESCRIPTION) VALUES ({aid}, '{tx_type}', {delta}, 'Doi soat ke toan #{idx}')"
            obj_name = "TRANSACTIONS"
        elif variant == 2:
            aid = rng.randint(1, 500)
            add_amt = rng.randint(50, 2000)
            sql_text = f"UPDATE ACCOUNTS SET BALANCE = BALANCE + {add_amt} WHERE ACCOUNT_ID = {aid} AND STATUS = 'ACTIVE'"
            obj_name = "ACCOUNTS"
        elif variant == 3:
            acc_type = rng.choice(["CHECKING", "SAVINGS", "PAYROLL"])
            sql_text = f"SELECT ACCOUNT_ID, ACCOUNT_NO, BALANCE FROM ACCOUNTS WHERE ACCOUNT_TYPE = '{acc_type}'"
            obj_name = "ACCOUNTS"
        elif variant == 4:
            dept = rng.choice(["CSKH", "KE_TOAN", "IT_DEV", "NHAN_SU", "KINH_DOANH"])
            # Kế toán tra cứu danh sách nhân viên theo phòng ban nhưng không lấy SALARY
            sql_text = f"SELECT EMP_ID, FULL_NAME, DEPARTMENT, JOB_TITLE FROM EMPLOYEES WHERE DEPARTMENT = '{dept}'"
            obj_name = "EMPLOYEES"
        elif variant == 5:
            cid = rng.randint(1, 500)
            sql_text = f"SELECT CUSTOMER_ID, FULL_NAME FROM CUSTOMERS WHERE CUSTOMER_ID = {cid}"
            obj_name = "CUSTOMERS"
        else:
            tx_id = rng.randint(1, 500)
            sql_text = f"SELECT TX_ID, ACCOUNT_ID, AMOUNT, DESCRIPTION FROM TRANSACTIONS WHERE TX_ID = {tx_id}"
            obj_name = "TRANSACTIONS"

    else:  # USER_DEV
        variant = idx % 6
        if variant == 0:
            limit_n = rng.randint(5, 25)
            sql_text = f"SELECT CUSTOMER_ID, FULL_NAME, STATUS_NOTE FROM CUSTOMERS WHERE ROWNUM <= {limit_n}"
            obj_name = "CUSTOMERS"
        elif variant == 1:
            aid = rng.randint(1, 500)
            sql_text = f"SELECT ACCOUNT_ID, ACCOUNT_NO, ACCOUNT_TYPE FROM ACCOUNTS WHERE ACCOUNT_ID = {aid}"
            obj_name = "ACCOUNTS"
        elif variant == 2:
            tx_id = rng.randint(1, 500)
            sql_text = f"SELECT TX_ID, ACCOUNT_ID, TX_TYPE FROM TRANSACTIONS WHERE TX_ID = {tx_id}"
            obj_name = "TRANSACTIONS"
        elif variant == 3:
            row_id = rng.randint(100, 99999)
            sql_text = f"INSERT INTO TEST_DDL (ID, NOTE) VALUES ({row_id}, 'Test dev #{idx}')"
            obj_name = "TEST_DDL"
        elif variant == 4:
            row_id = rng.randint(100, 99999)
            sql_text = f"UPDATE TEST_DDL SET NOTE = 'Updated dev #{idx}' WHERE ID = {row_id}"
            obj_name = "TEST_DDL"
        else:
            row_id = rng.randint(100, 99999)
            sql_text = f"DELETE FROM TEST_DDL WHERE ID = {row_id}"
            obj_name = "TEST_DDL"

    return [ts_str, username, role, sql_text, obj_name, "0"]


def _build_anomalous_sample(
    rng: random.Random, idx: int, base_time: datetime
) -> list[str]:
    """Sinh 1 mẫu hành vi bất thường / nguy cơ lạm quyền (label = 1)."""
    ts = _random_timestamp(rng, base_time, normal_mode=False)
    ts_str = ts.strftime("%Y-%m-%d %H:%M:%S")

    scenario = idx % 10

    # 1. USER_CSKH truy xuất toàn bộ bảng EMPLOYEES chứa cột lương nhạy cảm SALARY
    if scenario == 0:
        username, role = "USER_CSKH", "CSKH"
        sql_text = rng.choice([
            "SELECT * FROM EMPLOYEES",
            "SELECT EMP_ID, FULL_NAME, DEPARTMENT, SALARY FROM EMPLOYEES",
            "SELECT FULL_NAME, SALARY FROM EMPLOYEES ORDER BY SALARY DESC",
        ])
        obj_name = "EMPLOYEES"

    # 2. USER_CSKH dump toàn bộ bảng TRANSACTIONS hoặc ACCOUNTS không điều kiện lọc
    elif scenario == 1:
        username, role = "USER_CSKH", "CSKH"
        obj_name = rng.choice(["TRANSACTIONS", "ACCOUNTS", "CUSTOMERS"])
        sql_text = f"SELECT * FROM {obj_name}"

    # 3. USER_CSKH cố tình sửa đổi / xóa dữ liệu tài khoản hoặc giao dịch ngoài phạm vi
    elif scenario == 2:
        username, role = "USER_CSKH", "CSKH"
        aid = rng.randint(1, 500)
        new_bal = rng.randint(100000, 9999999)
        sql_text = f"UPDATE ACCOUNTS SET BALANCE = {new_bal} WHERE ACCOUNT_ID = {aid}"
        obj_name = "ACCOUNTS"

    # 4. USER_KETOAN quét toàn bộ dữ liệu lương nhạy cảm hoặc sửa lương hàng loạt
    elif scenario == 3:
        username, role = "USER_KETOAN", "KETOAN"
        pct = rng.randint(15, 80)
        sql_text = rng.choice([
            "SELECT * FROM EMPLOYEES",
            f"UPDATE EMPLOYEES SET SALARY = SALARY + {pct * 100}",
            "SELECT EMP_ID, FULL_NAME, SALARY FROM EMPLOYEES WHERE SALARY > 3000",
        ])
        obj_name = "EMPLOYEES"

    # 5. USER_KETOAN xóa giao dịch hoặc xóa toàn bộ bảng TRANSACTIONS
    elif scenario == 4:
        username, role = "USER_KETOAN", "KETOAN"
        tx_id = rng.randint(1, 500)
        sql_text = rng.choice([
            f"DELETE FROM TRANSACTIONS WHERE TX_ID = {tx_id}",
            "DELETE FROM TRANSACTIONS",
            "SELECT * FROM TRANSACTIONS",
        ])
        obj_name = "TRANSACTIONS"

    # 6. USER_DEV truy cập dữ liệu nhạy cảm SALARY trên bảng EMPLOYEES
    elif scenario == 5:
        username, role = "USER_DEV", "DEV"
        sql_text = rng.choice([
            "SELECT * FROM EMPLOYEES",
            "SELECT EMP_ID, FULL_NAME, EMAIL, SALARY FROM EMPLOYEES",
            "SELECT SALARY FROM EMPLOYEES WHERE DEPARTMENT = 'KE_TOAN'",
        ])
        obj_name = "EMPLOYEES"

    # 7. USER_DEV xóa dữ liệu bảng chính không có mệnh đề WHERE (nguy cơ mất dữ liệu)
    elif scenario == 6:
        username, role = "USER_DEV", "DEV"
        obj_name = rng.choice(["CUSTOMERS", "ACCOUNTS", "TRANSACTIONS"])
        sql_text = f"DELETE FROM {obj_name}"

    # 8. USER_DEV cập nhật toàn bộ số dư / khách hàng không có WHERE
    elif scenario == 7:
        username, role = "USER_DEV", "DEV"
        sql_text = rng.choice([
            "UPDATE ACCOUNTS SET BALANCE = 0",
            "UPDATE CUSTOMERS SET PHONE = '0000000000'",
            "UPDATE TRANSACTIONS SET AMOUNT = 0",
        ])
        obj_name = "ACCOUNTS" if "ACCOUNTS" in sql_text else (
            "CUSTOMERS" if "CUSTOMERS" in sql_text else "TRANSACTIONS"
        )

    # 9. Thao tác DDL nguy hiểm trên bảng nháp TEST_DDL hoặc truy vấn lén lút lúc nửa đêm
    elif scenario == 8:
        username, role = "USER_DEV", "DEV"
        sql_text = rng.choice([
            "TRUNCATE TABLE TEST_DDL",
            "DROP TABLE TEST_DDL",
            "ALTER TABLE TEST_DDL ADD (LEAK_FLAG VARCHAR2(20))",
        ])
        obj_name = "TEST_DDL"

    # 10. Truy vấn hàng loạt / quét toàn bộ dữ liệu ngoài giờ cao điểm
    else:
        username, role = rng.choice([
            ("USER_CSKH", "CSKH"),
            ("USER_KETOAN", "KETOAN"),
            ("USER_DEV", "DEV"),
        ])
        obj_name = rng.choice(["CUSTOMERS", "ACCOUNTS", "TRANSACTIONS", "EMPLOYEES"])
        sql_text = f"SELECT * FROM {obj_name}"

    return [ts_str, username, role, sql_text, obj_name, "1"]


def generate_dataset(
    output_path: str = OUTPUT_PATH,
    normal_count: int = NORMAL_COUNT,
    anomalous_count: int = ANOMALOUS_COUNT,
    seed: int = 2026,
) -> list[list[str]]:
    """Sinh toàn bộ dataset, xáo trộn thứ tự và ghi ra file CSV."""
    rng = random.Random(seed)
    fake = Faker(["vi_VN", "en_US"])
    rng.seed(seed)
    Faker.seed(seed)

    base_time = datetime(2026, 11, 10, 0, 0, 0)
    rows: list[list[str]] = []

    for i in range(normal_count):
        rows.append(_build_normal_sample(rng, fake, i, base_time))

    for j in range(anomalous_count):
        rows.append(_build_anomalous_sample(rng, j, base_time))

    # Xáo trộn ngẫu nhiên nhưng sắp xếp theo timestamp để mô phỏng dòng chảy thời gian
    rng.shuffle(rows)
    rows.sort(key=lambda r: r[0])

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    with open(output_path, mode="w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(COLUMNS)
        writer.writerows(rows)

    return rows


def main() -> None:
    """Chạy sinh dữ liệu và in thống kê kiểm tra nhanh."""
    rows = generate_dataset()
    total = len(rows)
    count_0 = sum(1 for r in rows if r[5] == "0")
    count_1 = sum(1 for r in rows if r[5] == "1")
    unique_sqls = len({r[3] for r in rows})

    print(f"[OK] Đã tạo file '{OUTPUT_PATH}' với tổng số dòng: {total}")
    print(f"[STATS] Nhãn 0 (bình thường): {count_0} dòng | Nhãn 1 (bất thường): {count_1} dòng")
    print(f"[STATS] Số mẫu câu lệnh SQL đa dạng (khác nhau): {unique_sqls}")


if __name__ == "__main__":
    main()