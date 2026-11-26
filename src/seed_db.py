"""
File: src/seed_db.py
Mục đích: Đọc cấu hình từ file .env, khởi tạo Thick Mode cho python-oracledb
          bằng oracledb.init_oracle_client(lib_dir=...), và sử dụng Faker để
          bơm 500 dòng dữ liệu mẫu vào mỗi bảng trong 4 bảng chính:
          CUSTOMERS, ACCOUNTS, TRANSACTIONS, EMPLOYEES.

Cách chạy từ thư mục gốc dự án:
    python -m src.seed_db
"""

import os
import random
from decimal import Decimal
from dotenv import load_dotenv
from faker import Faker
import oracledb


def get_env_config() -> dict:
    """Đọc biến môi trường từ file .env và kiểm tra các giá trị bắt buộc."""
    load_dotenv()

    config = {
        "oracle_client_lib_dir": os.getenv("ORACLE_CLIENT_LIB_DIR", "").strip(),
        "db_user": os.getenv("ORACLE_USER", "").strip(),
        "db_password": os.getenv("ORACLE_PASSWORD", "").strip(),
        "db_dsn": os.getenv("ORACLE_DSN", "").strip(),
        "rows_per_table": int(os.getenv("SEED_ROWS_PER_TABLE", "500")),
    }

    missing = [
        key
        for key, val in [
            ("ORACLE_CLIENT_LIB_DIR", config["oracle_client_lib_dir"]),
            ("ORACLE_USER", config["db_user"]),
            ("ORACLE_PASSWORD", config["db_password"]),
            ("ORACLE_DSN", config["db_dsn"]),
        ]
        if not val
    ]
    if missing:
        raise ValueError(
            f"Thiếu cấu hình bắt buộc trong file .env: {', '.join(missing)}"
        )

    return config


def init_thick_mode(lib_dir: str) -> None:
    """Khởi tạo Thick Mode của python-oracledb trỏ tới thư mục Oracle Client."""
    try:
        oracledb.init_oracle_client(lib_dir=lib_dir)
        print(f"[INFO] Đã khởi tạo Oracle Thick Mode từ: {lib_dir}")
    except oracledb.ProgrammingError as exc:
        if "already been initialized" in str(exc).lower():
            print("[INFO] Oracle Thick Mode đã được khởi tạo trước đó.")
        else:
            raise


def get_next_start_id(cursor: oracledb.Cursor, table_name: str, id_col: str) -> int:
    """Lấy ID bắt đầu tiếp theo dựa vào giá trị lớn nhất hiện có trong bảng."""
    cursor.execute(f"SELECT NVL(MAX({id_col}), 0) + 1 FROM {table_name}")
    row = cursor.fetchone()
    return int(row[0]) if row and row[0] is not None else 1


def seed_customers(cursor: oracledb.Cursor, fake: Faker, count: int) -> list[int]:
    """Bơm `count` dòng vào bảng CUSTOMERS và trả về danh sách CUSTOMER_ID."""
    start_id = get_next_start_id(cursor, "CUSTOMERS", "CUSTOMER_ID")
    rows = []
    inserted_ids = []

    for offset in range(count):
        customer_id = start_id + offset
        full_name = fake.name()
        clean_slug = fake.user_name()
        email = f"{clean_slug}_{customer_id}_{random.randint(10, 99)}@{fake.free_email_domain()}"
        phone = fake.phone_number()[:25]
        address = fake.address().replace("\n", ", ")[:240]
        rows.append((customer_id, full_name, email, phone, address))
        inserted_ids.append(customer_id)

    cursor.executemany(
        """
        INSERT INTO CUSTOMERS (CUSTOMER_ID, FULL_NAME, EMAIL, PHONE, ADDRESS)
        VALUES (:1, :2, :3, :4, :5)
        """,
        rows,
    )

    print(f"[OK] CUSTOMERS: đã bơm {count} dòng (ID từ {inserted_ids[0]} đến {inserted_ids[-1]}).")
    return inserted_ids


def seed_accounts(
    cursor: oracledb.Cursor, customer_ids: list[int], count: int
) -> list[int]:
    """Bơm `count` dòng vào bảng ACCOUNTS và trả về danh sách ACCOUNT_ID."""
    start_id = get_next_start_id(cursor, "ACCOUNTS", "ACCOUNT_ID")
    account_types = ["CHECKING", "SAVINGS", "PAYROLL", "BUSINESS"]
    statuses = ["ACTIVE", "ACTIVE", "ACTIVE", "FROZEN"]
    rows = []
    inserted_ids = []

    for offset in range(count):
        account_id = start_id + offset
        customer_id = random.choice(customer_ids)
        account_no = f"ACCT{account_id:06d}{random.randint(10, 99)}"
        account_type = random.choice(account_types)
        balance = round(random.uniform(500.0, 250000.0), 2)
        status = random.choice(statuses)
        rows.append((account_id, customer_id, account_no, account_type, balance, status))
        inserted_ids.append(account_id)

    cursor.executemany(
        """
        INSERT INTO ACCOUNTS (ACCOUNT_ID, CUSTOMER_ID, ACCOUNT_NO, ACCOUNT_TYPE, BALANCE, STATUS)
        VALUES (:1, :2, :3, :4, :5, :6)
        """,
        rows,
    )

    print(f"[OK] ACCOUNTS: đã bơm {count} dòng (ID từ {inserted_ids[0]} đến {inserted_ids[-1]}).")
    return inserted_ids


def seed_transactions(
    cursor: oracledb.Cursor, fake: Faker, account_ids: list[int], count: int
) -> None:
    """Bơm `count` dòng vào bảng TRANSACTIONS."""
    start_id = get_next_start_id(cursor, "TRANSACTIONS", "TX_ID")
    tx_types = ["DEPOSIT", "WITHDRAWAL", "TRANSFER_IN", "TRANSFER_OUT", "PAYMENT"]
    descriptions = [
        "Chuyen khoan thanh toan hoa don",
        "Nap tien tai quay",
        "Rut tien ATM",
        "Thanh toan dich vu dinh ky",
        "Chuyen tien noi bo",
        "Hoan phi giao dich",
    ]
    rows = []

    for offset in range(count):
        tx_id = start_id + offset
        account_id = random.choice(account_ids)
        tx_type = random.choice(tx_types)
        amount = round(random.uniform(10.0, 50000.0), 2)
        desc = f"{random.choice(descriptions)} - {fake.lexify(text='REF-????')}"
        rows.append((tx_id, account_id, tx_type, amount, desc))

    cursor.executemany(
        """
        INSERT INTO TRANSACTIONS (TX_ID, ACCOUNT_ID, TX_TYPE, AMOUNT, DESCRIPTION)
        VALUES (:1, :2, :3, :4, :5)
        """,
        rows,
    )
    print(f"[OK] TRANSACTIONS: đã bơm {count} dòng (ID từ {start_id} đến {start_id + count - 1}).")


def seed_employees(cursor: oracledb.Cursor, fake: Faker, count: int) -> None:
    """Bơm `count` dòng vào bảng EMPLOYEES (bao gồm cột lương nhạy cảm SALARY)."""
    start_id = get_next_start_id(cursor, "EMPLOYEES", "EMP_ID")
    departments = [
        "CSKH",
        "KE_TOAN",
        "IT_DEV",
        "NHAN_SU",
        "KINH_DOANH",
        "QUAN_TRI_RUI_RO",
    ]
    job_titles = [
        "Chuyen vien",
        "Chuyen vien cao cap",
        "Truong nhom",
        "Nhan vien van hanh",
        "Ky su he thong",
    ]
    rows = []

    for offset in range(count):
        emp_id = start_id + offset
        full_name = fake.name()
        email = f"{fake.user_name()}_{emp_id}_{random.randint(10, 99)}@company.local"
        department = random.choice(departments)
        job_title = random.choice(job_titles)
        salary = float(Decimal(str(round(random.uniform(800.0, 6500.0), 2))))
        rows.append((emp_id, full_name, email, department, job_title, salary))

    cursor.executemany(
        """
        INSERT INTO EMPLOYEES (EMP_ID, FULL_NAME, EMAIL, DEPARTMENT, JOB_TITLE, SALARY)
        VALUES (:1, :2, :3, :4, :5, :6)
        """,
        rows,
    )
    print(f"[OK] EMPLOYEES: đã bơm {count} dòng (ID từ {start_id} đến {start_id + count - 1}).")


def main() -> None:
    """Hàm chính điều phối kết nối Oracle 11g và bơm dữ liệu mẫu."""
    config = get_env_config()
    init_thick_mode(config["oracle_client_lib_dir"])

    fake = Faker(["vi_VN", "en_US"])
    random.seed(42)
    Faker.seed(42)

    rows_per_table = config["rows_per_table"]

    connection = None
    try:
        connect_kwargs = {
            "user": config["db_user"],
            "password": config["db_password"],
            "dsn": config["db_dsn"],
        }
        if config["db_user"].upper() == "SYS":
            connect_kwargs["mode"] = oracledb.AUTH_MODE_SYSDBA

        connection = oracledb.connect(**connect_kwargs)
        cursor = connection.cursor()

        print(
            f"[INFO] Kết nối thành công tới Oracle DSN '{config['db_dsn']}' "
            f"với user '{config['db_user']}'."
        )

        customer_ids = seed_customers(cursor, fake, rows_per_table)
        account_ids = seed_accounts(cursor, customer_ids, rows_per_table)
        seed_transactions(cursor, fake, account_ids, rows_per_table)
        seed_employees(cursor, fake, rows_per_table)

        connection.commit()
        print("[SUCCESS] Đã COMMIT toàn bộ dữ liệu mẫu vào Oracle 11g.")

    except Exception as exc:
        if connection is not None:
            connection.rollback()
            print("[WARN] Đã ROLLBACK giao dịch do xảy ra lỗi.")
        print(f"[ERROR] Lỗi khi bơm dữ liệu: {exc}")
        raise
    finally:
        if connection is not None:
            connection.close()
            print("[INFO] Đã đóng kết nối Oracle.")


if __name__ == "__main__":
    main()