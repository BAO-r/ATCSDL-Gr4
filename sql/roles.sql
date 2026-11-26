-- ============================================================================
-- File: sql/roles.sql
-- Mục đích: Tạo 3 tài khoản người dùng (USER_CSKH, USER_KETOAN, USER_DEV)
--           với quyền DML khác nhau trên 4 bảng chính, tạo bảng nháp
--           USER_DEV.TEST_DDL, và tạo tài khoản giám sát SEC_MONITOR với
--           quyền tối thiểu cần thiết.
-- Lưu ý: Chạy bằng tài khoản có quyền DBA/SYSDBA (như SYSTEM hoặc SYS).
-- ============================================================================

-- Hàm/khối PL/SQL hỗ trợ xóa user cũ nếu tồn tại để chạy lại script an toàn
DECLARE
    v_count NUMBER;
BEGIN
    FOR u IN (SELECT USERNAME FROM (
        SELECT 'USER_CSKH' AS USERNAME FROM DUAL UNION ALL
        SELECT 'USER_KETOAN' FROM DUAL UNION ALL
        SELECT 'USER_DEV' FROM DUAL UNION ALL
        SELECT 'SEC_MONITOR' FROM DUAL
    )) LOOP
        SELECT COUNT(*) INTO v_count FROM DBA_USERS WHERE USERNAME = u.USERNAME;
        IF v_count > 0 THEN
            EXECUTE IMMEDIATE 'DROP USER ' || u.USERNAME || ' CASCADE';
        END IF;
    END LOOP;
END;
/

-- ----------------------------------------------------------------------------
-- 1. Tạo 3 tài khoản nghiệp vụ: USER_CSKH, USER_KETOAN, USER_DEV
-- ----------------------------------------------------------------------------
CREATE USER USER_CSKH IDENTIFIED BY "Cskh@123456"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP
    QUOTA UNLIMITED ON USERS;

CREATE USER USER_KETOAN IDENTIFIED BY "Ketoan@123456"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP
    QUOTA UNLIMITED ON USERS;

CREATE USER USER_DEV IDENTIFIED BY "Dev@123456"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP
    QUOTA UNLIMITED ON USERS;

-- Quyền đăng nhập cơ bản cho 3 tài khoản nghiệp vụ
GRANT CREATE SESSION TO USER_CSKH;
GRANT CREATE SESSION TO USER_KETOAN;
GRANT CREATE SESSION TO USER_DEV;

-- Quyền tạo bảng cho USER_DEV để sở hữu bảng nháp kiểm thử DDL
GRANT CREATE TABLE TO USER_DEV;

-- ----------------------------------------------------------------------------
-- 2. Phân quyền DML khác nhau trên 4 bảng chính (giả sử bảng nằm ở schema hiện tại)
--    Giả định chạy sql/schema.sql và sql/roles.sql cùng schema chủ (ví dụ SYSTEM
--    hoặc schema chứa CUSTOMERS, ACCOUNTS, TRANSACTIONS, EMPLOYEES).
-- ----------------------------------------------------------------------------

-- USER_CSKH: Hỗ trợ khách hàng -> chỉ được xem CUSTOMERS, ACCOUNTS, TRANSACTIONS
-- và cập nhật nhẹ thông tin liên hệ của CUSTOMERS (không đụng EMPLOYEES / SALARY)
GRANT SELECT, UPDATE (PHONE, ADDRESS) ON CUSTOMERS TO USER_CSKH;
GRANT SELECT ON ACCOUNTS TO USER_CSKH;
GRANT SELECT ON TRANSACTIONS TO USER_CSKH;

-- USER_KETOAN: Kế toán -> xem và cập nhật số dư/giao dịch tài chính,
-- xem thông tin nhân viên (tránh cấp quyền sửa SALARY tùy tiện)
GRANT SELECT ON CUSTOMERS TO USER_KETOAN;
GRANT SELECT, UPDATE ON ACCOUNTS TO USER_KETOAN;
GRANT SELECT, INSERT, UPDATE ON TRANSACTIONS TO USER_KETOAN;
GRANT SELECT (EMP_ID, FULL_NAME, EMAIL, DEPARTMENT, JOB_TITLE, HIRED_AT) ON EMPLOYEES TO USER_KETOAN;
GRANT SELECT ON EMPLOYEES TO USER_KETOAN;

-- USER_DEV: Phát triển -> được thao tác DML trên bảng phục vụ phát triển/kiểm thử
-- nhưng không được cấp quyền trực tiếp trên bảng nhạy cảm EMPLOYEES
GRANT SELECT, INSERT, UPDATE, DELETE ON CUSTOMERS TO USER_DEV;
GRANT SELECT, INSERT, UPDATE, DELETE ON ACCOUNTS TO USER_DEV;
GRANT SELECT, INSERT, UPDATE, DELETE ON TRANSACTIONS TO USER_DEV;

-- ----------------------------------------------------------------------------
-- 3. Tạo bảng nháp kiểm thử DDL thuộc sở hữu của USER_DEV: USER_DEV.TEST_DDL
--    Dùng để chạy thử nghiệm lệnh DROP / TRUNCATE mà không làm hỏng 4 bảng chính
-- ----------------------------------------------------------------------------
CREATE TABLE USER_DEV.TEST_DDL (
    ID          NUMBER PRIMARY KEY,
    NOTE        VARCHAR2(100),
    CREATED_AT  DATE DEFAULT SYSDATE
);

INSERT INTO USER_DEV.TEST_DDL (ID, NOTE) VALUES (1, 'Dong nhap kiem thu DDL 1');
INSERT INTO USER_DEV.TEST_DDL (ID, NOTE) VALUES (2, 'Dong nhap kiem thu DDL 2');
COMMIT;

-- ----------------------------------------------------------------------------
-- 4. Tạo tài khoản giám sát riêng cho ứng dụng Python: SEC_MONITOR
--    Chỉ cấp quyền tối thiểu: CREATE SESSION, SELECT trên DBA_AUDIT_TRAIL và
--    V_$SESSION, và ALTER SYSTEM (để Kill Session khi quản trị viên xác nhận).
--    Không dùng SYSTEM trong code ứng dụng.
-- ----------------------------------------------------------------------------
CREATE USER SEC_MONITOR IDENTIFIED BY "SecMon@123456"
    DEFAULT TABLESPACE USERS
    TEMPORARY TABLESPACE TEMP;

GRANT CREATE SESSION TO SEC_MONITOR;
GRANT SELECT ON DBA_AUDIT_TRAIL TO SEC_MONITOR;
GRANT SELECT ON V_$SESSION TO SEC_MONITOR;
GRANT ALTER SYSTEM TO SEC_MONITOR;

COMMIT;