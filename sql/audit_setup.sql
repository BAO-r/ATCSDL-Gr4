-- ============================================================================
-- File: sql/audit_setup.sql
-- Mục đích: Cấu hình Traditional Auditing trên Oracle 11g với
--           AUDIT_TRAIL = db, extended; bật giám sát SELECT, INSERT, UPDATE,
--           DELETE trên 4 bảng chính và AUDIT TABLE cho USER_DEV.
-- Lưu ý: Chạy bằng tài khoản có quyền SYSDBA (ví dụ: sqlplus / as sysdba).
--         Sau khi chạy lệnh ALTER SYSTEM ... SCOPE=SPFILE, cần khởi động lại
--         dịch vụ Oracle 11g trong Windows Services để áp dụng đầy đủ.
-- ============================================================================

-- 1. Thiết lập tham số Traditional Auditing ghi log vào DB kèm SQL text/bind
ALTER SYSTEM SET AUDIT_TRAIL = db, extended SCOPE=SPFILE;

-- 2. Bật giám sát các thao tác DML (SELECT, INSERT, UPDATE, DELETE) trên 4 bảng chính
--    Ghi nhận cả khi thao tác thành công (WHENEVER SUCCESSFUL) và thất bại (WHENEVER NOT SUCCESSFUL)
AUDIT SELECT, INSERT, UPDATE, DELETE ON CUSTOMERS BY ACCESS WHENEVER SUCCESSFUL;
AUDIT SELECT, INSERT, UPDATE, DELETE ON CUSTOMERS BY ACCESS WHENEVER NOT SUCCESSFUL;

AUDIT SELECT, INSERT, UPDATE, DELETE ON ACCOUNTS BY ACCESS WHENEVER SUCCESSFUL;
AUDIT SELECT, INSERT, UPDATE, DELETE ON ACCOUNTS BY ACCESS WHENEVER NOT SUCCESSFUL;

AUDIT SELECT, INSERT, UPDATE, DELETE ON TRANSACTIONS BY ACCESS WHENEVER SUCCESSFUL;
AUDIT SELECT, INSERT, UPDATE, DELETE ON TRANSACTIONS BY ACCESS WHENEVER NOT SUCCESSFUL;

AUDIT SELECT, INSERT, UPDATE, DELETE ON EMPLOYEES BY ACCESS WHENEVER SUCCESSFUL;
AUDIT SELECT, INSERT, UPDATE, DELETE ON EMPLOYEES BY ACCESS WHENEVER NOT SUCCESSFUL;

-- 3. Bật giám sát thao tác DDL tạo/xóa/sửa bảng (AUDIT TABLE) cho USER_DEV
AUDIT TABLE BY USER_DEV BY ACCESS WHENEVER SUCCESSFUL;
AUDIT TABLE BY USER_DEV BY ACCESS WHENEVER NOT SUCCESSFUL;

-- Kiểm tra lại các chính sách audit đối tượng đã bật (chạy sau khi restart DB nếu cần)
SELECT OBJECT_NAME, OWNER, SEL, INS, UPD, DEL
FROM DBA_OBJ_AUDIT_OPTS
WHERE OBJECT_NAME IN ('CUSTOMERS', 'ACCOUNTS', 'TRANSACTIONS', 'EMPLOYEES');

COMMIT;