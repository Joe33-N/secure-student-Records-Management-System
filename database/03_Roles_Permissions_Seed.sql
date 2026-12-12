/* =====================================================================
   SRMS - Script 3 of 3 : SQL roles/logins, GRANT / REVOKE / DENY, seed data
   NOTE: SQL Server must allow "SQL Server and Windows Authentication mode".
   ===================================================================== */
USE master;
GO
/* ---------- 1. SERVER LOGINS (one per role, least privilege) -------- */
DECLARE @n TABLE (name SYSNAME, pwd NVARCHAR(60));
INSERT @n VALUES ('srms_login',      N'Srms_Login#2026!'),
                 ('srms_admin',      N'Srms_Admin#2026!'),
                 ('srms_instructor', N'Srms_Instructor#2026!'),
                 ('srms_ta',         N'Srms_TA#2026!'),
                 ('srms_student',    N'Srms_Student#2026!'),
                 ('srms_guest',      N'Srms_Guest#2026!');
DECLARE @sql NVARCHAR(MAX) = N'';
SELECT @sql += N'IF EXISTS (SELECT 1 FROM sys.server_principals WHERE name=''' + name + N''') DROP LOGIN ' + QUOTENAME(name) + N';' + CHAR(10)
             + N'CREATE LOGIN ' + QUOTENAME(name) + N' WITH PASSWORD = N''' + pwd + N''', CHECK_POLICY = OFF, DEFAULT_DATABASE = SRMS_DB;' + CHAR(10)
FROM @n;
EXEC (@sql);
GO
USE SRMS_DB;
GO
/* ---------- 2. DATABASE ROLES -------------------------------------- */
CREATE ROLE Role_Admin;      CREATE ROLE Role_Instructor; CREATE ROLE Role_TA;
CREATE ROLE Role_Student;    CREATE ROLE Role_Guest;      CREATE ROLE Role_Login;

CREATE USER srms_login      FOR LOGIN srms_login;       ALTER ROLE Role_Login      ADD MEMBER srms_login;
CREATE USER srms_admin      FOR LOGIN srms_admin;       ALTER ROLE Role_Admin      ADD MEMBER srms_admin;
CREATE USER srms_instructor FOR LOGIN srms_instructor;  ALTER ROLE Role_Instructor ADD MEMBER srms_instructor;
CREATE USER srms_ta         FOR LOGIN srms_ta;          ALTER ROLE Role_TA         ADD MEMBER srms_ta;
CREATE USER srms_student    FOR LOGIN srms_student;     ALTER ROLE Role_Student    ADD MEMBER srms_student;
CREATE USER srms_guest      FOR LOGIN srms_guest;       ALTER ROLE Role_Guest      ADD MEMBER srms_guest;
GO
/* ---------- 3. PERMISSION MATRIX (GRANT -> REVOKE -> DENY) -------- */
-- 3a. REVOKE: reset every role to a known, empty state
REVOKE EXECUTE ON SCHEMA::dbo FROM Role_Admin, Role_Instructor, Role_TA, Role_Student, Role_Guest, Role_Login;
REVOKE SELECT, INSERT, UPDATE, DELETE ON SCHEMA::dbo FROM Role_Admin, Role_Instructor, Role_TA, Role_Student, Role_Guest, Role_Login;

-- 3b. DENY: nobody (not even Admin) can touch tables/views directly - only through procedures
DENY SELECT, INSERT, UPDATE, DELETE, ALTER ON SCHEMA::dbo
    TO Role_Admin, Role_Instructor, Role_TA, Role_Student, Role_Guest, Role_Login;

-- 3c. GRANT: function / data matrix, one row per (procedure, role)
DECLARE @m TABLE (p SYSNAME, r NVARCHAR(200));
INSERT @m VALUES
 ('usp_Login',               'Login'),
 ('usp_Logout',              'Admin,Instructor,TA,Student,Guest'),
 ('usp_PublicCourses',       'Admin,Instructor,TA,Student,Guest'),   -- View public course info : all
 ('usp_FlowLogClientBlock',  'Admin,Instructor,TA,Student,Guest'),
 ('usp_MyCourses',           'Admin,Instructor,TA,Student'),
 ('usp_MyProfile',           'Admin,Instructor,TA,Student'),         -- View own profile
 ('usp_UpdateMyProfile',     'Admin,Instructor,TA'),                 -- Edit own profile (Student/Guest denied)
 ('usp_StudentDirectory',    'Admin,Instructor,TA'),
 ('usp_CourseRoster',        'Admin,Instructor,TA'),
 ('usp_GradesForCourse',     'Admin,Instructor'),                    -- View grades
 ('usp_SaveGrade',           'Admin,Instructor'),                    -- Edit grades
 ('usp_PublishGrade',        'Admin,Instructor'),
 ('usp_MyGrades',            'Student'),                             -- own PUBLISHED grades
 ('usp_AttendanceForCourse', 'Admin,Instructor,TA'),                 -- View attendance
 ('usp_RecordAttendance',    'Admin,Instructor,TA'),                 -- Edit attendance
 ('usp_MyAttendance',        'Student,TA'),                          -- View attendance (own)
 ('usp_StatsGrades',         'Admin,Instructor'),
 ('usp_StatsAttendance',     'Admin,Instructor,TA,Student'),
 ('usp_DeptStatistics',      'Admin,Instructor,TA,Student'),
 ('usp_FlowTransfer',        'Admin,Instructor,TA,Student'),
 ('usp_RoleRequestSubmit',   'Guest,Student,TA'),
 ('usp_MyRoleRequests',      'Guest,Student,TA'),
 ('usp_AdminListUsers',      'Admin'),                               -- Manage users
 ('usp_AdminCreateUser',     'Admin'),
 ('usp_AdminChangeRole',     'Admin'),
 ('usp_AdminSetActive',      'Admin'),
 ('usp_AdminResetPassword',  'Admin'),
 ('usp_AdminAssignTA',       'Admin'),
 ('usp_AdminPendingRequests','Admin'),
 ('usp_AdminResolveRequest', 'Admin'),
 ('usp_AdminAuditLog',       'Admin'),
 ('usp_DisciplinaryList',    'Admin'),
 ('usp_DisciplinaryAdd',     'Admin');

INSERT dbo.PermissionMatrix(ProcName, RoleName)
SELECT m.p, N'Role_' + LTRIM(RTRIM(s.value)) FROM @m m CROSS APPLY STRING_SPLIT(m.r, ',') s;

DECLARE @sql NVARCHAR(MAX) = N'';
SELECT @sql += N'GRANT EXECUTE ON dbo.' + QUOTENAME(ProcName) + N' TO ' + QUOTENAME(RoleName) + N';' + CHAR(10)
FROM dbo.PermissionMatrix;
EXEC (@sql);

-- 3d. Explicit DENY for every procedure a role was NOT granted (defence in depth; DENY beats any future GRANT)
SET @sql = N'';
SELECT @sql += N'DENY EXECUTE ON dbo.' + QUOTENAME(pr.name) + N' TO ' + QUOTENAME(r.name) + N';' + CHAR(10)
FROM sys.procedures pr
CROSS JOIN (SELECT name FROM sys.database_principals WHERE type = 'R' AND name LIKE 'Role[_]%') r
WHERE (pr.name LIKE 'usp[_]%' OR pr.name LIKE 'int[_]%')
  AND NOT EXISTS (SELECT 1 FROM dbo.PermissionMatrix x WHERE x.ProcName = pr.name AND x.RoleName = r.name);
EXEC (@sql);
GO

/* ---------- 4. SEED DATA ------------------------------------------ */
SET NOCOUNT ON;
DECLARE @u INT, @s1 INT,@s2 INT,@s3 INT,@s4 INT,@s5 INT,@s6 INT,@s7 INT,@s8 INT,@s9 INT;

-- Students (Confidential). 5 CS, 3 Engineering, 1 Math  -> good for inference-control demos
EXEC dbo.int_CreateStudent N'Ali Hassan',     N'ali.hassan@srms.edu',     N'+201001110001', '2003-04-12', N'CS',          @s1 OUTPUT;
EXEC dbo.int_CreateStudent N'Sara Mahmoud',   N'sara.mahmoud@srms.edu',   N'+201001110002', '2003-08-30', N'CS',          @s2 OUTPUT;
EXEC dbo.int_CreateStudent N'Omar Khaled',    N'omar.khaled@srms.edu',    N'+201001110003', '2002-12-01', N'CS',          @s3 OUTPUT;
EXEC dbo.int_CreateStudent N'Mona Ibrahim',   N'mona.ibrahim@srms.edu',   N'+201001110004', '2003-02-17', N'CS',          @s4 OUTPUT;
EXEC dbo.int_CreateStudent N'Youssef Adel',   N'youssef.adel@srms.edu',   N'+201001110005', '2002-06-25', N'CS',          @s5 OUTPUT;
EXEC dbo.int_CreateStudent N'Nour Samir',     N'nour.samir@srms.edu',     N'+201001110006', '2003-10-09', N'Engineering', @s6 OUTPUT;
EXEC dbo.int_CreateStudent N'Hana Tarek',     N'hana.tarek@srms.edu',     N'+201001110007', '2003-05-21', N'Engineering', @s7 OUTPUT;
EXEC dbo.int_CreateStudent N'Karim Fathy',    N'karim.fathy@srms.edu',    N'+201001110008', '2002-09-14', N'Engineering', @s8 OUTPUT;
EXEC dbo.int_CreateStudent N'Laila Wael',     N'laila.wael@srms.edu',     N'+201001110009', '2003-01-03', N'Math',        @s9 OUTPUT;

-- Users (passwords are hashed + AES-encrypted by int_SetPassword)
EXEC dbo.int_CreateUser N'admin',    N'Admin@123',  N'Admin',      N'System Administrator', N'admin@srms.edu',        NULL, NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'drsalma',  N'Inst@1234',  N'Instructor', N'Dr. Salma Nabil',      N'salma.nabil@srms.edu',  NULL, NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'drmahmoud',N'Inst@1234',  N'Instructor', N'Dr. Mahmoud Fathy',    N'mahmoud.fathy@srms.edu',NULL, NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'ta_youssef',N'Ta@12345',  N'TA',         N'Youssef Adel',         N'youssef.adel@srms.edu', @s5,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'ali.hassan', N'Stud@1234',  N'Student',    N'Ali Hassan',           N'ali.hassan@srms.edu',   @s1,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'sara.mahmoud', N'Stud@1234',  N'Student',    N'Sara Mahmoud',         N'sara.mahmoud@srms.edu', @s2,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'omar.khaled', N'Stud@1234',  N'Student',    N'Omar Khaled',          N'omar.khaled@srms.edu',  @s3,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'mona.ibrahim', N'Stud@1234',  N'Student',    N'Mona Ibrahim',         N'mona.ibrahim@srms.edu', @s4,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'nour.samir', N'Stud@1234',  N'Student',    N'Nour Samir',           N'nour.samir@srms.edu',   @s6,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'hana.tarek', N'Stud@1234',  N'Student',    N'Hana Tarek',           N'hana.tarek@srms.edu',   @s7,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'karim.fathy', N'Stud@1234',  N'Student',    N'Karim Fathy',          N'karim.fathy@srms.edu',  @s8,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'laila.wael', N'Stud@1234',  N'Student',    N'Laila Wael',           N'laila.wael@srms.edu',   @s9,  NULL, NULL, @u OUTPUT;
EXEC dbo.int_CreateUser N'guest',    N'Guest@123',  N'Guest',      N'Guest Visitor',        NULL,                     NULL, NULL, NULL, @u OUTPUT;

-- Courses (Unclassified)
DECLARE @i1 INT = (SELECT u.InstructorID FROM dbo.Users u WHERE u.UsernameHash = HASHBYTES('SHA2_256', N'drsalma'));
DECLARE @i2 INT = (SELECT u.InstructorID FROM dbo.Users u WHERE u.UsernameHash = HASHBYTES('SHA2_256', N'drmahmoud'));
INSERT dbo.Course(CourseName, Description, PublicInfo, InstructorID) VALUES
 (N'Database Security',   N'Access control, inference, flow control, MLS and encryption in relational systems.', N'Open to all departments. Offered every semester. 3 credit hours.', @i1),
 (N'Operating Systems',   N'Processes, memory management, file systems and protection.',                       N'Prerequisite: Data Structures. 3 credit hours.',                    @i1),
 (N'Computer Networks',   N'Layered architectures, routing, transport and network security basics.',            N'Lab sessions every week. 4 credit hours.',                           @i2);

INSERT dbo.Enrollment(StudentID, CourseID)
SELECT StudentID, 1 FROM dbo.Student;                                           -- all 9 in Database Security
INSERT dbo.Enrollment(StudentID, CourseID) VALUES (@s1,2),(@s2,2),(@s6,2),(@s9,2);            -- OS: only 2 CS students
INSERT dbo.Enrollment(StudentID, CourseID) VALUES (@s3,3),(@s4,3),(@s5,3),(@s7,3),(@s8,3);    -- Networks

DECLARE @ta INT = (SELECT UserID FROM dbo.Users WHERE UsernameHash = HASHBYTES('SHA2_256', N'ta_youssef'));
INSERT dbo.TA_Assignment(UserID, CourseID) VALUES (@ta,1),(@ta,2);

-- Grades (Secret, AES-256). Some published (declassified to the student).
OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
INSERT dbo.Grades(StudentID, StudentIDEnc, CourseID, GradeValueEnc, EnteredBy, IsPublished)
SELECT v.sid, EncryptByKey(KEY_GUID('SRMS_SymKey'), CONVERT(VARCHAR(20), v.sid)), 1,
       EncryptByKey(KEY_GUID('SRMS_SymKey'), CONVERT(VARCHAR(20), v.g)),
       (SELECT UserID FROM dbo.Users WHERE UsernameHash = HASHBYTES('SHA2_256', N'drsalma')), v.p
FROM (VALUES (@s1, CAST(88.50 AS DECIMAL(5,2)), 1), (@s2, CAST(92.00 AS DECIMAL(5,2)), 1), (@s3, CAST(76.25 AS DECIMAL(5,2)), 0),
             (@s4, CAST(81.00 AS DECIMAL(5,2)), 0), (@s5, CAST(95.50 AS DECIMAL(5,2)), 1), (@s6, CAST(67.75 AS DECIMAL(5,2)), 0),
             (@s7, CAST(73.00 AS DECIMAL(5,2)), 0), (@s8, CAST(84.50 AS DECIMAL(5,2)), 0), (@s9, CAST(90.00 AS DECIMAL(5,2)), 0)) v(sid, g, p);
CLOSE SYMMETRIC KEY SRMS_SymKey;

-- Attendance (Secret): 3 sessions for Database Security
INSERT dbo.Attendance(StudentID, CourseID, Status, DateRecorded)
SELECT s.StudentID, 1, CASE WHEN (s.StudentID + d.n) % 4 = 0 THEN 0 ELSE 1 END, DATEADD(DAY, -d.n, CAST(CAST(GETDATE() AS DATE) AS DATETIME))
FROM dbo.Student s CROSS JOIN (VALUES (1),(3),(5)) d(n);

INSERT dbo.DisciplinaryRecords(StudentID, Details) VALUES (@s6, N'Academic warning - late submission policy (demo record).');

-- Part B demo: a pending request from ali.hassan -> TA
INSERT dbo.RoleRequests(UserID, CurrentRole, RequestedRole, Reason)
SELECT UserID, N'Student', N'TA', N'I completed the course with distinction and would like to assist with lab sessions.'
FROM dbo.Users WHERE UsernameHash = HASHBYTES('SHA2_256', N'ali.hassan');
GO

PRINT 'Script 3 complete. Seed accounts:';
PRINT '  admin / Admin@123 | drsalma, drmahmoud / Inst@1234 | ta_youssef / Ta@12345 | first.last (e.g. ali.hassan) / Stud@1234 | guest / Guest@123';
/* ---------- 5. BACKUP (deliverable .bak) --------------------------
   BACKUP DATABASE SRMS_DB TO DISK = N'C:\Backup\SRMS_DB.bak' WITH INIT, COMPRESSION, NAME = N'SRMS full backup';
   -- Restore on another server: back up the certificate first (script 1), restore it there, then restore the .bak.
   -- Or on the same server simply: RESTORE DATABASE SRMS_DB FROM DISK = N'C:\Backup\SRMS_DB.bak' WITH REPLACE;   */
