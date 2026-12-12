/* =====================================================================
   SRMS - Secure Student Records Management System
   Script 1 of 3 : Database, AES encryption, schema, functions, views
   Run order     : 01 -> 02 -> 03   (SSMS, as sysadmin)
   Security levels: 0 Unclassified | 1 Confidential | 2 Secret | 3 Top Secret
   ===================================================================== */
USE master;
GO
IF DB_ID('SRMS_DB') IS NOT NULL
BEGIN
    ALTER DATABASE SRMS_DB SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE SRMS_DB;
END
GO
CREATE DATABASE SRMS_DB;
GO
USE SRMS_DB;
GO

/* ---------- 1. ENCRYPTION AT REST (AES-256) ------------------------- */
CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'Srms#MasterKey!2026';
GO
CREATE CERTIFICATE SRMS_Cert WITH SUBJECT = 'SRMS data-protection certificate';
GO
CREATE SYMMETRIC KEY SRMS_SymKey
    WITH ALGORITHM = AES_256
    ENCRYPTION BY CERTIFICATE SRMS_Cert;
GO
/* Optional (recommended before taking the .bak so it can be restored elsewhere):
   BACKUP CERTIFICATE SRMS_Cert TO FILE='C:\Backup\SRMS_Cert.cer'
     WITH PRIVATE KEY (FILE='C:\Backup\SRMS_Cert.pvk', ENCRYPTION BY PASSWORD='Cert#Backup!2026');  */

/* ---------- 2. SECURITY LEVELS & OBJECT CLASSIFICATION ------------- */
CREATE TABLE dbo.SecurityLevels (
    LevelID   INT          NOT NULL PRIMARY KEY,
    LevelName NVARCHAR(20) NOT NULL
);
INSERT dbo.SecurityLevels VALUES (0,'Unclassified'),(1,'Confidential'),(2,'Secret'),(3,'Top Secret');

-- Classification of every protected object (used by MLS + Flow Control)
CREATE TABLE dbo.ObjectClassification (
    ObjectName SYSNAME NOT NULL PRIMARY KEY,
    LevelID    INT     NOT NULL REFERENCES dbo.SecurityLevels(LevelID)
);
INSERT dbo.ObjectClassification VALUES
 ('Course',0),('PublicCourseInfo',0),
 ('Student',1),('Instructor',1),('RoleRequests',1),
 ('Grades',2),('Attendance',2),
 ('DisciplinaryRecords',3),('Users',3),('AuditLog',3);

/* ---------- 3. CORE TABLES ----------------------------------------- */
CREATE SEQUENCE dbo.seq_StudentID AS INT START WITH 20260001 INCREMENT BY 1;

CREATE TABLE dbo.Student (                       -- CONFIDENTIAL
    StudentID      INT            NOT NULL PRIMARY KEY,          -- surrogate key (used by FKs)
    StudentIDEnc   VARBINARY(256) NULL,                          -- AES-256 copy of the official ID
    FullName       NVARCHAR(100)  NOT NULL,
    Email          NVARCHAR(100)  NOT NULL,
    PhoneEnc       VARBINARY(256) NULL,                          -- AES-256
    DOB            DATE           NOT NULL,
    Department     NVARCHAR(50)   NOT NULL,                      -- Unclassified attribute
    ClearanceLevel INT            NOT NULL DEFAULT 1 CHECK (ClearanceLevel BETWEEN 0 AND 3)
);

CREATE TABLE dbo.Instructor (                    -- CONFIDENTIAL
    InstructorID   INT IDENTITY(1,1) PRIMARY KEY,
    FullName       NVARCHAR(100) NOT NULL,
    Email          NVARCHAR(100) NOT NULL,
    ClearanceLevel INT NOT NULL DEFAULT 2 CHECK (ClearanceLevel BETWEEN 0 AND 3)
);

CREATE TABLE dbo.Course (                        -- UNCLASSIFIED
    CourseID     INT IDENTITY(1,1) PRIMARY KEY,
    CourseName   NVARCHAR(100) NOT NULL,
    Description  NVARCHAR(MAX) NULL,
    PublicInfo   NVARCHAR(MAX) NULL,             -- visible to Guest
    InstructorID INT NULL REFERENCES dbo.Instructor(InstructorID)
);

CREATE TABLE dbo.Enrollment (
    StudentID INT NOT NULL REFERENCES dbo.Student(StudentID),
    CourseID  INT NOT NULL REFERENCES dbo.Course(CourseID),
    PRIMARY KEY (StudentID, CourseID)
);

CREATE TABLE dbo.Users (                         -- TOP SECRET (authentication)
    UserID         INT IDENTITY(1,1) PRIMARY KEY,
    UsernameEnc    VARBINARY(256) NOT NULL,                      -- AES-256 encrypted username
    UsernameHash   VARBINARY(32)  NOT NULL UNIQUE,               -- SHA-256 (lookup / uniqueness only)
    Salt           VARBINARY(16)  NOT NULL,
    PasswordEnc    VARBINARY(512) NOT NULL,                      -- AES( SHA2-512(salt+password) )
    [Role]         NVARCHAR(20)   NOT NULL CHECK ([Role] IN ('Admin','Instructor','TA','Student','Guest')),
    ClearanceLevel INT            NOT NULL CHECK (ClearanceLevel BETWEEN 0 AND 3),
    FullName       NVARCHAR(100)  NOT NULL,
    Email          NVARCHAR(100)  NULL,
    StudentID      INT NULL REFERENCES dbo.Student(StudentID),
    InstructorID   INT NULL REFERENCES dbo.Instructor(InstructorID),
    IsActive       BIT NOT NULL DEFAULT 1,
    FailedAttempts INT NOT NULL DEFAULT 0,
    LockedUntil    DATETIME NULL,
    CreatedAt      DATETIME2 NOT NULL DEFAULT SYSDATETIME()
);

CREATE TABLE dbo.TA_Assignment (
    UserID   INT NOT NULL REFERENCES dbo.Users(UserID),
    CourseID INT NOT NULL REFERENCES dbo.Course(CourseID),
    PRIMARY KEY (UserID, CourseID)
);

CREATE TABLE dbo.Grades (                        -- SECRET
    GradeID        INT IDENTITY(1,1) PRIMARY KEY,
    StudentID      INT NOT NULL REFERENCES dbo.Student(StudentID),
    StudentIDEnc   VARBINARY(256) NULL,                          -- AES-256
    CourseID       INT NOT NULL REFERENCES dbo.Course(CourseID),
    GradeValueEnc  VARBINARY(256) NOT NULL,                      -- AES-256 (decimal as text)
    DateEntered    DATETIME NOT NULL DEFAULT GETDATE(),          -- Instructor-only column
    EnteredBy      INT NULL REFERENCES dbo.Users(UserID),
    IsPublished    BIT NOT NULL DEFAULT 0,                       -- controlled declassification flag
    ClearanceLevel INT NOT NULL DEFAULT 2,
    CONSTRAINT UQ_Grades UNIQUE (StudentID, CourseID)
);

CREATE TABLE dbo.Attendance (                    -- SECRET
    AttendanceID   INT IDENTITY(1,1) PRIMARY KEY,
    StudentID      INT NOT NULL REFERENCES dbo.Student(StudentID),
    CourseID       INT NOT NULL REFERENCES dbo.Course(CourseID),
    Status         BIT NOT NULL,                                 -- 1 present / 0 absent
    DateRecorded   DATETIME NOT NULL DEFAULT GETDATE(),
    RecordedBy     INT NULL REFERENCES dbo.Users(UserID),
    ClearanceLevel INT NOT NULL DEFAULT 2
);

CREATE TABLE dbo.DisciplinaryRecords (           -- TOP SECRET
    RecordID       INT IDENTITY(1,1) PRIMARY KEY,
    StudentID      INT NOT NULL REFERENCES dbo.Student(StudentID),
    Details        NVARCHAR(500) NOT NULL,
    DateRecorded   DATETIME NOT NULL DEFAULT GETDATE(),
    ClearanceLevel INT NOT NULL DEFAULT 3
);

CREATE TABLE dbo.Sessions (
    Token        UNIQUEIDENTIFIER NOT NULL PRIMARY KEY,
    UserID       INT NOT NULL REFERENCES dbo.Users(UserID),
    SessionLevel INT NOT NULL,                                   -- Bell-LaPadula session clearance
    CreatedAt    DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    ExpiresAt    DATETIME2 NOT NULL
);

CREATE TABLE dbo.RoleRequests (                  -- Part B
    RequestID     INT IDENTITY(1,1) PRIMARY KEY,
    UserID        INT NOT NULL REFERENCES dbo.Users(UserID),
    CurrentRole   NVARCHAR(20)  NOT NULL,
    RequestedRole NVARCHAR(20)  NOT NULL,
    Reason        NVARCHAR(500) NOT NULL,
    Comments      NVARCHAR(500) NULL,
    Status        NVARCHAR(10)  NOT NULL DEFAULT 'Pending' CHECK (Status IN ('Pending','Approved','Denied')),
    SubmittedAt   DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    ReviewedBy    INT NULL REFERENCES dbo.Users(UserID),
    ReviewedAt    DATETIME2 NULL,
    AdminNote     NVARCHAR(300) NULL
);

CREATE TABLE dbo.AuditLog (
    LogID      BIGINT IDENTITY(1,1) PRIMARY KEY,
    LogTime    DATETIME2 NOT NULL DEFAULT SYSDATETIME(),
    UserID     INT NULL,
    Action     NVARCHAR(40)  NOT NULL,
    ObjectName NVARCHAR(128) NULL,
    Outcome    NVARCHAR(20)  NOT NULL,           -- ALLOWED / BLOCKED / FAILED
    Details    NVARCHAR(500) NULL
);

CREATE TABLE dbo.PermissionMatrix (              -- documents + drives GRANT/DENY (script 3)
    ProcName SYSNAME     NOT NULL,
    RoleName NVARCHAR(30) NOT NULL,
    PRIMARY KEY (ProcName, RoleName)
);
GO

/* ---------- 4. HELPER FUNCTIONS ------------------------------------ */
CREATE FUNCTION dbo.fn_RoleClearance (@Role NVARCHAR(20)) RETURNS INT AS
BEGIN
    RETURN CASE @Role WHEN 'Admin' THEN 3 WHEN 'Instructor' THEN 2 WHEN 'TA' THEN 2
                      WHEN 'Student' THEN 1 WHEN 'Guest' THEN 0 ELSE 0 END;
END
GO
CREATE FUNCTION dbo.fn_RoleRank (@Role NVARCHAR(20)) RETURNS INT AS
BEGIN
    RETURN CASE @Role WHEN 'Guest' THEN 1 WHEN 'Student' THEN 2 WHEN 'TA' THEN 3
                      WHEN 'Instructor' THEN 4 WHEN 'Admin' THEN 5 ELSE 0 END;
END
GO
CREATE FUNCTION dbo.fn_PasswordOK (@P NVARCHAR(100)) RETURNS BIT AS
BEGIN
    RETURN CASE WHEN LEN(@P) >= 8
                 AND @P COLLATE Latin1_General_BIN LIKE '%[A-Z]%'
                 AND @P COLLATE Latin1_General_BIN LIKE '%[a-z]%'
                 AND @P LIKE '%[0-9]%' THEN 1 ELSE 0 END;
END
GO

/* ---------- 5. RESTRICTED / CLASSIFICATION-BASED VIEWS -------------
   Views filter on SESSION_CONTEXT, which is set ONLY by dbo.int_Auth
   after the session token has been validated.                         */

-- Unclassified (level 0): visible to every role including Guest
CREATE VIEW dbo.vw_Public_Courses AS
SELECT c.CourseID, c.CourseName, c.Description, c.PublicInfo
FROM dbo.Course c;
GO
-- Confidential (level 1): TA sees ONLY students of assigned courses, no DOB / phone / IDs
CREATE VIEW dbo.vw_StudentDirectory_Restricted AS
SELECT s.StudentID, s.FullName, s.Email, s.Department, c.CourseID, c.CourseName
FROM dbo.Student s
JOIN dbo.Enrollment e ON e.StudentID = s.StudentID
JOIN dbo.Course c     ON c.CourseID  = e.CourseID
WHERE CONVERT(NVARCHAR(20), SESSION_CONTEXT(N'Role')) = N'Admin'
   OR (CONVERT(NVARCHAR(20), SESSION_CONTEXT(N'Role')) = N'Instructor'
       AND c.InstructorID = CONVERT(INT, SESSION_CONTEXT(N'InstructorID')))
   OR (CONVERT(NVARCHAR(20), SESSION_CONTEXT(N'Role')) = N'TA'
       AND EXISTS (SELECT 1 FROM dbo.TA_Assignment t
                   WHERE t.UserID = CONVERT(INT, SESSION_CONTEXT(N'UserID')) AND t.CourseID = c.CourseID));
GO
-- Student: own attendance only
CREATE VIEW dbo.vw_Student_MyAttendance AS
SELECT a.AttendanceID, c.CourseName,
       CASE a.Status WHEN 1 THEN N'Present' ELSE N'Absent' END AS Status, a.DateRecorded
FROM dbo.Attendance a JOIN dbo.Course c ON c.CourseID = a.CourseID
WHERE a.StudentID = CONVERT(INT, SESSION_CONTEXT(N'StudentID'));
GO
-- Student: own PUBLISHED grades only (key must be open in caller's session)
CREATE VIEW dbo.vw_Student_PublishedGrades AS
SELECT g.GradeID, c.CourseName,
       CONVERT(DECIMAL(5,2), CONVERT(VARCHAR(20), DecryptByKey(g.GradeValueEnc))) AS GradeValue
FROM dbo.Grades g JOIN dbo.Course c ON c.CourseID = g.CourseID
WHERE g.IsPublished = 1
  AND g.StudentID = CONVERT(INT, SESSION_CONTEXT(N'StudentID'));
GO
-- Inference control: department aggregates only when group size >= 3
CREATE VIEW dbo.vw_Dept_Statistics AS
SELECT Department, COUNT(*) AS StudentCount
FROM dbo.Student
GROUP BY Department
HAVING COUNT(*) >= 3;
GO
PRINT 'Script 1 complete.';
