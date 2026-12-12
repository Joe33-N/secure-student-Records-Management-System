/* =====================================================================
   SRMS - Script 2 of 3 : Stored procedures
   int_*  = internal security primitives (NOT executable by any role)
   usp_*  = public API; every one validates the session token, the role,
            the MLS rule (No-Read-Up / No-Write-Down) and then works.
   All usp_* run EXECUTE AS OWNER: roles never touch tables directly.
   ===================================================================== */
USE SRMS_DB;
GO

/* ================= INTERNAL SECURITY PRIMITIVES ==================== */
CREATE PROCEDURE dbo.int_Log
    @UserID INT, @Action NVARCHAR(40), @Object NVARCHAR(128), @Outcome NVARCHAR(20), @Details NVARCHAR(500) = NULL
AS
BEGIN
    SET NOCOUNT ON;
    INSERT dbo.AuditLog(UserID, Action, ObjectName, Outcome, Details)
    VALUES (@UserID, @Action, @Object, @Outcome, @Details);
END
GO

/* Session + RBAC gate. Sets SESSION_CONTEXT used by the restricted views. */
CREATE PROCEDURE dbo.int_Auth
    @Token UNIQUEIDENTIFIER, @AllowedRoles NVARCHAR(100),
    @UserID INT OUTPUT, @Role NVARCHAR(20) OUTPUT, @Level INT OUTPUT,
    @StudentID INT OUTPUT, @InstructorID INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    -- wipe any context left on a pooled connection by a previous caller
    EXEC sp_set_session_context N'UserID', NULL;   EXEC sp_set_session_context N'Role', NULL;
    EXEC sp_set_session_context N'Level', NULL;    EXEC sp_set_session_context N'StudentID', NULL;
    EXEC sp_set_session_context N'InstructorID', NULL;

    SELECT @UserID = u.UserID, @Role = u.[Role], @Level = s.SessionLevel,
           @StudentID = u.StudentID, @InstructorID = u.InstructorID
    FROM dbo.Sessions s JOIN dbo.Users u ON u.UserID = s.UserID
    WHERE s.Token = @Token AND s.ExpiresAt > SYSDATETIME() AND u.IsActive = 1;

    IF @UserID IS NULL THROW 51001, 'Invalid or expired session. Please log in again.', 1;

    IF NOT EXISTS (SELECT 1 FROM STRING_SPLIT(@AllowedRoles, ',') WHERE LTRIM(RTRIM(value)) = @Role)
    BEGIN
        EXEC dbo.int_Log @UserID, 'RBAC', NULL, 'BLOCKED', @Role;
        THROW 51002, 'Access denied (RBAC): your role is not permitted to perform this operation.', 1;
    END

    UPDATE dbo.Sessions SET ExpiresAt = DATEADD(MINUTE, 30, SYSDATETIME()) WHERE Token = @Token;  -- sliding expiry
    EXEC sp_set_session_context N'UserID', @UserID;        EXEC sp_set_session_context N'Role', @Role;
    EXEC sp_set_session_context N'Level', @Level;          EXEC sp_set_session_context N'StudentID', @StudentID;
    EXEC sp_set_session_context N'InstructorID', @InstructorID;
END
GO

/* Bell-LaPadula simple security property: NO READ UP */
CREATE PROCEDURE dbo.int_CheckRead @Level INT, @Object SYSNAME, @UserID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @o INT = (SELECT LevelID FROM dbo.ObjectClassification WHERE ObjectName = @Object);
    IF @o IS NULL OR @Level < @o
    BEGIN
        DECLARE @m NVARCHAR(300) = CONCAT(N'MLS violation (No Read Up): session level ', @Level,
                                          N' cannot read ', @Object, N' (classified ', @o, N').');
        EXEC dbo.int_Log @UserID, 'MLS-READ', @Object, 'BLOCKED', @m;
        THROW 51003, @m, 1;
    END
END
GO

/* Bell-LaPadula *-property: NO WRITE DOWN.
   @UserOriginated = 1 for data typed by the user (profile, role request) - no classified source. */
CREATE PROCEDURE dbo.int_CheckWrite @Level INT, @Object SYSNAME, @UserOriginated BIT = 0, @UserID INT = NULL
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @o INT = (SELECT LevelID FROM dbo.ObjectClassification WHERE ObjectName = @Object);
    IF @o IS NULL THROW 51005, 'Unclassified object name.', 1;
    IF @UserOriginated = 0 AND @Level > @o
    BEGIN
        DECLARE @m NVARCHAR(300) = CONCAT(N'MLS violation (No Write Down): session level ', @Level,
                                          N' cannot write to ', @Object, N' (classified ', @o,
                                          N'). Log in with a session level <= ', @o, N' to modify it.');
        EXEC dbo.int_Log @UserID, 'MLS-WRITE', @Object, 'BLOCKED', @m;
        THROW 51004, @m, 1;
    END
END
GO

/* Row-scope check: course must belong to the caller */
CREATE PROCEDURE dbo.int_AssertCourse
    @Role NVARCHAR(20), @UserID INT, @StudentID INT, @InstructorID INT, @CourseID INT
AS
BEGIN
    SET NOCOUNT ON;
    IF NOT EXISTS (SELECT 1 FROM dbo.Course WHERE CourseID = @CourseID) THROW 51020, 'Course not found.', 1;
    IF @Role = 'Admin' RETURN;
    IF @Role = 'Instructor' AND EXISTS (SELECT 1 FROM dbo.Course WHERE CourseID = @CourseID AND InstructorID = @InstructorID) RETURN;
    IF @Role = 'TA' AND EXISTS (SELECT 1 FROM dbo.TA_Assignment WHERE UserID = @UserID AND CourseID = @CourseID) RETURN;
    IF @Role = 'Student' AND EXISTS (SELECT 1 FROM dbo.Enrollment WHERE StudentID = @StudentID AND CourseID = @CourseID) RETURN;
    EXEC dbo.int_Log @UserID, 'SCOPE', 'Course', 'BLOCKED', 'Course not assigned to caller';
    THROW 51021, 'Access denied: this course is not assigned to you.', 1;
END
GO

CREATE PROCEDURE dbo.int_CreateStudent
    @FullName NVARCHAR(100), @Email NVARCHAR(100), @Phone NVARCHAR(20), @DOB DATE, @Dept NVARCHAR(50), @NewID INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON;
    SET @NewID = NEXT VALUE FOR dbo.seq_StudentID;
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    INSERT dbo.Student(StudentID, StudentIDEnc, FullName, Email, PhoneEnc, DOB, Department)
    VALUES (@NewID, EncryptByKey(KEY_GUID('SRMS_SymKey'), CONVERT(VARCHAR(20), @NewID)), @FullName, @Email,
            CASE WHEN @Phone IS NULL THEN NULL ELSE EncryptByKey(KEY_GUID('SRMS_SymKey'), @Phone) END, @DOB, @Dept);
    CLOSE SYMMETRIC KEY SRMS_SymKey;
END
GO

/* Salted SHA2-512 hash, then AES-256 encrypted before storage */
CREATE PROCEDURE dbo.int_SetPassword @UserID INT, @Password NVARCHAR(100)
AS
BEGIN
    SET NOCOUNT ON;
    IF dbo.fn_PasswordOK(@Password) = 0
        THROW 51030, 'Password must be at least 8 characters and contain an upper-case letter, a lower-case letter and a digit.', 1;
    DECLARE @salt VARBINARY(16) = CRYPT_GEN_RANDOM(16);
    DECLARE @hash VARBINARY(64) = HASHBYTES('SHA2_512', @salt + CAST(@Password AS VARBINARY(200)));
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    UPDATE dbo.Users SET Salt = @salt, PasswordEnc = EncryptByKey(KEY_GUID('SRMS_SymKey'), @hash), FailedAttempts = 0, LockedUntil = NULL
    WHERE UserID = @UserID;
    CLOSE SYMMETRIC KEY SRMS_SymKey;
END
GO

CREATE PROCEDURE dbo.int_CreateUser
    @Username NVARCHAR(50), @Password NVARCHAR(100), @Role NVARCHAR(20), @FullName NVARCHAR(100),
    @Email NVARCHAR(100), @StudentID INT = NULL, @InstructorID INT = NULL, @Dept NVARCHAR(50) = NULL,
    @NewUserID INT OUTPUT
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    IF @Role NOT IN ('Admin','Instructor','TA','Student','Guest') THROW 51031, 'Invalid role.', 1;
    IF LEN(LTRIM(RTRIM(@Username))) < 3 THROW 51032, 'Username must be at least 3 characters.', 1;
    IF dbo.fn_PasswordOK(@Password) = 0
        THROW 51030, 'Password must be at least 8 characters and contain an upper-case letter, a lower-case letter and a digit.', 1;
    DECLARE @h VARBINARY(32) = HASHBYTES('SHA2_256', LOWER(@Username));
    IF EXISTS (SELECT 1 FROM dbo.Users WHERE UsernameHash = @h) THROW 51033, 'Username already exists.', 1;

    SET @Dept = ISNULL(NULLIF(LTRIM(RTRIM(@Dept)), N''), N'Undeclared');
    BEGIN TRAN;
    IF @Role IN ('Student','TA') AND @StudentID IS NULL
        EXEC dbo.int_CreateStudent @FullName, @Email, NULL, '2000-01-01', @Dept, @StudentID OUTPUT;
    IF @Role = 'Instructor' AND @InstructorID IS NULL
    BEGIN
        INSERT dbo.Instructor(FullName, Email) VALUES (@FullName, @Email);
        SET @InstructorID = SCOPE_IDENTITY();
    END
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    INSERT dbo.Users(UsernameEnc, UsernameHash, Salt, PasswordEnc, [Role], ClearanceLevel, FullName, Email, StudentID, InstructorID)
    VALUES (EncryptByKey(KEY_GUID('SRMS_SymKey'), @Username), @h, CRYPT_GEN_RANDOM(16), 0x00, @Role,
            dbo.fn_RoleClearance(@Role), @FullName, @Email, @StudentID, @InstructorID);
    SET @NewUserID = SCOPE_IDENTITY();
    CLOSE SYMMETRIC KEY SRMS_SymKey;
    EXEC dbo.int_SetPassword @NewUserID, @Password;
    COMMIT;
END
GO

/* Role change: only called after the Admin authorisation checks */
CREATE PROCEDURE dbo.int_ApplyRole @UserID INT, @NewRole NVARCHAR(20)
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @sid INT, @iid INT, @name NVARCHAR(100), @mail NVARCHAR(100);
    SELECT @sid = StudentID, @iid = InstructorID, @name = FullName, @mail = Email FROM dbo.Users WHERE UserID = @UserID;
    SET @mail = ISNULL(@mail, N'n/a@srms.local');
    IF @NewRole IN ('Student','TA') AND @sid IS NULL
        EXEC dbo.int_CreateStudent @name, @mail, NULL, '2000-01-01', N'Undeclared', @sid OUTPUT;
    IF @NewRole = 'Instructor' AND @iid IS NULL
    BEGIN
        INSERT dbo.Instructor(FullName, Email) VALUES (@name, @mail);
        SET @iid = SCOPE_IDENTITY();
    END
    UPDATE dbo.Users SET [Role] = @NewRole, ClearanceLevel = dbo.fn_RoleClearance(@NewRole), StudentID = @sid, InstructorID = @iid
    WHERE UserID = @UserID;
    IF @NewRole <> 'TA' DELETE dbo.TA_Assignment WHERE UserID = @UserID;
    DELETE dbo.Sessions WHERE UserID = @UserID;        -- force re-login with the new privileges
END
GO

/* ======================= AUTHENTICATION ============================ */
CREATE PROCEDURE dbo.usp_Login @Username NVARCHAR(50), @Password NVARCHAR(100), @RequestedLevel INT = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @h VARBINARY(32) = HASHBYTES('SHA2_256', LOWER(@Username));
    DECLARE @uid INT, @salt VARBINARY(16), @pw VARBINARY(512), @role NVARCHAR(20), @lvl INT, @act BIT,
            @fail INT, @lock DATETIME, @name NVARCHAR(100), @sid INT, @iid INT;
    SELECT @uid = UserID, @salt = Salt, @pw = PasswordEnc, @role = [Role], @lvl = ClearanceLevel, @act = IsActive,
           @fail = FailedAttempts, @lock = LockedUntil, @name = FullName, @sid = StudentID, @iid = InstructorID
    FROM dbo.Users WHERE UsernameHash = @h;

    IF @uid IS NULL OR @act = 0
    BEGIN
        EXEC dbo.int_Log NULL, 'LOGIN', 'Users', 'FAILED', 'Unknown or disabled account';
        WAITFOR DELAY '00:00:01';
        THROW 51010, 'Invalid username or password.', 1;
    END
    IF @lock IS NOT NULL AND @lock > GETDATE()
    BEGIN
        EXEC dbo.int_Log @uid, 'LOGIN', 'Users', 'BLOCKED', 'Account locked';
        THROW 51011, 'Account temporarily locked after repeated failures. Try again in a few minutes.', 1;
    END

    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    DECLARE @stored VARBINARY(64) = CONVERT(VARBINARY(64), DecryptByKey(@pw));
    CLOSE SYMMETRIC KEY SRMS_SymKey;

    IF @stored IS NULL OR @stored <> HASHBYTES('SHA2_512', @salt + CAST(@Password AS VARBINARY(200)))
    BEGIN
        UPDATE dbo.Users SET FailedAttempts = @fail + 1,
               LockedUntil = CASE WHEN @fail + 1 >= 5 THEN DATEADD(MINUTE, 5, GETDATE()) ELSE LockedUntil END
        WHERE UserID = @uid;
        EXEC dbo.int_Log @uid, 'LOGIN', 'Users', 'FAILED', 'Wrong password';
        WAITFOR DELAY '00:00:01';
        THROW 51010, 'Invalid username or password.', 1;
    END

    DECLARE @sl INT = ISNULL(@RequestedLevel, @lvl);
    IF @sl < 0 OR @sl > @lvl THROW 51012, 'Requested session level exceeds your clearance.', 1;

    DELETE dbo.Sessions WHERE ExpiresAt < SYSDATETIME();
    DECLARE @tok UNIQUEIDENTIFIER = CAST(CRYPT_GEN_RANDOM(16) AS UNIQUEIDENTIFIER);
    INSERT dbo.Sessions(Token, UserID, SessionLevel, ExpiresAt) VALUES (@tok, @uid, @sl, DATEADD(MINUTE, 30, SYSDATETIME()));
    UPDATE dbo.Users SET FailedAttempts = 0, LockedUntil = NULL WHERE UserID = @uid;
    EXEC dbo.int_Log @uid, 'LOGIN', 'Users', 'ALLOWED', @role;

    SELECT @tok AS Token, @uid AS UserID, @role AS [Role], @lvl AS ClearanceLevel, @sl AS SessionLevel,
           @name AS FullName, @sid AS StudentID, @iid AS InstructorID;
END
GO

CREATE PROCEDURE dbo.usp_Logout @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT = (SELECT UserID FROM dbo.Sessions WHERE Token = @Token);
    DELETE dbo.Sessions WHERE Token = @Token;
    IF @uid IS NOT NULL EXEC dbo.int_Log @uid, 'LOGOUT', 'Users', 'ALLOWED';
END
GO

/* ======================= COURSES / PROFILE ========================= */
CREATE PROCEDURE dbo.usp_PublicCourses @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student,Guest', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    IF @role = 'Guest'
        SELECT CourseID, CourseName, PublicInfo FROM dbo.vw_Public_Courses ORDER BY CourseName;   -- guests: public info only
    ELSE
        SELECT CourseID, CourseName, Description, PublicInfo FROM dbo.vw_Public_Courses ORDER BY CourseName;
END
GO

CREATE PROCEDURE dbo.usp_MyCourses @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    SELECT c.CourseID, c.CourseName FROM dbo.Course c
    WHERE @role = 'Admin'
       OR (@role = 'Instructor' AND c.InstructorID = @iid)
       OR (@role = 'TA' AND EXISTS (SELECT 1 FROM dbo.TA_Assignment t WHERE t.UserID = @uid AND t.CourseID = c.CourseID))
       OR (@role = 'Student' AND EXISTS (SELECT 1 FROM dbo.Enrollment e WHERE e.StudentID = @sid AND e.CourseID = c.CourseID))
    ORDER BY c.CourseName;
END
GO

CREATE PROCEDURE dbo.usp_MyProfile @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Student', @uid;                 -- profiles are Confidential
    IF @role = 'Admin'
        SELECT FullName, Email, CAST(NULL AS NVARCHAR(20)) AS Phone, CAST(NULL AS DATE) AS DOB,
               CAST(NULL AS NVARCHAR(50)) AS Department, @role AS [Role], ClearanceLevel, @lvl AS SessionLevel,
               CAST(UserID AS NVARCHAR(20)) AS RefID
        FROM dbo.Users WHERE UserID = @uid;
    ELSE IF @role = 'Instructor'
        SELECT FullName, Email, CAST(NULL AS NVARCHAR(20)) AS Phone, CAST(NULL AS DATE) AS DOB,
               CAST(NULL AS NVARCHAR(50)) AS Department, @role AS [Role], ClearanceLevel, @lvl AS SessionLevel,
               CAST(InstructorID AS NVARCHAR(20)) AS RefID
        FROM dbo.Instructor WHERE InstructorID = @iid;
    ELSE
    BEGIN
        OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
        SELECT FullName, Email, CONVERT(NVARCHAR(20), DecryptByKey(PhoneEnc)) AS Phone, DOB, Department,
               @role AS [Role], (SELECT ClearanceLevel FROM dbo.Users WHERE UserID = @uid) AS ClearanceLevel,
               @lvl AS SessionLevel, CONVERT(VARCHAR(20), DecryptByKey(StudentIDEnc)) AS RefID
        FROM dbo.Student WHERE StudentID = @sid;
        CLOSE SYMMETRIC KEY SRMS_SymKey;
    END
END
GO

CREATE PROCEDURE dbo.usp_UpdateMyProfile @Token UNIQUEIDENTIFIER, @Email NVARCHAR(100), @Phone NVARCHAR(20) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Student', 1, @uid;             -- user-originated data (exempt from NWD)
    IF @Email IS NULL OR @Email NOT LIKE '_%@_%._%' THROW 51050, 'Invalid e-mail address.', 1;
    IF @Phone IS NOT NULL AND (LEN(@Phone) > 20 OR @Phone LIKE '%[^0-9+ -]%') THROW 51051, 'Invalid phone number.', 1;

    IF @role = 'Admin' UPDATE dbo.Users SET Email = @Email WHERE UserID = @uid;
    ELSE IF @role = 'Instructor'
    BEGIN
        UPDATE dbo.Instructor SET Email = @Email WHERE InstructorID = @iid;
        UPDATE dbo.Users SET Email = @Email WHERE UserID = @uid;
    END
    ELSE
    BEGIN
        OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
        UPDATE dbo.Student SET Email = @Email,
               PhoneEnc = CASE WHEN @Phone IS NULL OR @Phone = N'' THEN PhoneEnc ELSE EncryptByKey(KEY_GUID('SRMS_SymKey'), @Phone) END
        WHERE StudentID = @sid;
        CLOSE SYMMETRIC KEY SRMS_SymKey;
        UPDATE dbo.Users SET Email = @Email WHERE UserID = @uid;
    END
    EXEC dbo.int_Log @uid, 'PROFILE-EDIT', 'Student', 'ALLOWED';
    SELECT N'Profile updated.' AS Result;
END
GO

/* =========== CONFIDENTIAL: rosters / restricted directory ========== */
CREATE PROCEDURE dbo.usp_StudentDirectory @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Student', @uid;
    SELECT StudentID, FullName, Email, Department, CourseName
    FROM dbo.vw_StudentDirectory_Restricted ORDER BY CourseName, FullName;
END
GO

CREATE PROCEDURE dbo.usp_CourseRoster @Token UNIQUEIDENTIFIER, @CourseID INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Student', @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    SELECT s.StudentID, s.FullName, s.Department
    FROM dbo.Enrollment e JOIN dbo.Student s ON s.StudentID = e.StudentID
    WHERE e.CourseID = @CourseID ORDER BY s.FullName;
END
GO

/* ============================ GRADES (SECRET) ====================== */
CREATE PROCEDURE dbo.usp_GradesForCourse @Token UNIQUEIDENTIFIER, @CourseID INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Grades', @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    SELECT e.StudentID, s.FullName, g.GradeID,
           CONVERT(DECIMAL(5,2), CONVERT(VARCHAR(20), DecryptByKey(g.GradeValueEnc))) AS GradeValue,
           g.IsPublished,
           CASE WHEN @role = 'Instructor' THEN g.DateEntered END AS DateEntered   -- instructor-only column
    FROM dbo.Enrollment e
    JOIN dbo.Student s ON s.StudentID = e.StudentID
    LEFT JOIN dbo.Grades g ON g.StudentID = e.StudentID AND g.CourseID = e.CourseID
    WHERE e.CourseID = @CourseID ORDER BY s.FullName;
    CLOSE SYMMETRIC KEY SRMS_SymKey;
    EXEC dbo.int_Log @uid, 'GRADES-VIEW', 'Grades', 'ALLOWED', @CourseID;
END
GO

CREATE PROCEDURE dbo.usp_SaveGrade @Token UNIQUEIDENTIFIER, @StudentID INT, @CourseID INT, @Value DECIMAL(5,2)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Grades', 0, @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    IF @Value IS NULL OR @Value < 0 OR @Value > 100 THROW 51040, 'Grade must be between 0 and 100.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Enrollment WHERE StudentID = @StudentID AND CourseID = @CourseID)
        THROW 51041, 'Student is not enrolled in this course.', 1;

    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    IF EXISTS (SELECT 1 FROM dbo.Grades WHERE StudentID = @StudentID AND CourseID = @CourseID)
        UPDATE dbo.Grades
        SET GradeValueEnc = EncryptByKey(KEY_GUID('SRMS_SymKey'), CONVERT(VARCHAR(20), @Value)),
            DateEntered = GETDATE(), EnteredBy = @uid, IsPublished = 0
        WHERE StudentID = @StudentID AND CourseID = @CourseID;
    ELSE
        INSERT dbo.Grades(StudentID, StudentIDEnc, CourseID, GradeValueEnc, EnteredBy)
        VALUES (@StudentID, EncryptByKey(KEY_GUID('SRMS_SymKey'), CONVERT(VARCHAR(20), @StudentID)), @CourseID,
                EncryptByKey(KEY_GUID('SRMS_SymKey'), CONVERT(VARCHAR(20), @Value)), @uid);
    CLOSE SYMMETRIC KEY SRMS_SymKey;
    EXEC dbo.int_Log @uid, 'GRADE-SAVE', 'Grades', 'ALLOWED', @StudentID;
    SELECT N'Grade saved (AES-256 encrypted).' AS Result;
END
GO

/* Controlled declassification: a trusted subject (Instructor) releases ONE
   student's own grade to that student. Fully audited.                    */
CREATE PROCEDURE dbo.usp_PublishGrade @Token UNIQUEIDENTIFIER, @GradeID INT, @Publish BIT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Grades', 0, @uid;
    DECLARE @cid INT = (SELECT CourseID FROM dbo.Grades WHERE GradeID = @GradeID);
    IF @cid IS NULL THROW 51042, 'Grade not found.', 1;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @cid;
    UPDATE dbo.Grades SET IsPublished = @Publish WHERE GradeID = @GradeID;
    EXEC dbo.int_Log @uid, 'DECLASSIFY', 'Grades', 'ALLOWED', @GradeID;
    SELECT CASE WHEN @Publish = 1 THEN N'Grade published to the student.' ELSE N'Grade withdrawn.' END AS Result;
END
GO

CREATE PROCEDURE dbo.usp_MyGrades @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Student', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    SELECT CourseName, GradeValue FROM dbo.vw_Student_PublishedGrades ORDER BY CourseName;
    CLOSE SYMMETRIC KEY SRMS_SymKey;
    EXEC dbo.int_Log @uid, 'OWN-RELEASE', 'Grades', 'ALLOWED', 'Published grades only';
END
GO

/* ========================= ATTENDANCE (SECRET) ===================== */
CREATE PROCEDURE dbo.usp_AttendanceForCourse @Token UNIQUEIDENTIFIER, @CourseID INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Attendance', @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    SELECT a.AttendanceID, a.StudentID, s.FullName,
           CASE a.Status WHEN 1 THEN N'Present' ELSE N'Absent' END AS Status, a.DateRecorded
    FROM dbo.Attendance a JOIN dbo.Student s ON s.StudentID = a.StudentID
    WHERE a.CourseID = @CourseID ORDER BY a.DateRecorded DESC, s.FullName;
END
GO

CREATE PROCEDURE dbo.usp_RecordAttendance
    @Token UNIQUEIDENTIFIER, @StudentID INT, @CourseID INT, @Present BIT, @Date DATE = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Attendance', 0, @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    IF NOT EXISTS (SELECT 1 FROM dbo.Enrollment WHERE StudentID = @StudentID AND CourseID = @CourseID)
        THROW 51043, 'Student is not enrolled in this course.', 1;
    SET @Date = ISNULL(@Date, CAST(GETDATE() AS DATE));
    IF @Date > CAST(GETDATE() AS DATE) THROW 51044, 'Attendance cannot be recorded for a future date.', 1;

    IF EXISTS (SELECT 1 FROM dbo.Attendance WHERE StudentID = @StudentID AND CourseID = @CourseID AND CAST(DateRecorded AS DATE) = @Date)
        UPDATE dbo.Attendance SET Status = @Present, RecordedBy = @uid
        WHERE StudentID = @StudentID AND CourseID = @CourseID AND CAST(DateRecorded AS DATE) = @Date;
    ELSE
        INSERT dbo.Attendance(StudentID, CourseID, Status, DateRecorded, RecordedBy)
        VALUES (@StudentID, @CourseID, @Present, CAST(@Date AS DATETIME), @uid);
    EXEC dbo.int_Log @uid, 'ATTENDANCE-SAVE', 'Attendance', 'ALLOWED', @StudentID;
    SELECT N'Attendance saved.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_MyAttendance @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Student,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    SELECT CourseName, Status, DateRecorded FROM dbo.vw_Student_MyAttendance ORDER BY DateRecorded DESC;
    EXEC dbo.int_Log @uid, 'OWN-RELEASE', 'Attendance', 'ALLOWED', 'Own records only';
END
GO

/* ===================== INFERENCE CONTROL =========================== */
/* Query-set-size control: result released only if the query set has >= 3
   members AND its complement has >= 3 (or the query set is the whole class).
   Prevents tracker / differencing attacks that isolate one individual.     */
CREATE PROCEDURE dbo.usp_StatsGrades @Token UNIQUEIDENTIFIER, @CourseID INT, @Department NVARCHAR(50) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Grades', @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    IF @Department = N'' SET @Department = NULL;

    DECLARE @k INT = 3, @TotalN INT, @SetN INT, @avg DECIMAL(6,2);
    SELECT @TotalN = COUNT(*) FROM dbo.Grades WHERE CourseID = @CourseID;
    SELECT @SetN = COUNT(*) FROM dbo.Grades g JOIN dbo.Student s ON s.StudentID = g.StudentID
    WHERE g.CourseID = @CourseID AND (@Department IS NULL OR s.Department = @Department);

    IF @SetN < @k OR (@SetN < @TotalN AND @TotalN - @SetN < @k)
    BEGIN
        EXEC dbo.int_Log @uid, 'INFERENCE', 'Grades', 'BLOCKED', @Department;
        SELECT N'BLOCKED' AS Status,
               N'Inference control: the query set must contain at least 3 students and so must its complement.' AS Message,
               CAST(NULL AS INT) AS GroupSize, CAST(NULL AS DECIMAL(6,2)) AS AverageGrade;
        RETURN;
    END
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    SELECT @avg = AVG(CONVERT(DECIMAL(5,2), CONVERT(VARCHAR(20), DecryptByKey(g.GradeValueEnc))))
    FROM dbo.Grades g JOIN dbo.Student s ON s.StudentID = g.StudentID
    WHERE g.CourseID = @CourseID AND (@Department IS NULL OR s.Department = @Department);
    CLOSE SYMMETRIC KEY SRMS_SymKey;
    EXEC dbo.int_Log @uid, 'INFERENCE', 'Grades', 'ALLOWED', @Department;
    SELECT N'OK' AS Status, N'Aggregate released (group size >= 3).' AS Message, @SetN AS GroupSize, @avg AS AverageGrade;
END
GO

CREATE PROCEDURE dbo.usp_StatsAttendance @Token UNIQUEIDENTIFIER, @CourseID INT, @Department NVARCHAR(50) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    -- students receive only inference-controlled aggregates (statistical release), never raw Secret rows
    IF @role <> 'Student' EXEC dbo.int_CheckRead @lvl, 'Attendance', @uid;
    EXEC dbo.int_AssertCourse @role, @uid, @sid, @iid, @CourseID;
    IF @Department = N'' SET @Department = NULL;

    DECLARE @k INT = 3, @TotalN INT, @SetN INT, @rate DECIMAL(5,2);
    SELECT @TotalN = COUNT(DISTINCT StudentID) FROM dbo.Attendance WHERE CourseID = @CourseID;
    SELECT @SetN = COUNT(DISTINCT a.StudentID) FROM dbo.Attendance a JOIN dbo.Student s ON s.StudentID = a.StudentID
    WHERE a.CourseID = @CourseID AND (@Department IS NULL OR s.Department = @Department);

    IF @SetN < @k OR (@SetN < @TotalN AND @TotalN - @SetN < @k)
    BEGIN
        EXEC dbo.int_Log @uid, 'INFERENCE', 'Attendance', 'BLOCKED', @Department;
        SELECT N'BLOCKED' AS Status,
               N'Inference control: the query set must contain at least 3 students and so must its complement.' AS Message,
               CAST(NULL AS INT) AS GroupSize, CAST(NULL AS DECIMAL(5,2)) AS AttendanceRatePercent;
        RETURN;
    END
    SELECT @rate = 100.0 * SUM(CAST(a.Status AS INT)) / COUNT(*)
    FROM dbo.Attendance a JOIN dbo.Student s ON s.StudentID = a.StudentID
    WHERE a.CourseID = @CourseID AND (@Department IS NULL OR s.Department = @Department);
    EXEC dbo.int_Log @uid, 'INFERENCE', 'Attendance', 'ALLOWED', @Department;
    SELECT N'OK' AS Status, N'Aggregate released (group size >= 3).' AS Message, @SetN AS GroupSize, @rate AS AttendanceRatePercent;
END
GO

CREATE PROCEDURE dbo.usp_DeptStatistics @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    SELECT Department, StudentCount FROM dbo.vw_Dept_Statistics ORDER BY Department;   -- HAVING COUNT(*) >= 3
END
GO

/* ========================== FLOW CONTROL =========================== */
CREATE PROCEDURE dbo.usp_FlowTransfer @Token UNIQUEIDENTIFIER, @Source SYSNAME, @Dest SYSNAME
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    DECLARE @s INT = (SELECT LevelID FROM dbo.ObjectClassification WHERE ObjectName = @Source);
    DECLARE @d INT = (SELECT LevelID FROM dbo.ObjectClassification WHERE ObjectName = @Dest);
    IF @s IS NULL OR @d IS NULL THROW 51060, 'Unknown source or destination object.', 1;

    DECLARE @status NVARCHAR(10), @msg NVARCHAR(300);
    IF @lvl < @s
        SELECT @status = N'BLOCKED', @msg = N'No Read Up: your session level is below the source classification.';
    ELSE IF @d < @s
        SELECT @status = N'BLOCKED', @msg = CONCAT(N'Illegal down-flow: ', @Source, N' (level ', @s, N') -> ', @Dest, N' (level ', @d, N').');
    ELSE
        SELECT @status = N'ALLOWED', @msg = N'Flow is upward or lateral - permitted.';

    EXEC dbo.int_Log @uid, 'FLOW', @Source, @status, @Dest;
    SELECT @status AS Status, @msg AS Message, @s AS SourceLevel, @d AS DestinationLevel;
END
GO

-- The GUI reports every blocked copy / export / print-screen attempt here
CREATE PROCEDURE dbo.usp_FlowLogClientBlock @Token UNIQUEIDENTIFIER, @Action NVARCHAR(40), @ObjectName NVARCHAR(128)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin,Instructor,TA,Student,Guest', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    DECLARE @a NVARCHAR(40) = CONCAT(N'GUI-', LEFT(@Action, 30));
    EXEC dbo.int_Log @uid, @a, @ObjectName, 'BLOCKED', 'Blocked by GUI flow control';
END
GO

/* ===================== PART B : ROLE REQUESTS ====================== */
CREATE PROCEDURE dbo.usp_RoleRequestSubmit
    @Token UNIQUEIDENTIFIER, @RequestedRole NVARCHAR(20), @Reason NVARCHAR(500), @Comments NVARCHAR(500) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Guest,Student,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'RoleRequests', 1, @uid;
    IF @RequestedRole NOT IN ('Student','TA','Instructor') THROW 51070, 'You can only request Student, TA or Instructor.', 1;
    IF dbo.fn_RoleRank(@RequestedRole) <= dbo.fn_RoleRank(@role) THROW 51071, 'The requested role must be higher than your current role.', 1;
    IF LEN(LTRIM(RTRIM(ISNULL(@Reason, N'')))) < 10 THROW 51072, 'Please provide a justification (at least 10 characters).', 1;
    IF EXISTS (SELECT 1 FROM dbo.RoleRequests WHERE UserID = @uid AND Status = 'Pending')
        THROW 51073, 'You already have a pending request.', 1;

    INSERT dbo.RoleRequests(UserID, CurrentRole, RequestedRole, Reason, Comments)
    VALUES (@uid, @role, @RequestedRole, @Reason, @Comments);     -- status = Pending, timestamp + user recorded
    EXEC dbo.int_Log @uid, 'ROLE-REQUEST', 'RoleRequests', 'ALLOWED', @RequestedRole;
    SELECT N'Request submitted. An administrator will review it. Your role has NOT changed.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_MyRoleRequests @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Guest,Student,TA', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    SELECT RequestID, CurrentRole, RequestedRole, Status, SubmittedAt, AdminNote
    FROM dbo.RoleRequests WHERE UserID = @uid ORDER BY SubmittedAt DESC;
END
GO

CREATE PROCEDURE dbo.usp_AdminPendingRequests @Token UNIQUEIDENTIFIER, @PendingOnly BIT = 1
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Users', @uid;
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    SELECT r.RequestID, CONVERT(NVARCHAR(50), DecryptByKey(u.UsernameEnc)) AS Username,
           r.CurrentRole, r.RequestedRole, r.Reason, r.Comments, r.SubmittedAt, r.Status, r.AdminNote
    FROM dbo.RoleRequests r JOIN dbo.Users u ON u.UserID = r.UserID
    WHERE @PendingOnly = 0 OR r.Status = 'Pending'
    ORDER BY r.SubmittedAt;
    CLOSE SYMMETRIC KEY SRMS_SymKey;
END
GO

CREATE PROCEDURE dbo.usp_AdminResolveRequest @Token UNIQUEIDENTIFIER, @RequestID INT, @Approve BIT, @AdminNote NVARCHAR(300) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON; SET XACT_ABORT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Users', @uid;
    EXEC dbo.int_CheckWrite @lvl, 'Users', 1, @uid;

    DECLARE @target INT, @cur NVARCHAR(20), @new NVARCHAR(20);
    SELECT @target = UserID, @cur = CurrentRole, @new = RequestedRole FROM dbo.RoleRequests WHERE RequestID = @RequestID AND Status = 'Pending';
    IF @target IS NULL THROW 51074, 'Request not found or already processed.', 1;
    IF @target = @uid THROW 51075, 'You cannot resolve your own request.', 1;

    BEGIN TRAN;
    UPDATE dbo.RoleRequests
    SET Status = CASE WHEN @Approve = 1 THEN 'Approved' ELSE 'Denied' END,
        ReviewedBy = @uid, ReviewedAt = SYSDATETIME(), AdminNote = @AdminNote
    WHERE RequestID = @RequestID AND Status = 'Pending';
    IF @@ROWCOUNT = 0 THROW 51074, 'Request was already processed.', 1;
    IF @Approve = 1
    BEGIN
        IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserID = @target AND [Role] = @cur)
            THROW 51076, 'The user''s role changed since the request was submitted.', 1;
        EXEC dbo.int_ApplyRole @target, @new;                       -- Users.Role updated ONLY here
    END
    COMMIT;
    EXEC dbo.int_Log @uid, 'ROLE-REQUEST-RESOLVE', 'Users', 'ALLOWED', @RequestID;
    SELECT CASE WHEN @Approve = 1 THEN N'Request approved: role updated.' ELSE N'Request denied: role unchanged.' END AS Result;
END
GO

/* ======================== ADMIN: USER MANAGEMENT =================== */
CREATE PROCEDURE dbo.usp_AdminListUsers @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'Users', @uid;
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    SELECT UserID, CONVERT(NVARCHAR(50), DecryptByKey(UsernameEnc)) AS Username, [Role], ClearanceLevel,
           FullName, Email, IsActive, LockedUntil
    FROM dbo.Users ORDER BY UserID;
    CLOSE SYMMETRIC KEY SRMS_SymKey;
END
GO

CREATE PROCEDURE dbo.usp_AdminCreateUser
    @Token UNIQUEIDENTIFIER, @Username NVARCHAR(50), @Password NVARCHAR(100), @Role NVARCHAR(20),
    @FullName NVARCHAR(100), @Email NVARCHAR(100), @Department NVARCHAR(50) = NULL
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @callerRole NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @callerRole OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Users', 1, @uid;
    IF @Email IS NULL OR @Email NOT LIKE '_%@_%._%' THROW 51050, 'Invalid e-mail address.', 1;
    DECLARE @new INT;
    EXEC dbo.int_CreateUser @Username, @Password, @Role, @FullName, @Email, NULL, NULL, @Department, @new OUTPUT;
    EXEC dbo.int_Log @uid, 'USER-CREATE', 'Users', 'ALLOWED', @new;
    SELECT N'User created.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_AdminChangeRole @Token UNIQUEIDENTIFIER, @UserID INT, @NewRole NVARCHAR(20)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Users', 1, @uid;
    IF @NewRole NOT IN ('Admin','Instructor','TA','Student','Guest') THROW 51031, 'Invalid role.', 1;
    IF @UserID = @uid THROW 51077, 'You cannot change your own role.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserID = @UserID) THROW 51078, 'User not found.', 1;
    EXEC dbo.int_ApplyRole @UserID, @NewRole;
    EXEC dbo.int_Log @uid, 'ROLE-CHANGE', 'Users', 'ALLOWED', @UserID;
    SELECT N'Role updated.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_AdminSetActive @Token UNIQUEIDENTIFIER, @UserID INT, @Active BIT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Users', 1, @uid;
    IF @UserID = @uid THROW 51077, 'You cannot deactivate your own account.', 1;
    UPDATE dbo.Users SET IsActive = @Active WHERE UserID = @UserID;
    IF @Active = 0 DELETE dbo.Sessions WHERE UserID = @UserID;
    EXEC dbo.int_Log @uid, 'USER-ACTIVE', 'Users', 'ALLOWED', @UserID;
    SELECT N'Account status updated.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_AdminResetPassword @Token UNIQUEIDENTIFIER, @UserID INT, @NewPassword NVARCHAR(100)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Users', 1, @uid;
    EXEC dbo.int_SetPassword @UserID, @NewPassword;
    DELETE dbo.Sessions WHERE UserID = @UserID;
    EXEC dbo.int_Log @uid, 'PASSWORD-RESET', 'Users', 'ALLOWED', @UserID;
    SELECT N'Password reset.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_AdminAssignTA @Token UNIQUEIDENTIFIER, @UserID INT, @CourseID INT
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'Users', 1, @uid;
    IF NOT EXISTS (SELECT 1 FROM dbo.Users WHERE UserID = @UserID AND [Role] = 'TA') THROW 51079, 'Target user is not a TA.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.Course WHERE CourseID = @CourseID) THROW 51020, 'Course not found.', 1;
    IF NOT EXISTS (SELECT 1 FROM dbo.TA_Assignment WHERE UserID = @UserID AND CourseID = @CourseID)
        INSERT dbo.TA_Assignment(UserID, CourseID) VALUES (@UserID, @CourseID);
    EXEC dbo.int_Log @uid, 'TA-ASSIGN', 'Course', 'ALLOWED', @UserID;
    SELECT N'TA assigned to course.' AS Result;
END
GO

CREATE PROCEDURE dbo.usp_AdminAuditLog @Token UNIQUEIDENTIFIER, @TopN INT = 200
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'AuditLog', @uid;
    OPEN SYMMETRIC KEY SRMS_SymKey DECRYPTION BY CERTIFICATE SRMS_Cert;
    SELECT TOP (@TopN) l.LogID, l.LogTime, CONVERT(NVARCHAR(50), DecryptByKey(u.UsernameEnc)) AS Username,
           l.Action, l.ObjectName, l.Outcome, l.Details
    FROM dbo.AuditLog l LEFT JOIN dbo.Users u ON u.UserID = l.UserID
    ORDER BY l.LogID DESC;
    CLOSE SYMMETRIC KEY SRMS_SymKey;
END
GO

/* ===================== TOP SECRET: DISCIPLINARY ==================== */
CREATE PROCEDURE dbo.usp_DisciplinaryList @Token UNIQUEIDENTIFIER
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckRead @lvl, 'DisciplinaryRecords', @uid;
    SELECT d.RecordID, d.StudentID, s.FullName, d.Details, d.DateRecorded
    FROM dbo.DisciplinaryRecords d JOIN dbo.Student s ON s.StudentID = d.StudentID ORDER BY d.DateRecorded DESC;
END
GO

CREATE PROCEDURE dbo.usp_DisciplinaryAdd @Token UNIQUEIDENTIFIER, @StudentID INT, @Details NVARCHAR(500)
WITH EXECUTE AS OWNER
AS
BEGIN
    SET NOCOUNT ON;
    DECLARE @uid INT, @role NVARCHAR(20), @lvl INT, @sid INT, @iid INT;
    EXEC dbo.int_Auth @Token, 'Admin', @uid OUTPUT, @role OUTPUT, @lvl OUTPUT, @sid OUTPUT, @iid OUTPUT;
    EXEC dbo.int_CheckWrite @lvl, 'DisciplinaryRecords', 0, @uid;
    IF NOT EXISTS (SELECT 1 FROM dbo.Student WHERE StudentID = @StudentID) THROW 51080, 'Student not found.', 1;
    INSERT dbo.DisciplinaryRecords(StudentID, Details) VALUES (@StudentID, @Details);
    EXEC dbo.int_Log @uid, 'DISCIPLINARY-ADD', 'DisciplinaryRecords', 'ALLOWED', @StudentID;
    SELECT N'Record added.' AS Result;
END
GO
PRINT 'Script 2 complete.';
