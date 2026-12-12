# Secure Student Records Management System (SRMS)

A database-security course project: a student records system where **all security is enforced inside SQL Server** and a Windows desktop client adds a second layer of protection.

**Stack:** SQL Server (T-SQL) · C# / .NET 8 WinForms · ADO.NET (`Microsoft.Data.SqlClient`)

## Features

| Area | What it does |
|---|---|
| **Access control (RBAC)** | Five roles (Admin, Instructor, TA, Student, Guest). One least-privilege SQL login per role; `DENY` on every table; `GRANT EXECUTE` only on permitted stored procedures. Every procedure validates the session token and role. |
| **Multilevel security** | Bell-LaPadula: *no read up* and *no write down*. Four levels (Unclassified → Top Secret). Users choose a session level at login (up to their clearance). |
| **Inference control** | Statistics are released only when the query set has at least 3 members **and** so does its complement (defeats differencing/tracker attacks). Restricted views for TA and Student. |
| **Flow control** | Down-flow between classified objects is blocked and logged. The client blocks copy, export, print and screenshots of Secret / Top Secret data. |
| **Encryption at rest** | AES-256 (`EncryptByKey` / `DecryptByKey`) for grades, student IDs, phone numbers and usernames. Passwords are salted, hashed with SHA-512, then AES-encrypted. |
| **Role request workflow** | Users request a role upgrade; only an admin can approve or deny it. Approval updates the role atomically in one transaction. |
| **Auditing** | Allowed and blocked security events are logged (viewable by Admin). Account lockout after 5 failed logins; sessions expire after inactivity. |

## Repository layout

```
database/   SQL scripts (run in order 01 → 02 → 03)
src/        Visual Studio solution and WinForms client
```

## Getting started

**Requirements:** SQL Server (Express is fine) in *Mixed Mode* authentication, SSMS, Visual Studio 2022 with the .NET 8 SDK, Windows 10/11.

1. In SSMS, run the scripts as a sysadmin, **in this order**:
   - `database/01_Schema_Encryption.sql`
   - `database/02_StoredProcedures.sql`
   - `database/03_Roles_Permissions_Seed.sql`

   Script 01 drops and recreates `SRMS_DB`.
2. In `src/SRMS.Client/`, copy `appsettings.example.json` to `appsettings.json` and set `Server` (for example `localhost` or `.\SQLEXPRESS`).
3. Open `src/SRMS.sln` in Visual Studio and run.

### Demo accounts

| Username | Password | Role (clearance) |
|---|---|---|
| `admin` | `Admin@123` | Admin (3) |
| `drsalma`, `drmahmoud` | `Inst@1234` | Instructor (2) |
| `ta_youssef` | `Ta@12345` | TA (2) |
| `ali.hassan`, `sara.mahmoud`, `omar.khaled`, `mona.ibrahim`, `nour.samir`, `hana.tarek`, `karim.fathy`, `laila.wael` | `Stud@1234` | Student (1) |
| `guest` | `Guest@123` | Guest (0) |

### Things to try

- Sign in as `admin` at the default session level and try to save a grade → blocked (*no write down*). Sign in again with session level **2** → allowed.
- As `drsalma`, request the average grade of the Math department in *Database Security* → blocked by inference control; CS → allowed.
- On a Secret tab, press `Ctrl+C`, use *Export*, or press `PrintScreen` → blocked and logged.
- As `ali.hassan`, request a role upgrade; approve it as `admin`.

## How it is built

- The client contains **no SQL text**: every action is a stored-procedure call with the session token attached.
- Public procedures (`usp_*`) run `EXECUTE AS OWNER`; helper procedures (`int_*`) hold the security checks and are not executable by any role.
- Restricted views filter rows with `SESSION_CONTEXT`, which is set only after the token is validated.

## Security notes and limitations

- This is a **course project**. The SQL login passwords in `03_Roles_Permissions_Seed.sql` and `appsettings.example.json` are lab defaults — change them in both places for any real use, and prefer Windows authentication or a secret store.
- Client-side copy/screenshot blocking is a deterrent, not a guarantee; the real enforcement is in the database.
- Primary and foreign keys stay plain integers; sensitive identifiers are stored as an encrypted copy beside them.
- To restore a backup on another server you must also back up and restore the certificate `SRMS_Cert`.

## License

Educational use. Add a license of your choice before reuse.
