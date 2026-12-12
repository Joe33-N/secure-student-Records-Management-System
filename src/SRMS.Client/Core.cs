using System.Data;
using System.Text.Json;
using Microsoft.Data.SqlClient;

namespace SRMS;

/// <summary>Connection settings. Each SQL role connects with its own least-privilege login.</summary>
static class Config
{
    // Only non-secret defaults live in code. Passwords come from appsettings.json (copy appsettings.example.json).
    static readonly Dictionary<string, string> D = new()
    {
        ["Server"] = "localhost", ["Database"] = "SRMS_DB", ["TrustServerCertificate"] = "true"
    };
    static Config()
    {
        try
        {
            var f = Path.Combine(AppContext.BaseDirectory, "appsettings.json");
            if (File.Exists(f))
                foreach (var kv in JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(f))) D[kv.Key] = kv.Value;
        }
        catch { /* fall back to defaults */ }
    }
    public static string LoginFor(string role) => role switch
    {
        "Admin" => "srms_admin", "Instructor" => "srms_instructor", "TA" => "srms_ta",
        "Student" => "srms_student", "Guest" => "srms_guest", _ => "srms_login"
    };
    public static string Conn(string login) => new SqlConnectionStringBuilder
    {
        DataSource = D["Server"], InitialCatalog = D["Database"], UserID = login,
        Password = D.TryGetValue(login, out var pwd) ? pwd
            : throw new InvalidOperationException("Missing appsettings.json. Copy appsettings.example.json to appsettings.json and set the server and passwords."),
        Encrypt = true, TrustServerCertificate = D["TrustServerCertificate"] == "true",
        ApplicationName = "SRMS.Client", ConnectTimeout = 10
    }.ConnectionString;
}

static class Session
{
    public static Guid Token = Guid.Empty;
    public static int UserID, Clearance, Level;
    public static string Role = "", FullName = "", Username = "";
    public static bool In(params string[] roles) => roles.Contains(Role);
    public static void Clear() { Token = Guid.Empty; Role = FullName = Username = ""; UserID = Clearance = Level = 0; }
    public static string LevelName(int l) => l switch { 0 => "Unclassified", 1 => "Confidential", 2 => "Secret", 3 => "Top Secret", _ => "?" };
}

class DbSecurityException : Exception
{
    public int Number;
    public DbSecurityException(string m, int n) : base(m) { Number = n; }
}

/// <summary>Every operation = one stored procedure call. The session token is attached automatically.</summary>
static class Db
{
    static string _role = "";
    public static void UseRole(string role) => _role = role;

    public static DataTable Call(string proc, params object[] kv)
    {
        var dt = new DataTable();
        try
        {
            using var c = new SqlConnection(Config.Conn(Config.LoginFor(_role)));
            using var cmd = new SqlCommand("dbo." + proc, c) { CommandType = CommandType.StoredProcedure, CommandTimeout = 30 };
            if (proc != "usp_Login") cmd.Parameters.AddWithValue("@Token", Session.Token);
            for (int i = 0; i + 1 < kv.Length; i += 2) cmd.Parameters.AddWithValue("@" + kv[i], kv[i + 1] ?? DBNull.Value);
            c.Open();
            using var r = cmd.ExecuteReader();
            dt.Load(r);
        }
        catch (SqlException ex) { throw new DbSecurityException(ex.Message, ex.Number); }
        return dt;
    }
}
