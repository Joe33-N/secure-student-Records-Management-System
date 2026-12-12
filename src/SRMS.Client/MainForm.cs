using System.Data;

namespace SRMS;

/// <summary>Role-based main window: only the tabs the role is allowed to use are created (RBAC in the GUI).
/// The database enforces the same rules again, so hiding a tab is never the only protection.</summary>
class MainForm : Form
{
    public bool LoggedOut;
    readonly TabControl tabs = new() { Dock = DockStyle.Fill };
    readonly IdleFilter idle = new();
    readonly System.Windows.Forms.Timer idleTimer = new() { Interval = 15000 };
    static readonly string[] Objects = { "Course", "PublicCourseInfo", "Student", "Instructor", "RoleRequests", "Grades", "Attendance", "DisciplinaryRecords", "Users", "AuditLog" };

    public MainForm()
    {
        Text = "SRMS - Secure Student Records Management System";
        Size = new Size(1180, 740); MinimumSize = new Size(980, 600); StartPosition = FormStartPosition.CenterScreen;
        Font = new Font("Segoe UI", 9.5f); KeyPreview = true;

        // header (Fill control first, edge-docked controls after)
        Controls.Add(tabs);
        var header = new Panel { Dock = DockStyle.Top, Height = 58, BackColor = Color.FromArgb(24, 42, 74) };
        var info = new Label
        {
            ForeColor = Color.White, AutoSize = true, Left = 16, Top = 10, Font = new Font("Segoe UI", 10f),
            Text = $"{Session.FullName}   |   Role: {Session.Role}   |   Clearance: {Session.Clearance} ({Session.LevelName(Session.Clearance)})\n" +
                   $"Session level: {Session.Level} ({Session.LevelName(Session.Level)})   |   Read: level <= {Session.Level}   |   Write: level >= {Session.Level}"
        };
        var logout = new Button { Text = "Logout", Dock = DockStyle.Right, Width = 100, FlatStyle = FlatStyle.Flat, ForeColor = Color.White };
        logout.Click += (s, e) => { LoggedOut = true; Close(); };
        header.Controls.Add(info); header.Controls.Add(logout);
        Controls.Add(header);

        BuildTabs();
        tabs.SelectedIndexChanged += (s, e) => ApplyCaptureProtection();
        Shown += (s, e) => ApplyCaptureProtection();

        Application.AddMessageFilter(idle);
        idleTimer.Tick += (s, e) =>
        {
            if ((DateTime.Now - idle.Last).TotalMinutes >= 10)
            {
                idleTimer.Stop(); MessageBox.Show("Logged out due to inactivity.", "SRMS", MessageBoxButtons.OK, MessageBoxIcon.Information);
                LoggedOut = true; Close();
            }
        };
        idleTimer.Start();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        idleTimer.Stop(); Application.RemoveMessageFilter(idle);
        try { Db.Call("usp_Logout"); } catch { }
        Native.Protect(Handle, false); Session.Clear();
        base.OnFormClosing(e);
    }

    protected override void OnKeyUp(KeyEventArgs e)
    {
        if (e.KeyCode == Keys.PrintScreen && CurrentLevel() >= 2)
        {
            try { Clipboard.Clear(); } catch { }
            Flow.Block("SCREENSHOT", tabs.SelectedTab?.Text ?? "Classified");
        }
        base.OnKeyUp(e);
    }

    int CurrentLevel() => tabs.SelectedTab?.Tag is int l ? l : 0;
    void ApplyCaptureProtection() => Native.Protect(Handle, CurrentLevel() >= 2);   // screenshots / screen-recording show a black window

    // ------------------------------------------------------------------ helpers
    void Warn(DbSecurityException ex) => MessageBox.Show(ex.Message, "SRMS Security", MessageBoxButtons.OK,
        ex.Number >= 51001 && ex.Number <= 51005 ? MessageBoxIcon.Stop : MessageBoxIcon.Warning);

    bool Try(Action a)
    {
        try { a(); return true; }
        catch (DbSecurityException ex) { Warn(ex); }
        catch (Exception ex) { MessageBox.Show(ex.Message, "Error", MessageBoxButtons.OK, MessageBoxIcon.Error); }
        return false;
    }
    void Fill(SecureGrid g, string proc, params object[] kv) => Try(() => g.DataSource = Db.Call(proc, kv));
    bool Do(string proc, params object[] kv)
    {
        bool ok = false;
        Try(() => { var dt = Db.Call(proc, kv); ok = true; if (dt.Rows.Count > 0 && dt.Columns.Contains("Result")) MessageBox.Show(dt.Rows[0]["Result"].ToString(), "SRMS", MessageBoxButtons.OK, MessageBoxIcon.Information); });
        return ok;
    }
    TabPage Page(string title, int level = 0)
    {
        var p = new TabPage(title) { Tag = level, Padding = new Padding(10), BackColor = Color.White };
        tabs.TabPages.Add(p); return p;
    }
    static FlowLayoutPanel Bar(DockStyle dock, params Control[] c)
    {
        var f = new FlowLayoutPanel { Dock = dock, AutoSize = true, WrapContents = true, Padding = new Padding(0, 4, 0, 6) };
        f.Controls.AddRange(c); return f;
    }
    static Button Btn(string t, Action h) { var b = new Button { Text = t, AutoSize = true, Padding = new Padding(8, 2, 8, 2), Margin = new Padding(3, 3, 6, 3) }; b.Click += (s, e) => h(); return b; }
    static Label Lbl(string t) => new() { Text = t, AutoSize = true, Margin = new Padding(8, 9, 3, 0) };
    static Label Note(string t, Color c) => new() { Text = t, AutoSize = true, ForeColor = c, Margin = new Padding(8, 9, 3, 0) };
    ComboBox Courses()
    {
        var cb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 280, DisplayMember = "CourseName", ValueMember = "CourseID" };
        Try(() => cb.DataSource = Db.Call("usp_MyCourses")); return cb;
    }
    static int? Cid(ComboBox cb) => cb.SelectedValue is int i ? i : null;
    static int? CellInt(SecureGrid g, string col) =>
        g.CurrentRow != null && g.Columns.Contains(col) && g.CurrentRow.Cells[col].Value is int i ? i : null;

    // ------------------------------------------------------------------ tabs per role
    void BuildTabs()
    {
        BuildPublic();
        if (Session.In("Admin", "Instructor", "TA", "Student")) BuildProfile();
        if (Session.In("Admin", "Instructor", "TA")) BuildStudents();
        if (Session.In("Admin", "Instructor")) BuildGrades();
        if (Session.In("Admin", "Instructor", "TA")) BuildAttendance();
        if (Session.In("Student", "TA")) BuildMyAttendance();
        if (Session.In("Student")) BuildMyGrades();
        if (Session.In("Admin", "Instructor", "TA", "Student")) BuildStats();
        if (Session.In("Admin", "Instructor", "TA", "Student")) BuildFlow();
        if (Session.In("Guest", "Student", "TA")) BuildRoleRequest();
        if (Session.In("Admin")) { BuildUsers(); BuildRequests(); BuildDisciplinary(); BuildAudit(); }
    }

    void BuildPublic()
    {
        var p = Page("Public Courses");
        var g = new SecureGrid { Level = 0, ObjectName = "PublicCourseInfo" };
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", () => Fill(g, "usp_PublicCourses")), Btn("Export CSV", () => Export.Csv(g)),
            Note("Unclassified - visible to every role", Color.DimGray)));
        Fill(g, "usp_PublicCourses");
    }

    void BuildProfile()
    {
        var p = Page("My Profile", 1);
        var tl = new TableLayoutPanel { Dock = DockStyle.Top, AutoSize = true, ColumnCount = 2, Padding = new Padding(10) };
        var boxes = new Dictionary<string, TextBox>();
        foreach (var f in new[] { "FullName", "Email", "Phone", "DOB", "Department", "Role", "ClearanceLevel", "SessionLevel", "RefID" })
        {
            var tb = new TextBox { Width = 320, ReadOnly = true }; boxes[f] = tb;
            tl.Controls.Add(new Label { Text = f, AutoSize = true, Margin = new Padding(3, 8, 20, 3) }); tl.Controls.Add(tb);
        }
        bool canEdit = Session.In("Admin", "Instructor", "TA");
        void load() => Try(() =>
        {
            var r = Db.Call("usp_MyProfile").Rows[0];
            foreach (var kv in boxes) kv.Value.Text = r[kv.Key] is DBNull ? "" : r[kv.Key] is DateTime d ? d.ToString("yyyy-MM-dd") : r[kv.Key].ToString();
        });
        var save = Btn("Save changes", () =>
        {
            if (Do("usp_UpdateMyProfile", "Email", boxes["Email"].Text.Trim(), "Phone", Session.In("TA") ? boxes["Phone"].Text.Trim() : null)) load();
        });
        if (canEdit) { boxes["Email"].ReadOnly = false; if (Session.In("TA")) boxes["Phone"].ReadOnly = false; }
        save.Visible = canEdit;
        var note = Note(canEdit ? "You may edit your e-mail (and phone for TAs)." : "Students cannot edit their profile (RBAC).", Color.DimGray);
        p.Controls.Add(Bar(DockStyle.Top, save, note));
        p.Controls.Add(tl);
        load();
    }

    void BuildStudents()
    {
        var p = Page("Students (Confidential)", 1);
        var g = new SecureGrid { Level = 1, ObjectName = "Student" };
        p.Controls.Add(g);
        string scope = Session.Role == "TA" ? "Only students registered in the courses assigned to you; no DOB / phone / ID (restricted view)."
                                            : "Restricted student directory.";
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", () => Fill(g, "usp_StudentDirectory")), Btn("Export CSV", () => Export.Csv(g)), Note(scope, Color.DimGray)));
        Fill(g, "usp_StudentDirectory");
    }

    void BuildGrades()
    {
        var p = Page("Grades (Secret)", 2);
        var cb = Courses(); var g = new SecureGrid { Level = 2, ObjectName = "Grades" };
        var num = new NumericUpDown { DecimalPlaces = 2, Minimum = 0, Maximum = 100, Width = 80, Margin = new Padding(3, 5, 3, 3) };
        void load() { if (Cid(cb) is int c) Fill(g, "usp_GradesForCourse", "CourseID", c); }
        g.SelectionChanged += (s, e) => { if (g.CurrentRow?.Cells["GradeValue"]?.Value is decimal d) num.Value = d; };
        cb.SelectedIndexChanged += (s, e) => load();
        p.Controls.Add(g);
        var bottom = Bar(DockStyle.Bottom, Lbl("Grade (0-100):"), num,
            Btn("Save grade", () => { if (Cid(cb) is int c && CellInt(g, "StudentID") is int sid && Do("usp_SaveGrade", "StudentID", sid, "CourseID", c, "Value", num.Value)) load(); }),
            Btn("Publish to student", () => { if (CellInt(g, "GradeID") is int gid && Do("usp_PublishGrade", "GradeID", gid, "Publish", true)) load(); }),
            Btn("Withdraw", () => { if (CellInt(g, "GradeID") is int gid && Do("usp_PublishGrade", "GradeID", gid, "Publish", false)) load(); }),
            Btn("Export (blocked)", () => Export.Csv(g)));
        p.Controls.Add(bottom);
        p.Controls.Add(Bar(DockStyle.Top, Lbl("Course:"), cb, Btn("Load", load),
            Note(Session.Role == "Admin" ? "Admin: log in with session level 2 to modify Secret data (No Write Down)." : "Secret data - copy / export / screenshots are blocked.", Color.Firebrick)));
        load();
    }

    void BuildAttendance()
    {
        var p = Page("Attendance (Secret)", 2);
        var cb = Courses();
        var roster = new SecureGrid { Level = 1, ObjectName = "Student" };
        var hist = new SecureGrid { Level = 2, ObjectName = "Attendance" };
        var split = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterDistance = 200 };
        split.Panel1.Controls.Add(roster); split.Panel2.Controls.Add(hist);
        var dtp = new DateTimePicker { Format = DateTimePickerFormat.Short, MaxDate = DateTime.Today, Width = 110, Margin = new Padding(3, 5, 3, 3) };
        void load()
        {
            if (Cid(cb) is int c) { Fill(roster, "usp_CourseRoster", "CourseID", c); Fill(hist, "usp_AttendanceForCourse", "CourseID", c); }
        }
        void mark(bool present)
        {
            if (Cid(cb) is int c && CellInt(roster, "StudentID") is int sid && Do("usp_RecordAttendance", "StudentID", sid, "CourseID", c, "Present", present, "Date", dtp.Value.Date)) load();
        }
        cb.SelectedIndexChanged += (s, e) => load();
        p.Controls.Add(split);
        p.Controls.Add(Bar(DockStyle.Top, Lbl("Course:"), cb, Lbl("Date:"), dtp, Btn("Mark Present", () => mark(true)), Btn("Mark Absent", () => mark(false)),
            Note("Select a student in the top list, then mark attendance.", Color.DimGray)));
        load();
    }

    void BuildMyAttendance()
    {
        var p = Page("My Attendance", 2);
        var g = new SecureGrid { Level = 2, ObjectName = "Attendance" };
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", () => Fill(g, "usp_MyAttendance")), Note("Your own records only. Copy / export blocked.", Color.Firebrick)));
        Fill(g, "usp_MyAttendance");
    }

    void BuildMyGrades()
    {
        var p = Page("My Grades", 2);
        var g = new SecureGrid { Level = 2, ObjectName = "Grades" };
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", () => Fill(g, "usp_MyGrades")), Note("Only grades published by your instructor are shown. Copy / export blocked.", Color.Firebrick)));
        Fill(g, "usp_MyGrades");
    }

    void BuildStats()
    {
        var p = Page("Statistics (Inference Control)");
        var cb = Courses(); var dept = new TextBox { Width = 140 }; var g = new SecureGrid { Level = 0, ObjectName = "Statistics" };
        var banner = Note("Aggregates are released only when the query set AND its complement contain at least 3 students.", Color.DimGray);
        void run(string proc)
        {
            if (Cid(cb) is not int c) return;
            Fill(g, proc, "CourseID", c, "Department", dept.Text.Trim());
            if (g.DataSource is DataTable dt && dt.Rows.Count > 0 && dt.Columns.Contains("Status"))
            { bool b = dt.Rows[0]["Status"].ToString() == "BLOCKED"; banner.Text = b ? "BLOCKED by inference control." : "Aggregate released."; banner.ForeColor = b ? Color.Firebrick : Color.SeaGreen; }
        }
        p.Controls.Add(g);
        var buttons = new List<Control> { Lbl("Course:"), cb, Lbl("Department filter:"), dept };
        if (Session.In("Admin", "Instructor")) buttons.Add(Btn("Average grade", () => run("usp_StatsGrades")));
        buttons.Add(Btn("Attendance rate", () => run("usp_StatsAttendance")));
        buttons.Add(Btn("Department counts (>=3)", () => Fill(g, "usp_DeptStatistics")));
        p.Controls.Add(Bar(DockStyle.Top, banner));              // added first -> sits below the button bar
        p.Controls.Add(Bar(DockStyle.Top, buttons.ToArray()));
    }

    void BuildFlow()
    {
        var p = Page("Flow Control");
        var src = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 }; src.Items.AddRange(Objects); src.SelectedItem = "Grades";
        var dst = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 200 }; dst.Items.AddRange(Objects); dst.SelectedItem = "PublicCourseInfo";
        var g = new SecureGrid { Level = 0, ObjectName = "Flow" };
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Lbl("Move data from:"), src, Lbl("to:"), dst,
            Btn("Attempt transfer", () => Fill(g, "usp_FlowTransfer", "Source", src.SelectedItem.ToString(), "Dest", dst.SelectedItem.ToString()))));
        p.Controls.Add(Bar(DockStyle.Top, Note("Down-flow (Top Secret > Secret > Confidential > Unclassified) is blocked and logged. GUI also blocks copy, export, print and screenshots of Secret data.", Color.DimGray)));
    }

    void BuildRoleRequest()
    {
        var p = Page("Request Role Upgrade", 1);
        var roles = Session.Role switch { "Guest" => new[] { "Student", "TA", "Instructor" }, "Student" => new[] { "TA", "Instructor" }, _ => new[] { "Instructor" } };
        var cmb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 220 }; cmb.Items.AddRange(roles); cmb.SelectedIndex = 0;
        var reason = new TextBox { Multiline = true, Width = 520, Height = 70 };
        var comments = new TextBox { Multiline = true, Width = 520, Height = 50 };
        var g = new SecureGrid { Level = 1, ObjectName = "RoleRequests" };
        void load() => Fill(g, "usp_MyRoleRequests");
        var form = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.TopDown, Padding = new Padding(4) };
        form.Controls.AddRange(new Control[] { Lbl("Requested role:"), cmb, Lbl("Reason / justification (required):"), reason, Lbl("Optional comments:"), comments,
            Btn("Submit request", () => { if (Do("usp_RoleRequestSubmit", "RequestedRole", cmb.SelectedItem.ToString(), "Reason", reason.Text.Trim(), "Comments", comments.Text.Trim())) { reason.Clear(); comments.Clear(); load(); } }),
            Note("Submitting a request never changes your role; only an administrator can approve it.", Color.DimGray), Lbl("My requests:") });
        p.Controls.Add(g); p.Controls.Add(form); load();
    }

    void BuildUsers()
    {
        var p = Page("Manage Users", 3);
        var g = new SecureGrid { Level = 3, ObjectName = "Users" };
        void load() => Fill(g, "usp_AdminListUsers");
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", load),
            Btn("Create user", () =>
            {
                var f = Dialogs.Fields("Create user", ("Username", "text"), ("Password", "password"), ("Role", "Student|TA|Instructor|Guest|Admin"),
                                       ("Full name", "text"), ("E-mail", "text"), ("Department", "text"));
                if (f != null && Do("usp_AdminCreateUser", "Username", f[0], "Password", f[1], "Role", f[2], "FullName", f[3], "Email", f[4], "Department", f[5])) load();
            }),
            Btn("Change role", () =>
            {
                if (CellInt(g, "UserID") is not int id) return;
                var f = Dialogs.Fields("Change role", ("New role", "Student|TA|Instructor|Guest|Admin"));
                if (f != null && Do("usp_AdminChangeRole", "UserID", id, "NewRole", f[0])) load();
            }),
            Btn("Enable / Disable", () =>
            {
                if (CellInt(g, "UserID") is not int id) return;
                bool active = g.CurrentRow.Cells["IsActive"].Value is bool b && b;
                if (Do("usp_AdminSetActive", "UserID", id, "Active", !active)) load();
            }),
            Btn("Reset password", () =>
            {
                if (CellInt(g, "UserID") is not int id) return;
                var f = Dialogs.Fields("Reset password", ("New password", "password"));
                if (f != null) Do("usp_AdminResetPassword", "UserID", id, "NewPassword", f[0]);
            }),
            Btn("Assign TA to course", () =>
            {
                if (CellInt(g, "UserID") is not int id) return;
                var f = Dialogs.Fields("Assign TA", ("Course ID", "text"));
                if (f != null && int.TryParse(f[0], out int cid)) Do("usp_AdminAssignTA", "UserID", id, "CourseID", cid);
            })));
        load();
    }

    void BuildRequests()
    {
        var p = Page("Pending Role Requests", 3);
        var g = new SecureGrid { Level = 3, ObjectName = "RoleRequests" };
        var all = new CheckBox { Text = "Show all (history)", AutoSize = true, Margin = new Padding(10, 8, 3, 3) };
        void load() => Fill(g, "usp_AdminPendingRequests", "PendingOnly", !all.Checked);
        void resolve(bool approve)
        {
            if (CellInt(g, "RequestID") is not int id) return;
            if (g.CurrentRow.Cells["Status"].Value?.ToString() != "Pending") { MessageBox.Show("This request has already been processed."); return; }
            var f = Dialogs.Fields(approve ? "Approve request" : "Deny request", ("Admin note", "text"));
            if (f != null && Do("usp_AdminResolveRequest", "RequestID", id, "Approve", approve, "AdminNote", f[0])) load();
        }
        all.CheckedChanged += (s, e) => load();
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", load), Btn("Approve", () => resolve(true)), Btn("Deny", () => resolve(false)), all));
        load();
    }

    void BuildDisciplinary()
    {
        var p = Page("Disciplinary (Top Secret)", 3);
        var g = new SecureGrid { Level = 3, ObjectName = "DisciplinaryRecords" };
        void load() => Fill(g, "usp_DisciplinaryList");
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", load),
            Btn("Add record", () =>
            {
                var f = Dialogs.Fields("Add disciplinary record", ("Student ID", "text"), ("Details", "text"));
                if (f != null && int.TryParse(f[0], out int sid) && Do("usp_DisciplinaryAdd", "StudentID", sid, "Details", f[1])) load();
            }),
            Note("Top Secret - requires session level 3. Copy / export / screenshots blocked.", Color.Firebrick)));
        load();
    }

    void BuildAudit()
    {
        var p = Page("Audit Log", 3);
        var g = new SecureGrid { Level = 3, ObjectName = "AuditLog" };
        p.Controls.Add(g);
        p.Controls.Add(Bar(DockStyle.Top, Btn("Refresh", () => Fill(g, "usp_AdminAuditLog", "TopN", 300)),
            Note("RBAC / MLS / inference / flow-control events, most recent first.", Color.DimGray)));
        Fill(g, "usp_AdminAuditLog", "TopN", 300);
    }
}
