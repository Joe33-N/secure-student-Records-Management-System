using System.Data;

namespace SRMS;

static class Program
{
    [STAThread]
    static void Main()
    {
        ApplicationConfiguration.Initialize();
        bool again;
        do
        {
            Session.Clear(); Db.UseRole("");
            using (var login = new LoginForm())
                if (login.ShowDialog() != DialogResult.OK) return;
            var main = new MainForm();
            Application.Run(main);
            again = main.LoggedOut;
        } while (again);
    }
}

class LoginForm : Form
{
    readonly TextBox txtUser = new() { Width = 230 };
    readonly TextBox txtPass = new() { Width = 230, UseSystemPasswordChar = true };
    readonly ComboBox cmbLevel = new() { Width = 230, DropDownStyle = ComboBoxStyle.DropDownList };
    readonly Label lblErr = new() { ForeColor = Color.Firebrick, AutoSize = false, Width = 320, Height = 38 };

    public LoginForm()
    {
        Text = "SRMS - Secure Login"; ClientSize = new Size(380, 370); StartPosition = FormStartPosition.CenterScreen;
        FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = false; Font = new Font("Segoe UI", 10f);
        var head = new Panel { Dock = DockStyle.Top, Height = 90, BackColor = Color.FromArgb(24, 42, 74) };
        head.Controls.Add(new Label { Text = "Secure Student Records\nManagement System", ForeColor = Color.White, Font = new Font("Segoe UI Semibold", 14f), AutoSize = true, Left = 20, Top = 18 });
        Controls.Add(head);
        int y = 108;
        void Row(string t, Control c) { Controls.Add(new Label { Text = t, Left = 24, Top = y, AutoSize = true }); c.Left = 24; c.Top = y + 22; Controls.Add(c); y += 62; }
        Row("Username", txtUser); Row("Password", txtPass);
        cmbLevel.Items.AddRange(new object[] { "Highest allowed (default)", "0 - Unclassified", "1 - Confidential", "2 - Secret", "3 - Top Secret" });
        cmbLevel.SelectedIndex = 0; Row("Session clearance (Bell-LaPadula)", cmbLevel);
        var btn = new Button { Text = "Sign in", Left = 24, Top = y, Width = 230, Height = 34, BackColor = Color.FromArgb(24, 42, 74), ForeColor = Color.White, FlatStyle = FlatStyle.Flat };
        btn.Click += (s, e) => DoLogin(btn); Controls.Add(btn); AcceptButton = btn;
        lblErr.Left = 24; lblErr.Top = y + 40; Controls.Add(lblErr);
    }

    void DoLogin(Button btn)
    {
        lblErr.Text = ""; btn.Enabled = false; Cursor = Cursors.WaitCursor;
        try
        {
            object lvl = cmbLevel.SelectedIndex == 0 ? DBNull.Value : (object)(cmbLevel.SelectedIndex - 1);
            var dt = Db.Call("usp_Login", "Username", txtUser.Text.Trim(), "Password", txtPass.Text, "RequestedLevel", lvl);
            var r = dt.Rows[0];
            Session.Token = (Guid)r["Token"]; Session.UserID = (int)r["UserID"]; Session.Role = (string)r["Role"];
            Session.Clearance = (int)r["ClearanceLevel"]; Session.Level = (int)r["SessionLevel"];
            Session.FullName = (string)r["FullName"]; Session.Username = txtUser.Text.Trim();
            Db.UseRole(Session.Role);              // reconnect with the role's own least-privilege SQL login
            DialogResult = DialogResult.OK;
        }
        catch (DbSecurityException ex) { lblErr.Text = ex.Message; txtPass.Clear(); }
        catch (Exception ex) { lblErr.Text = "Unexpected error: " + ex.Message; }
        finally { btn.Enabled = true; Cursor = Cursors.Default; }
    }
}
