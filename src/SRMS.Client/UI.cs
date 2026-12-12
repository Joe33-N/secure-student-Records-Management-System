using System.Data;
using System.Runtime.InteropServices;
using System.Text;

namespace SRMS;

static class Native
{
    [DllImport("user32.dll")] static extern bool SetWindowDisplayAffinity(IntPtr hWnd, uint affinity);
    /// <summary>WDA_EXCLUDEFROMCAPTURE: screen recorders / screenshots see a black window.</summary>
    public static void Protect(IntPtr h, bool on) { try { SetWindowDisplayAffinity(h, on ? 0x11u : 0u); } catch { } }
}

/// <summary>GUI flow control: reports and shows every blocked copy / export / screenshot attempt.</summary>
static class Flow
{
    public static void Block(string action, string obj)
    {
        try { Db.Call("usp_FlowLogClientBlock", "Action", action, "ObjectName", obj); } catch { }
        MessageBox.Show($"{action} of classified data ({obj}) is blocked by Flow Control.\nThe attempt has been logged.",
            "Flow Control", MessageBoxButtons.OK, MessageBoxIcon.Stop);
    }
}

/// <summary>DataGridView that cannot be copied from when it shows Secret / Top Secret data (Level >= 2).</summary>
class SecureGrid : DataGridView
{
    int _level;
    public string ObjectName { get; set; } = "Unknown";
    public int Level
    {
        get => _level;
        set
        {
            _level = value;
            ClipboardCopyMode = value >= 2 ? DataGridViewClipboardCopyMode.Disable : DataGridViewClipboardCopyMode.EnableWithAutoHeaderText;
            ContextMenuStrip = value >= 2 ? new ContextMenuStrip() : null;   // empty menu = no "copy"
        }
    }
    public SecureGrid()
    {
        Dock = DockStyle.Fill; ReadOnly = true; AllowUserToAddRows = false; AllowUserToDeleteRows = false;
        AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill; SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        MultiSelect = false; RowHeadersVisible = false; BackgroundColor = Color.White; BorderStyle = BorderStyle.FixedSingle;
        EnableHeadersVisualStyles = false; ColumnHeadersDefaultCellStyle.BackColor = Color.FromArgb(24, 42, 74);
        ColumnHeadersDefaultCellStyle.ForeColor = Color.White; AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(244, 247, 252);
        ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize;
    }
    protected override bool ProcessCmdKey(ref Message msg, Keys k)
    {
        if (_level >= 2 && (k == (Keys.Control | Keys.C) || k == (Keys.Control | Keys.Insert) || k == (Keys.Control | Keys.X)
                         || k == (Keys.Control | Keys.A) || k == (Keys.Control | Keys.Shift | Keys.C) || k == (Keys.Control | Keys.P)))
        { Flow.Block(k == (Keys.Control | Keys.P) ? "PRINT" : "COPY", ObjectName); return true; }
        return base.ProcessCmdKey(ref msg, k);
    }
}

static class Export
{
    /// <summary>Exports Unclassified/Confidential grids only. Secret / Top Secret exports are blocked (flow control).</summary>
    public static void Csv(SecureGrid g)
    {
        if (g.Level >= 2) { Flow.Block("EXPORT", g.ObjectName); return; }
        if (g.DataSource is not DataTable dt || dt.Rows.Count == 0) { MessageBox.Show("Nothing to export."); return; }
        using var sfd = new SaveFileDialog { Filter = "CSV (*.csv)|*.csv", FileName = g.ObjectName + ".csv" };
        if (sfd.ShowDialog() != DialogResult.OK) return;
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",", dt.Columns.Cast<DataColumn>().Select(c => Q(c.ColumnName))));
        foreach (DataRow r in dt.Rows) sb.AppendLine(string.Join(",", r.ItemArray.Select(v => Q(v?.ToString() ?? ""))));
        File.WriteAllText(sfd.FileName, sb.ToString(), new UTF8Encoding(true));
    }
    static string Q(string s)
    {
        if (s.Length > 0 && "=+-@".Contains(s[0])) s = "'" + s;           // CSV-injection guard
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }
}

static class Dialogs
{
    /// <summary>kind: "text", "password" or "a|b|c" (drop-down). Returns null when cancelled.</summary>
    public static string[] Fields(string title, params (string label, string kind)[] f)
    {
        using var form = new Form
        {
            Text = title, StartPosition = FormStartPosition.CenterParent, FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false, MinimizeBox = false, ClientSize = new Size(390, 30 + f.Length * 34 + 56), Font = new Font("Segoe UI", 9.5f)
        };
        var ctl = new Control[f.Length];
        for (int i = 0; i < f.Length; i++)
        {
            form.Controls.Add(new Label { Text = f[i].label, Left = 12, Top = 20 + i * 34, Width = 120 });
            Control c;
            if (f[i].kind.Contains('|'))
            {
                var cb = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList };
                cb.Items.AddRange(f[i].kind.Split('|')); cb.SelectedIndex = 0; c = cb;
            }
            else c = new TextBox { UseSystemPasswordChar = f[i].kind == "password" };
            c.Left = 136; c.Top = 16 + i * 34; c.Width = 242; form.Controls.Add(c); ctl[i] = c;
        }
        var ok = new Button { Text = "OK", DialogResult = DialogResult.OK, Left = 210, Top = 24 + f.Length * 34, Width = 80 };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Left = 298, Top = 24 + f.Length * 34, Width = 80 };
        form.Controls.AddRange(new Control[] { ok, cancel }); form.AcceptButton = ok; form.CancelButton = cancel;
        return form.ShowDialog() == DialogResult.OK ? ctl.Select(c => c.Text).ToArray() : null;
    }
}

/// <summary>Auto-logout after inactivity.</summary>
class IdleFilter : IMessageFilter
{
    public DateTime Last = DateTime.Now;
    public bool PreFilterMessage(ref Message m)
    {
        if (m.Msg is 0x100 or 0x200 or 0x201 or 0x204) Last = DateTime.Now;   // key, mouse move, clicks
        return false;
    }
}
