using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.ServiceProcess;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// Runs in the signed-in user's session.  Windows services run in session 0 and
// therefore cannot own a visible tray icon.
public static class LanLensAgentTray
{
    // This file deliberately contains no enrollment credential.  Standard users
    // may change only their local schedule, not the service identity.
    private static readonly string ConfigPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LanLensAgent", "UserSettings", "tray-settings.json");
    [STAThread] public static void Main()
    {
        Application.EnableVisualStyles();
        var menu = new ContextMenuStrip();
        var status = menu.Items.Add("LanLens Agent: checking…"); status.Enabled = false;
        menu.Items.Add("Synchronize now", null, delegate { try { new ServiceController("LanLensAgent").ExecuteCommand(128); } catch { MessageBox.Show("The LanLens service is unavailable.", "LanLens Agent"); } });
        menu.Items.Add("Settings…", null, delegate { ShowSettings(); });
        menu.Items.Add("Exit", null, delegate { Application.Exit(); });
        var icon = new NotifyIcon { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? SystemIcons.Information, Text = "LanLens Agent", ContextMenuStrip = menu, Visible = true };
        var timer = new Timer { Interval = 10000 }; timer.Tick += delegate { status.Text = CurrentStatus(); }; timer.Start();
        Application.Run(); icon.Dispose();
    }
    private static Dictionary<string, object> Load()
    {
        if (!File.Exists(ConfigPath)) return new Dictionary<string, object> { { "schedule_mode", "interval" }, { "interval_minutes", 60 } };
        using (var reader = new StreamReader(ConfigPath)) {
            var buffer = new char[16385]; int count = reader.ReadBlock(buffer, 0, buffer.Length);
            if (count > 16384) throw new InvalidDataException("Schedule file is too large");
            return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(new string(buffer, 0, count));
        }
    }
    private static void Save(Dictionary<string, object> cfg)
    {
        SaveSchedule(cfg, ConfigPath);
    }
    public static void SaveSchedule(Dictionary<string, object> cfg, string path)
    {
        object value;
        string mode = cfg.TryGetValue("schedule_mode", out value) ? Convert.ToString(value) : "interval";
        if (mode != "interval" && mode != "weekly") throw new InvalidDataException("Invalid schedule mode");
        int interval = cfg.TryGetValue("interval_minutes", out value) ? Convert.ToInt32(value) : 60;
        if (interval < 5 || interval > 1440) throw new InvalidDataException("Invalid report interval");
        string days = cfg.TryGetValue("schedule_days", out value) ? Convert.ToString(value) : "";
        string time = cfg.TryGetValue("schedule_time", out value) ? Convert.ToString(value) : "";
        if (mode == "weekly" && (!Regex.IsMatch(days ?? "", @"\A[0-6](,[0-6])*\z") || !Regex.IsMatch(time ?? "", @"\A([01]\d|2[0-3]):[0-5]\d\z"))) throw new InvalidDataException("Invalid weekdays or time");
        var saved = new Dictionary<string, object> {
            { "schedule_mode", mode }, { "interval_minutes", interval }, { "schedule_days", days }, { "schedule_time", time },
            { "revision", Guid.NewGuid().ToString("N") }
        };
        // This directory contains only nonsecret user settings. Each writer has
        // a unique temporary file; readers always see one complete JSON object.
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try {
            File.WriteAllText(temp, new JavaScriptSerializer().Serialize(saved));
            if (File.Exists(path)) File.Replace(temp, path, null);
            else File.Move(temp, path);
        } finally { if (File.Exists(temp)) File.Delete(temp); }
    }
    private static void SetFlag(string name, object value) { try { var cfg = Load(); cfg[name] = value; Save(cfg); } catch { MessageBox.Show("The LanLens agent configuration could not be updated.", "LanLens Agent"); } }
    private static string CurrentStatus()
    {
        try { var service = new ServiceController("LanLensAgent"); return service.Status == ServiceControllerStatus.Running ? "LanLens Agent: running" : "LanLens Agent: " + service.Status; }
        catch { return "LanLens Agent: service unavailable"; }
    }
    private static void ShowSettings()
    {
        try
        {
            var cfg = Load(); var form = new Form { Text = "LanLens Agent settings", Width = 400, Height = 295, StartPosition = FormStartPosition.CenterScreen };
            var mode = new ComboBox { Left = 16, Top = 18, Width = 220, DropDownStyle = ComboBoxStyle.DropDownList }; mode.Items.AddRange(new object[] { "Every X minutes", "Weekdays and time" }); mode.SelectedIndex = Convert.ToString(cfg.ContainsKey("schedule_mode") ? cfg["schedule_mode"] : "interval") == "weekly" ? 1 : 0;
            var label = new Label { Text = "Synchronize every (minutes):", Left = 16, Top = 55, Width = 220 };
            var minutes = new NumericUpDown { Left = 16, Top = 80, Width = 160, Minimum = 5, Maximum = 1440, Value = Convert.ToDecimal(cfg.ContainsKey("interval_minutes") ? cfg["interval_minutes"] : 60) };
            var timeLabel = new Label { Text = "At local time (HH:mm):", Left = 16, Top = 120, Width = 220 };
            var time = new MaskedTextBox("00:00") { Left = 16, Top = 145, Width = 100, Text = Convert.ToString(cfg.ContainsKey("schedule_time") ? cfg["schedule_time"] : "09:00") };
            var daysLabel = new Label { Text = "Weekdays (0=Mon … 6=Sun):", Left = 16, Top = 180, Width = 250 };
            var days = new TextBox { Left = 16, Top = 205, Width = 220, Text = Convert.ToString(cfg.ContainsKey("schedule_days") ? cfg["schedule_days"] : "0,1,2,3,4") };
            var save = new Button { Text = "Save", Left = 260, Top = 230, DialogResult = DialogResult.OK };
            Action update = delegate { bool weekly = mode.SelectedIndex == 1; label.Enabled = minutes.Enabled = !weekly; timeLabel.Enabled = time.Enabled = daysLabel.Enabled = days.Enabled = weekly; }; mode.SelectedIndexChanged += delegate { update(); }; update();
            form.Controls.AddRange(new Control[] { mode, label, minutes, timeLabel, time, daysLabel, days, save }); form.AcceptButton = save;
            if (form.ShowDialog() == DialogResult.OK) { cfg["schedule_mode"] = mode.SelectedIndex == 1 ? "weekly" : "interval"; cfg["interval_minutes"] = Decimal.ToInt32(minutes.Value); cfg["schedule_time"] = time.Text; cfg["schedule_days"] = days.Text; Save(cfg); }
        }
        catch { MessageBox.Show("The settings could not be saved. Check weekdays (0-6), time (HH:mm), and access to the settings file.", "LanLens Agent"); }
    }
}
