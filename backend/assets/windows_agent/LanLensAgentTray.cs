using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.ServiceProcess;
using System.Web.Script.Serialization;
using System.Windows.Forms;

// Runs in the signed-in user's session.  Windows services run in session 0 and
// therefore cannot own a visible tray icon.
public static class LanLensAgentTray
{
    // This file deliberately contains no enrollment credential.  Standard users
    // may change only their local schedule, not the service identity.
    private const string ConfigPath = @"C:\ProgramData\LanLensAgent\tray-settings.json";
    [STAThread] public static void Main()
    {
        Application.EnableVisualStyles();
        var menu = new ContextMenuStrip();
        var status = menu.Items.Add("LanLens Agent: checking…"); status.Enabled = false;
        menu.Items.Add("Synchronize now", null, delegate { try { new ServiceController("LanLensAgent").ExecuteCommand(128); } catch { MessageBox.Show("The LanLens service is unavailable.", "LanLens Agent"); } });
        menu.Items.Add("Settings…", null, delegate { ShowSettings(); });
        menu.Items.Add("Exit", null, delegate { Application.Exit(); });
        var icon = new NotifyIcon { Icon = SystemIcons.Information, Text = "LanLens Agent", ContextMenuStrip = menu, Visible = true };
        var timer = new Timer { Interval = 10000 }; timer.Tick += delegate { status.Text = CurrentStatus(); }; timer.Start();
        Application.Run(); icon.Dispose();
    }
    private static Dictionary<string, object> Load()
    {
        if (!File.Exists(ConfigPath)) return new Dictionary<string, object> { { "schedule_mode", "interval" }, { "interval_minutes", 60 } };
        return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(File.ReadAllText(ConfigPath));
    }
    private static void Save(Dictionary<string, object> cfg)
    {
        var temp = ConfigPath + ".tmp";
        File.WriteAllText(temp, new JavaScriptSerializer().Serialize(cfg));
        File.Copy(temp, ConfigPath, true); File.Delete(temp);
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
        catch { MessageBox.Show("The LanLens agent configuration could not be read.", "LanLens Agent"); }
    }
}
