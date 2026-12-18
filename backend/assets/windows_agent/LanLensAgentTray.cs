using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32.SafeHandles;

// A per-user companion, never a second inventory service. All live operations
// go through the local service; the companion never reads agent credentials.
public static class LanLensAgentTray
{
    [STAThread] public static void Main(string[] args)
    {
        TrayNative.EnableDpi();
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        bool german = CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "de";
        bool configure = args.Length == 1 && args[0] == "--configure-server";
        string sid = WindowsIdentity.GetCurrent().User.Value;
        bool created;
        using (var single = new Mutex(true, "Local\\LanLensAgent." + (configure ? "Configure." : "Tray.") + sid, out created)) {
            if (!created) { TrayNative.ShowExisting(configure ? TrayUi.T(german, "Serverwechsel – LanLens Agent", "Change server – LanLens Agent") : "LanLens Agent"); Environment.ExitCode = configure ? 4 : 0; return; }
            try {
                var client = new NamedPipeAgentClient();
                if (configure) {
                    if (!new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator)) {
                        MessageBox.Show(TrayUi.T(german, "Der Serverwechsel benötigt Administratorrechte. Öffne ihn über die Agent-Einstellungen.", "Changing servers requires administrator rights. Open it from the agent settings."), "LanLens Agent", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        Environment.ExitCode = 1; return;
                    }
                    using (var dialog = new AgentServerForm(client, german)) { Application.Run(dialog); Environment.ExitCode = dialog.Succeeded ? 0 : dialog.OutcomeUnknown ? 3 : 2; }
                } else {
                    using (var context = new AgentTrayContext(client, german, args.Length == 1 && args[0] == "--show")) Application.Run(context);
                }
            } finally { single.ReleaseMutex(); }
        }
    }

    public static ProcessStartInfo ServerConfigurationStartInfo()
    {
        // Neither the URL nor the enrollment token is ever a process argument.
        string executable = typeof(LanLensAgentTray).Assembly.Location;
        return new ProcessStartInfo(executable, "--configure-server") { UseShellExecute = true, Verb = "runas", WorkingDirectory = Path.GetDirectoryName(executable) };
    }

    // Legacy compatibility for existing installations and ACL migration tests.
    // The new UI uses set_schedule IPC and waits for service acknowledgement.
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
        var saved = new Dictionary<string, object> { { "schedule_mode", mode }, { "interval_minutes", interval }, { "schedule_days", days }, { "schedule_time", time }, { "revision", Guid.NewGuid().ToString("N") } };
        var temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try {
            File.WriteAllText(temporary, new JavaScriptSerializer().Serialize(saved));
            if (File.Exists(path)) File.Replace(temporary, path, null); else File.Move(temporary, path);
        } finally { if (File.Exists(temporary)) File.Delete(temporary); }
    }
}

public interface IAgentControlClient
{
    Task<Dictionary<string, object>> RequestAsync(Dictionary<string, object> request);
}

public sealed class NamedPipeAgentClient : IAgentControlClient
{
    private readonly string _pipeName;
    public NamedPipeAgentClient() : this("LanLensAgent.Control.v1") { }
    // A separate pipe name allows native tests to verify that an impostor never
    // receives a request. Service authentication remains mandatory for all names.
    public NamedPipeAgentClient(string pipeName) { _pipeName = pipeName; }
    public async Task<Dictionary<string, object>> RequestAsync(Dictionary<string, object> request)
    {
        using (var pipe = new NamedPipeClientStream(".", _pipeName, PipeAccessRights.ReadWrite,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None)) {
            var operation = Task.Factory.StartNew(delegate {
                pipe.Connect(3000);
                // Authenticate the service BEFORE serializing or sending a token.
                TrayNative.VerifyServicePipe(pipe.SafePipeHandle);
                var serializer = new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 12 };
                var data = new UTF8Encoding(false, true).GetBytes(serializer.Serialize(request) + "\n");
                if (data.Length > 16384) throw new InvalidDataException("Agent request is too large");
                try { pipe.Write(data, 0, data.Length); pipe.Flush(); }
                finally { Array.Clear(data, 0, data.Length); }
                using (var bytes = new MemoryStream()) {
                    for (;;) {
                        int value = pipe.ReadByte();
                        if (value < 0) throw new IOException("Agent closed the connection");
                        if (value == 10) break;
                        if (bytes.Length >= 65536) throw new InvalidDataException("Agent reply is too large");
                        bytes.WriteByte((byte)value);
                    }
                    var reply = serializer.Deserialize<Dictionary<string, object>>(new UTF8Encoding(false, true).GetString(bytes.ToArray()));
                    if (reply == null || !reply.ContainsKey("ok") || !(reply["ok"] is bool)) throw new InvalidDataException("Invalid agent response");
                    return reply;
                }
            }, CancellationToken.None, TaskCreationOptions.None, TaskScheduler.Default);
            if (await Task.WhenAny(operation, Task.Delay(55000)) != operation) {
                pipe.Dispose();
                operation.ContinueWith(delegate(Task<Dictionary<string, object>> failed) { var ignored = failed.Exception; }, TaskContinuationOptions.OnlyOnFaulted);
                throw new TimeoutException("The agent did not respond");
            }
            return await operation;
        }
    }
}

internal static class TrayNative
{
    [StructLayout(LayoutKind.Sequential)] private struct ServiceStatusProcess {
        public uint Type, State, AcceptedControls, Win32ExitCode, ServiceExitCode, CheckPoint, WaitHint, ProcessId, Flags;
    }
    [DllImport("kernel32.dll", SetLastError = true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenSCManager(string machine, string database, uint access);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr OpenService(IntPtr manager, string name, uint access);
    [DllImport("advapi32.dll", SetLastError = true)] private static extern bool QueryServiceStatusEx(IntPtr service, int level, out ServiceStatusProcess status, int size, out int needed);
    [DllImport("advapi32.dll")] private static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("user32.dll")] private static extern bool SetProcessDPIAware();
    [DllImport("user32.dll")] private static extern bool SetProcessDpiAwarenessContext(IntPtr context);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr FindWindow(string className, string title);
    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr window);
    [DllImport("user32.dll")] private static extern bool PostMessage(IntPtr window, int message, IntPtr wParam, IntPtr lParam);
    public const int ShowMessage = 0x8000 + 181;
    public static void EnableDpi() { try { if (SetProcessDpiAwarenessContext(new IntPtr(-4))) return; } catch (EntryPointNotFoundException) { } try { SetProcessDPIAware(); } catch { } }
    public static void ShowExisting(string title) { IntPtr window = FindWindow(null, title); if (window != IntPtr.Zero) { PostMessage(window, ShowMessage, IntPtr.Zero, IntPtr.Zero); SetForegroundWindow(window); } }
    public static void VerifyServicePipe(SafePipeHandle pipe)
    {
        uint pipePid;
        if (!GetNamedPipeServerProcessId(pipe, out pipePid) || pipePid == 0) throw new UnauthorizedAccessException("Cannot authenticate agent pipe");
        IntPtr manager = OpenSCManager(null, null, 0x0001);
        if (manager == IntPtr.Zero) throw new UnauthorizedAccessException("Cannot query service manager");
        try {
            IntPtr service = OpenService(manager, "LanLensAgent", 0x0004);
            if (service == IntPtr.Zero) throw new IOException("LanLens service is not installed");
            try {
                ServiceStatusProcess status; int needed;
                if (!QueryServiceStatusEx(service, 0, out status, Marshal.SizeOf(typeof(ServiceStatusProcess)), out needed)
                    || status.State != 4 || status.ProcessId == 0 || status.ProcessId != pipePid)
                    throw new UnauthorizedAccessException("The pipe does not belong to the running LanLens service");
            } finally { CloseServiceHandle(service); }
        } finally { CloseServiceHandle(manager); }
    }
}

internal static class TrayUi
{
    public static string T(bool german, string de, string en) { return german ? de : en; }
    public static string Text(Dictionary<string, object> value, string key) { object item; return value != null && value.TryGetValue(key, out item) && item != null ? Convert.ToString(item, CultureInfo.InvariantCulture) : ""; }
    public static bool Ok(Dictionary<string, object> value) { object item; return value != null && value.TryGetValue("ok", out item) && item is bool && (bool)item; }
    public static Dictionary<string, object> Map(Dictionary<string, object> value, string key) { object item; return value != null && value.TryGetValue(key, out item) ? item as Dictionary<string, object> : null; }
    public static IEnumerable Items(Dictionary<string, object> value, string key) { object item; return value != null && value.TryGetValue(key, out item) && !(item is string) && item is IEnumerable ? (IEnumerable)item : new object[0]; }
    public static Dictionary<string, object> Command(string command) { return new Dictionary<string, object> { { "command", command } }; }
    public static Color Accent { get { return SystemInformation.HighContrast ? SystemColors.Highlight : Color.FromArgb(35, 95, 196); } }
    public static Color Muted { get { return SystemInformation.HighContrast ? SystemColors.ControlText : Color.FromArgb(89, 99, 114); } }
    public static Color Success { get { return SystemInformation.HighContrast ? SystemColors.ControlText : Color.FromArgb(38, 115, 66); } }
    public static Color Error { get { return SystemInformation.HighContrast ? SystemColors.ControlText : Color.FromArgb(166, 42, 48); } }
    public static Icon Logo() { try { return Icon.ExtractAssociatedIcon(typeof(LanLensAgentTray).Assembly.Location) ?? (Icon)SystemIcons.Information.Clone(); } catch { return (Icon)SystemIcons.Information.Clone(); } }
    public static Label Label(string name, string text, bool strong) { return new Label { Name = name, Text = text, AutoSize = true, Dock = DockStyle.Fill, Margin = new Padding(0, 7, 12, 7), Font = new Font("Segoe UI", strong ? 10 : 9.5f, strong ? FontStyle.Bold : FontStyle.Regular) }; }
    public static Button Button(string name, string text, bool primary) {
        var button = new Button { Name = name, Text = text, AccessibleName = text.Replace("&", ""), AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Padding = new Padding(12, 5, 12, 5), Margin = new Padding(0, 4, 8, 4), FlatStyle = FlatStyle.Flat, UseVisualStyleBackColor = !primary };
        button.FlatAppearance.BorderColor = primary ? Accent : SystemColors.ControlDark;
        if (primary) { button.BackColor = Accent; button.ForeColor = SystemColors.HighlightText; }
        return button;
    }
    public static string LocalTime(string value, bool german) {
        DateTimeOffset instant;
        return DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out instant)
            ? instant.ToLocalTime().ToString("g", german ? CultureInfo.GetCultureInfo("de-DE") : CultureInfo.CurrentCulture)
            : T(german, "Noch kein Eintrag", "No record yet");
    }
    public static string TransportError(Exception error, bool german) {
        if (error is TimeoutException) return T(german, "Der Agent antwortet nicht rechtzeitig. Prüfe den Windows-Dienst und versuche es erneut.", "The agent did not respond in time. Check the Windows service and retry.");
        if (error is UnauthorizedAccessException) return T(german, "Der Agent-Dienst konnte nicht sicher bestätigt werden oder der Zugriff wurde verweigert. Es wurden keine Zugangsdaten gesendet.", "The agent service could not be authenticated or access was denied. No credentials were sent.");
        if (error is InvalidDataException) return T(german, "Der Agent hat eine ungültige Antwort geliefert. Prüfe, ob Dienst und Tray gemeinsam aktualisiert wurden.", "The agent returned an invalid response. Check that the service and tray were updated together.");
        return T(german, "Der LanLens-Dienst ist nicht erreichbar. Starte den Dienst oder repariere die Installation.", "The LanLens service is unavailable. Start the service or repair the installation.");
    }
    public static bool ValidServer(string value) {
        Uri uri;
        return Uri.TryCreate(value, UriKind.Absolute, out uri) && uri.Scheme == "https" && !String.IsNullOrEmpty(uri.Host)
            && String.IsNullOrEmpty(uri.UserInfo) && String.IsNullOrEmpty(uri.Query) && String.IsNullOrEmpty(uri.Fragment)
            && !value.Contains("\\") && !Regex.IsMatch(value, @"\s");
    }
}

internal sealed class AgentTrayContext : ApplicationContext
{
    private readonly AgentWindow _window;
    private readonly NotifyIcon _icon;
    public AgentTrayContext(IAgentControlClient client, bool german, bool show)
    {
        _window = new AgentWindow(client, german, true);
        var menu = new ContextMenuStrip();
        var status = menu.Items.Add(TrayUi.T(german, "Agent wird geprüft …", "Checking agent…")); status.Enabled = false;
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(TrayUi.T(german, "&Status öffnen", "Open &status"), null, delegate { _window.OpenTab(0); });
        menu.Items.Add(TrayUi.T(german, "Jetzt &synchronisieren", "&Synchronize now"), null, async delegate { _window.OpenTab(0); await _window.SynchronizeAsync(); });
        menu.Items.Add(TrayUi.T(german, "&Einstellungen", "S&ettings"), null, delegate { _window.OpenTab(1); });
        menu.Items.Add(TrayUi.T(german, "&Protokoll", "&Logs"), null, delegate { _window.OpenTab(2); });
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add(TrayUi.T(german, "Tray &beenden (Dienst läuft weiter)", "E&xit tray (service keeps running)"), null, delegate { ExitThread(); });
        _icon = new NotifyIcon { Icon = TrayUi.Logo(), Text = "LanLens Agent", ContextMenuStrip = menu, Visible = true };
        _icon.DoubleClick += delegate { _window.OpenTab(0); };
        _window.StatusChanged += delegate { status.Text = _window.StatusText; string hint = "LanLens Agent: " + _window.StatusText; _icon.Text = hint.Substring(0, Math.Min(63, hint.Length)); };
        IntPtr handle = _window.Handle;
        _window.BeginInvoke(new Action(delegate { _window.StartMonitoring(); if (show) _window.OpenTab(0); }));
    }
    protected override void ExitThreadCore() { _icon.Visible = false; _icon.Icon.Dispose(); _icon.ContextMenuStrip.Dispose(); _icon.Dispose(); _window.AllowClose = true; _window.Close(); _window.Dispose(); base.ExitThreadCore(); }
}

public sealed class AgentWindow : Form
{
    private readonly IAgentControlClient _client;
    private readonly bool _german, _monitor;
    private readonly TabControl _tabs;
    private readonly Label _state, _headerServer, _message, _last, _next, _zone, _schedule, _lastError, _scheduleNote, _settingsNote, _logNote, _agentVersion, _update;
    private readonly TextBox _server;
    private readonly ComboBox _owner, _mode, _level;
    private readonly NumericUpDown _minutes;
    private readonly DateTimePicker _time;
    private readonly CheckBox[] _days = new CheckBox[7];
    private readonly FlowLayoutPanel _intervalPanel;
    private readonly TableLayoutPanel _weeklyPanel;
    private readonly Button _sync, _save, _test, _change, _refreshLogs, _copyLogs;
    private readonly DataGridView _logs;
    private readonly List<Dictionary<string, object>> _logRows = new List<Dictionary<string, object>>();
    private System.Windows.Forms.Timer _timer;
    private bool _busy, _refreshing, _logsLoading, _binding, _dirty, _available;
    private string _currentState = "", _currentServer = "";
    public bool AllowClose { get; set; }
    public string StatusText { get { return _state.Text; } }
    public event EventHandler StatusChanged;

    public AgentWindow(IAgentControlClient client, bool german, bool monitor)
    {
        _client = client; _german = german; _monitor = monitor;
        Text = "LanLens Agent"; Name = "AgentWindow"; Icon = TrayUi.Logo();
        Font = new Font("Segoe UI", 9.5f); AutoScaleDimensions = new SizeF(96, 96); AutoScaleMode = AutoScaleMode.Dpi;
        BackColor = SystemColors.Window; ForeColor = SystemColors.WindowText;
        ClientSize = new Size(690, 720); MinimumSize = new Size(620, 600); StartPosition = FormStartPosition.CenterScreen;
        var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(18) };
        root.RowStyles.Add(new RowStyle(SizeType.AutoSize)); root.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var header = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 3, Margin = new Padding(0, 0, 0, 14) };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 46)); header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100)); header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var logo = new PictureBox { Size = new Size(32, 32), SizeMode = PictureBoxSizeMode.Zoom, Image = Icon.ToBitmap(), Margin = new Padding(0, 9, 10, 0), AccessibleName = "LanLens" };
        var heading = new TableLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, ColumnCount = 1, Margin = Padding.Empty };
        _state = TrayUi.Label("AgentState", T("Agent wird geprüft …", "Checking agent…"), true);
        _headerServer = TrayUi.Label("HeaderServer", Environment.MachineName, false); _headerServer.ForeColor = TrayUi.Muted;
        heading.Controls.Add(_state); heading.Controls.Add(_headerServer);
        _sync = TrayUi.Button("SyncNow", T("Jetzt &synchronisieren", "&Synchronize now"), true);
        _sync.Click += async delegate { await SynchronizeAsync(); };
        header.Controls.Add(logo, 0, 0); header.Controls.Add(heading, 1, 0); header.Controls.Add(_sync, 2, 0); root.Controls.Add(header, 0, 0);
        _tabs = new TabControl { Name = "AgentTabs", Dock = DockStyle.Fill, Padding = new Point(18, 8) };
        var statusPage = new TabPage(T("Status", "Status")) { UseVisualStyleBackColor = true, Padding = new Padding(16), AutoScroll = true };
        var settingsPage = new TabPage(T("Einstellungen", "Settings")) { UseVisualStyleBackColor = true, Padding = new Padding(16), AutoScroll = true };
        var logsPage = new TabPage(T("Protokoll", "Logs")) { UseVisualStyleBackColor = true, Padding = new Padding(16) };
        _tabs.TabPages.AddRange(new[] { statusPage, settingsPage, logsPage }); root.Controls.Add(_tabs, 0, 1);
        _message = TrayUi.Label("ActionResult", T("Das Fenster lässt sich in den Infobereich schließen. Der Dienst läuft weiter.", "Closing this window keeps it in the notification area. The service keeps running."), false);
        _message.ForeColor = TrayUi.Muted; _message.Margin = new Padding(0, 12, 0, 0); root.Controls.Add(_message, 0, 2);
        Controls.Add(root);
        var statusTable = Table(2); statusTable.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 170)); statusTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        AddStatus(statusTable, T("Zielserver", "Current server"), "StatusServer", out _serverStatus);
        AddStatus(statusTable, T("Letzter erfolgreicher Sync", "Last successful sync"), "LastSuccess", out _last);
        AddStatus(statusTable, T("Nächster Sync", "Next sync"), "NextDue", out _next);
        AddStatus(statusTable, T("Zeitplan", "Schedule"), "ScheduleSummary", out _schedule);
        AddStatus(statusTable, T("Lokale Zeitzone", "Local timezone"), "Timezone", out _zone);
        AddStatus(statusTable, T("Agent-Version", "Agent version"), "AgentVersion", out _agentVersion);
        AddStatus(statusTable, T("Zentrales Update", "Central update"), "UpdateStatus", out _update);
        AddStatus(statusTable, T("Letzter Hinweis", "Last diagnostic"), "LastError", out _lastError);
        statusPage.Controls.Add(statusTable);

        var settings = Table(1);
        settings.Controls.Add(TrayUi.Label("ServerCaption", T("Zielserver", "Current server"), true));
        _server = new TextBox { Name = "CurrentServer", ReadOnly = true, Dock = DockStyle.Fill, AccessibleName = T("Aktueller Zielserver", "Current server"), Margin = new Padding(0, 2, 0, 6) };
        settings.Controls.Add(_server);
        var serverActions = Flow();
        _test = TrayUi.Button("TestServer", T("Verbindung &prüfen", "&Test connection"), false); _test.Click += async delegate { await TestServerAsync(); };
        _change = TrayUi.Button("ChangeServer", T("Server &wechseln …", "&Change server…"), false); _change.Click += async delegate { await LaunchServerChangeAsync(); };
        serverActions.Controls.AddRange(new Control[] { _test, _change }); settings.Controls.Add(serverActions);
        settings.Controls.Add(TrayUi.Label("OwnerCaption", T("Zeitplan verwalten", "Manage schedule"), true));
        _owner = Combo("ScheduleOwner", new[] { T("An diesem Gerät", "On this device"), T("Zentral im LanLens-Server", "In the LanLens server") }); _owner.AccessibleName = T("Zeitplan verwalten", "Manage schedule"); settings.Controls.Add(_owner);
        settings.Controls.Add(TrayUi.Label("ModeCaption", T("Synchronisierung", "Synchronization"), false));
        _mode = Combo("ScheduleMode", new[] { T("Regelmäßiges Intervall", "Regular interval"), T("Wochentage und Uhrzeit", "Weekdays and time") }); _mode.AccessibleName = T("Synchronisierung", "Synchronization"); settings.Controls.Add(_mode);
        _intervalPanel = Flow(); _minutes = new NumericUpDown { Name = "IntervalMinutes", Minimum = 5, Maximum = 1440, Value = 60, Width = 100, AccessibleName = T("Intervall in Minuten", "Interval in minutes"), Margin = new Padding(0, 8, 12, 8) };
        _intervalPanel.Controls.Add(_minutes); _intervalPanel.Controls.Add(TrayUi.Label("IntervalHint", T("Minuten (5–1.440)", "minutes (5–1,440)"), false)); settings.Controls.Add(_intervalPanel);
        _weeklyPanel = Table(1); var weekdays = Flow(); string[] dayNames = german ? new[] { "Mo", "Di", "Mi", "Do", "Fr", "Sa", "So" } : new[] { "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun" };
        for (int i = 0; i < 7; i++) { _days[i] = new CheckBox { Name = "Day" + i, Text = dayNames[i], AutoSize = true, Checked = i < 5, AccessibleName = CultureInfo.GetCultureInfo(german ? "de-DE" : "en-US").DateTimeFormat.GetDayName((DayOfWeek)((i + 1) % 7)), Margin = new Padding(0, 7, 12, 7) }; _days[i].CheckedChanged += DraftChanged; weekdays.Controls.Add(_days[i]); }
        _weeklyPanel.Controls.Add(weekdays); var timeRow = Flow(); timeRow.Controls.Add(TrayUi.Label("TimeCaption", T("Lokale Uhrzeit", "Local time"), false));
        _time = new DateTimePicker { Name = "ScheduleTime", Format = DateTimePickerFormat.Custom, CustomFormat = "HH:mm", ShowUpDown = true, Width = 105, Value = DateTime.Today.AddHours(9), AccessibleName = T("Lokale Uhrzeit", "Local time"), Margin = new Padding(0, 5, 0, 5) };
        timeRow.Controls.Add(_time); _weeklyPanel.Controls.Add(timeRow); settings.Controls.Add(_weeklyPanel);
        _scheduleNote = TrayUi.Label("ScheduleNote", "", false); _scheduleNote.ForeColor = TrayUi.Muted; settings.Controls.Add(_scheduleNote);
        var saveRow = Flow(); _save = TrayUi.Button("SaveSchedule", T("Zeitplan &speichern", "&Save schedule"), true); _save.Click += async delegate { await SaveScheduleAsync(); }; saveRow.Controls.Add(_save); settings.Controls.Add(saveRow);
        _settingsNote = TrayUi.Label("SettingsResult", T("Änderungen werden erst mit Speichern übernommen.", "Changes take effect only after saving."), false); _settingsNote.ForeColor = TrayUi.Muted; settings.Controls.Add(_settingsNote);
        settingsPage.Controls.Add(settings);
        _owner.SelectedIndexChanged += DraftChanged; _mode.SelectedIndexChanged += DraftChanged; _minutes.ValueChanged += DraftChanged; _time.ValueChanged += DraftChanged;

        var logLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3 };
        logLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize)); logLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); logLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var logActions = Flow(); _level = Combo("LogLevel", new[] { T("Alle Meldungen", "All levels"), "INFO", "WARN", "ERROR" }); _level.AccessibleName = T("Meldungsstufe", "Log level"); _level.Dock = DockStyle.None; _level.Width = 150; _level.Margin = new Padding(0, 7, 12, 0);
        _refreshLogs = TrayUi.Button("RefreshLogs", T("&Aktualisieren", "&Refresh"), false); _refreshLogs.Click += async delegate { await RefreshLogsAsync(); };
        _copyLogs = TrayUi.Button("CopyLogs", T("Sichtbare Zeilen &kopieren", "&Copy visible rows"), false); _copyLogs.Click += delegate { try { string text = VisibleLogText(); if (text.Length > 0) Clipboard.SetText(text); _logNote.Text = T("Sichtbare Protokollzeilen kopiert.", "Visible log rows copied."); } catch (ExternalException) { _logNote.Text = T("Die Zwischenablage ist belegt. Versuche es erneut.", "The clipboard is busy. Please retry."); } };
        logActions.Controls.AddRange(new Control[] { _level, _refreshLogs, _copyLogs }); logLayout.Controls.Add(logActions, 0, 0);
        _logs = new DataGridView { Name = "LogEntries", Dock = DockStyle.Fill, ReadOnly = true, AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false, SelectionMode = DataGridViewSelectionMode.FullRowSelect, AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.DisplayedCells, BackgroundColor = SystemColors.Window, BorderStyle = BorderStyle.FixedSingle, AccessibleName = T("Agent-Protokoll", "Agent log"), ClipboardCopyMode = DataGridViewClipboardCopyMode.EnableWithoutHeaderText };
        _logs.Columns.Add(new DataGridViewTextBoxColumn { Name = "Timestamp", HeaderText = T("Lokale Zeit", "Local time"), Width = 145, SortMode = DataGridViewColumnSortMode.NotSortable });
        _logs.Columns.Add(new DataGridViewTextBoxColumn { Name = "Level", HeaderText = T("Stufe", "Level"), Width = 65, SortMode = DataGridViewColumnSortMode.NotSortable });
        _logs.Columns.Add(new DataGridViewTextBoxColumn { Name = "Message", HeaderText = T("Meldung", "Message"), AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill, MinimumWidth = 160, SortMode = DataGridViewColumnSortMode.NotSortable });
        _logs.DefaultCellStyle.WrapMode = DataGridViewTriState.True; logLayout.Controls.Add(_logs, 0, 1);
        _logNote = TrayUi.Label("LogResult", T("Die letzten bis zu 100 Einträge; lokale Zeit. Aufbewahrung: 30 Tage.", "Up to 100 recent entries, in local time. Retention: 30 days."), false); _logNote.ForeColor = TrayUi.Muted; logLayout.Controls.Add(_logNote, 0, 2); logsPage.Controls.Add(logLayout);
        _level.SelectedIndexChanged += delegate { RenderLogs(); }; _tabs.SelectedIndexChanged += async delegate { if (_tabs.SelectedIndex == 2) await RefreshLogsAsync(); };
        FormClosing += delegate(object sender, FormClosingEventArgs e) { if (!AllowClose && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; Hide(); } };
        UpdateControls();
    }
    private readonly Label _serverStatus;
    private string T(string de, string en) { return TrayUi.T(_german, de, en); }
    private static TableLayoutPanel Table(int columns) { return new TableLayoutPanel { ColumnCount = columns, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Dock = DockStyle.Top, Margin = Padding.Empty, Padding = Padding.Empty }; }
    private static FlowLayoutPanel Flow() { return new FlowLayoutPanel { AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, Dock = DockStyle.Fill, WrapContents = true, Margin = Padding.Empty, Padding = Padding.Empty }; }
    private static ComboBox Combo(string name, string[] items) { var result = new ComboBox { Name = name, AccessibleName = name, Dock = DockStyle.Fill, DropDownStyle = ComboBoxStyle.DropDownList, Margin = new Padding(0, 2, 0, 6) }; result.Items.AddRange(items); result.SelectedIndex = 0; return result; }
    private static void AddStatus(TableLayoutPanel table, string caption, string name, out Label value) { int row = table.RowCount++; var label = TrayUi.Label(name + "Caption", caption, false); label.ForeColor = TrayUi.Muted; value = TrayUi.Label(name, "—", false); table.Controls.Add(label, 0, row); table.Controls.Add(value, 1, row); }
    public void OpenTab(int index) { _tabs.SelectedIndex = index; Show(); WindowState = FormWindowState.Normal; Activate(); }
    protected override void WndProc(ref Message message) { if (message.Msg == TrayNative.ShowMessage) { OpenTab(0); return; } base.WndProc(ref message); }
    internal void StartMonitoring() { if (!_monitor || _timer != null) return; _timer = new System.Windows.Forms.Timer { Interval = 5000 }; _timer.Tick += async delegate { await RefreshStatusAsync(); }; _timer.Start(); BeginInvoke(new Action(async delegate { await RefreshStatusAsync(); })); }
    protected override void Dispose(bool disposing) { if (disposing) { if (_timer != null) _timer.Dispose(); if (Icon != null) Icon.Dispose(); } base.Dispose(disposing); }
    private void DraftChanged(object sender, EventArgs e) { if (!_binding) { _dirty = true; _settingsNote.Text = T("Nicht gespeicherte Änderungen.", "Unsaved changes."); _settingsNote.ForeColor = TrayUi.Muted; } UpdateControls(); }
    private void UpdateControls() {
        bool available = _available && !_busy && (_currentState == "idle" || _currentState == "error" || _currentState == "syncing" || _currentState == "queued");
        _sync.Enabled = available && _currentState != "syncing" && _currentState != "queued";
        _save.Enabled = available; _test.Enabled = available && _currentServer.Length > 0; _change.Enabled = available && _currentState != "syncing";
        _owner.Enabled = available; bool local = available && _owner.SelectedIndex == 0;
        _mode.Enabled = local; _minutes.Enabled = local; _time.Enabled = local; foreach (var day in _days) day.Enabled = local;
        _intervalPanel.Visible = _mode.SelectedIndex == 0; _weeklyPanel.Visible = _mode.SelectedIndex == 1;
        _scheduleNote.Text = _owner.SelectedIndex == 1 ? T("Der Server verwaltet den Zeitplan. Speichern lädt ihn sofort; spätere Serveränderungen werden automatisch im Hintergrund abgefragt.", "The server manages the schedule. Saving loads it now; later server changes are checked automatically in the background.") : T("Zeitzone dieses Geräts: ", "This device's timezone: ") + TimeZoneInfo.Local.Id + T(". Manuelles Synchronisieren bleibt möglich.", ". Manual synchronization remains available.");
    }
    private void Result(string message, bool error) { if (IsDisposed) return; _message.Text = message; _message.ForeColor = error ? TrayUi.Error : TrayUi.Muted; }
    public async Task RefreshStatusAsync() {
        if (_refreshing || IsDisposed) return; _refreshing = true;
        try { var reply = await _client.RequestAsync(TrayUi.Command("status")); if (!IsDisposed) { if (!TrayUi.Ok(reply)) throw new IOException(); bool recovered = !_available; ApplyStatus(reply); if (recovered) Result(T("Agent-Dienst verbunden.", "Connected to the agent service."), false); } }
        catch (Exception error) { if (!IsDisposed) { _available = false; _state.Text = T("Dienst nicht erreichbar", "Service unavailable"); _state.ForeColor = TrayUi.Muted; _next.Text = "—"; Result(TrayUi.TransportError(error, _german), true); UpdateControls(); if (StatusChanged != null) StatusChanged(this, EventArgs.Empty); } }
        finally { _refreshing = false; }
    }
    public void ApplyStatus(Dictionary<string, object> reply) {
        if (!TrayUi.Ok(reply)) throw new InvalidDataException("Invalid status");
        _available = true; _currentState = TrayUi.Text(reply, "state"); _currentServer = TrayUi.Text(reply, "serverUrl");
        _state.ForeColor = TrayUi.Muted;
        switch (_currentState) {
            case "idle": _state.Text = T("Dienst läuft – bereit", "Service running – ready"); _state.ForeColor = TrayUi.Success; break;
            case "syncing": _state.Text = T("Synchronisierung läuft …", "Synchronization in progress…"); _state.ForeColor = TrayUi.Accent; break;
            case "queued": _state.Text = T("Synchronisierung vorgemerkt", "Synchronization queued"); _state.ForeColor = TrayUi.Accent; break;
            case "changing_server": _state.Text = T("Serverwechsel läuft …", "Changing server…"); break;
            case "updating": _state.Text = T("Agent wird aktualisiert …", "Agent update in progress…"); _state.ForeColor = TrayUi.Accent; break;
            case "stopping": _state.Text = T("Dienst wird beendet …", "Service stopping…"); break;
            case "error": _state.Text = T("Letzter Sync fehlgeschlagen", "Last sync failed"); _state.ForeColor = TrayUi.Error; break;
            default: _state.Text = T("Dienststatus unbekannt", "Unknown service status"); break;
        }
        _headerServer.Text = String.IsNullOrEmpty(_currentServer) ? Environment.MachineName : _currentServer; _server.Text = _currentServer; _serverStatus.Text = _currentServer;
        _last.Text = TrayUi.LocalTime(TrayUi.Text(reply, "lastSuccessAt"), _german); _next.Text = TrayUi.LocalTime(TrayUi.Text(reply, "nextDueAt"), _german);
        string position = TrayUi.Text(reply, "queuePosition"); if (position.Length > 0 && position != "0") _next.Text += T(" · Warteschlange, Position ", " · queue position ") + position;
        _zone.Text = TrayUi.Text(reply, "timezone"); if (_zone.Text.Length == 0) _zone.Text = TimeZoneInfo.Local.Id;
        _agentVersion.Text = TrayUi.Text(reply, "agentVersion"); if (_agentVersion.Text.Length == 0) _agentVersion.Text = T("Nicht gemeldet", "Not reported");
        string build = TrayUi.Text(reply, "agentBuild"); if (build.Length > 0) _agentVersion.Text += "\n" + build;
        switch (TrayUi.Text(reply, "updateStatus")) {
            case "downloading": _update.Text = T("Update wird heruntergeladen", "Downloading update"); break;
            case "installing": _update.Text = T("Update wird installiert; Dienst startet neu", "Installing update; service is restarting"); break;
            case "succeeded": _update.Text = T("Update erfolgreich", "Update completed"); break;
            case "failed": _update.Text = T("Update fehlgeschlagen", "Update failed"); break;
            case "rolled_back": _update.Text = T("Update zurückgerollt", "Update rolled back"); break;
            default: _update.Text = T("Kein Update ausstehend", "No update pending"); break;
        }
        _update.ForeColor = TrayUi.Text(reply, "updateStatus") == "failed" ? TrayUi.Error : TrayUi.Muted;
        string updatedAt = TrayUi.Text(reply, "lastUpdateAt"), updateMessage = TrayUi.Text(reply, "updateMessage");
        if (updatedAt.Length > 0) _update.Text += " · " + TrayUi.LocalTime(updatedAt, _german);
        if (updateMessage.Length > 0) _update.Text += "\n" + updateMessage;
        _lastError.Text = TrayUi.Text(reply, "lastError");
        if (_lastError.Text.Length == 0) _lastError.Text = TrayUi.Text(reply, "warning");
        if (_lastError.Text.Length == 0) _lastError.Text = T("Kein Fehler gemeldet", "No error reported");
        var schedule = TrayUi.Map(reply, "schedule") ?? new Dictionary<string, object>();
        bool central = TrayUi.Text(reply, "owner") == "server"; bool weekly = TrayUi.Text(schedule, "mode") == "weekly";
        int interval; if (!Int32.TryParse(TrayUi.Text(schedule, "intervalMinutes"), out interval)) interval = 60;
        var selected = new HashSet<int>(); foreach (var day in TrayUi.Items(schedule, "days")) { int index; if (Int32.TryParse(Convert.ToString(day), out index) && index >= 0 && index < 7) selected.Add(index); }
        var names = new List<string>(); for (int i = 0; i < 7; i++) if (selected.Contains(i)) names.Add(_days[i].Text);
        _schedule.Text = (weekly ? String.Join(", ", names) + " · " + TrayUi.Text(schedule, "time") : String.Format(T("Alle {0} Minuten", "Every {0} minutes"), interval)) + " · " + (central ? T("zentral verwaltet", "server managed") : T("lokal verwaltet", "locally managed"));
        if (!_dirty) { _binding = true; try { _owner.SelectedIndex = central ? 1 : 0; _mode.SelectedIndex = weekly ? 1 : 0; _minutes.Value = Math.Max(5, Math.Min(1440, interval)); foreach (var day in _days) day.Checked = selected.Contains(Array.IndexOf(_days, day)); DateTime time; if (DateTime.TryParseExact(TrayUi.Text(schedule, "time"), "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out time)) _time.Value = DateTime.Today.Add(time.TimeOfDay); } finally { _binding = false; } }
        UpdateControls(); if (StatusChanged != null) StatusChanged(this, EventArgs.Empty);
    }
    public Dictionary<string, object> ScheduleRequest() {
        var selected = new List<int>(); for (int i = 0; i < 7; i++) if (_days[i].Checked) selected.Add(i);
        if (_owner.SelectedIndex == 0 && _mode.SelectedIndex == 1 && selected.Count == 0) throw new InvalidDataException(T("Wähle mindestens einen Wochentag.", "Select at least one weekday."));
        return new Dictionary<string, object> { { "command", "set_schedule" }, { "owner", _owner.SelectedIndex == 1 ? "server" : "local" }, { "schedule", new Dictionary<string, object> { { "mode", _mode.SelectedIndex == 1 ? "weekly" : "interval" }, { "intervalMinutes", Decimal.ToInt32(_minutes.Value) }, { "days", selected.ToArray() }, { "time", _time.Value.ToString("HH:mm", CultureInfo.InvariantCulture) } } } };
    }
    private async Task<bool> SendAsync(Dictionary<string, object> request) {
        if (_busy) return false; _busy = true; UpdateControls(); Result(T("Wird ausgeführt …", "Working…"), false);
        try { var reply = await _client.RequestAsync(request); if (IsDisposed) return false; bool ok = TrayUi.Ok(reply); string message = TrayUi.Text(reply, "message"); Result(message.Length > 0 ? message : (ok ? T("Vom Dienst bestätigt.", "Acknowledged by the service.") : T("Aktion fehlgeschlagen.", "Action failed.")), !ok); return ok; }
        catch (Exception error) { Result(TrayUi.TransportError(error, _german), true); return false; }
        finally { _busy = false; if (!IsDisposed) UpdateControls(); }
    }
    public async Task SynchronizeAsync() { if (await SendAsync(TrayUi.Command("sync"))) await RefreshStatusAsync(); }
    public async Task SaveScheduleAsync() {
        Dictionary<string, object> request;
        try { request = ScheduleRequest(); } catch (InvalidDataException error) { _settingsNote.Text = error.Message; _settingsNote.ForeColor = TrayUi.Error; return; }
        if (await SendAsync(request)) { _dirty = false; _settingsNote.Text = T("Zeitplan vom Dienst übernommen.", "Schedule acknowledged by the service."); _settingsNote.ForeColor = TrayUi.Success; await RefreshStatusAsync(); }
        else { _settingsNote.Text = _message.Text; _settingsNote.ForeColor = TrayUi.Error; }
    }
    public async Task TestServerAsync() { var request = TrayUi.Command("test_server"); request["serverUrl"] = _currentServer; await SendAsync(request); }
    public void ApplyServerChangeResult(int exitCode) {
        switch (exitCode) {
            case 0: Result(T("Serverwechsel abgeschlossen.", "Server change completed."), false); break;
            case 2: Result(T("Serverwechsel nicht übernommen oder abgebrochen.", "Server change was cancelled or not applied."), false); break;
            case 3: Result(T("Die Bestätigung des Serverwechsels ging verloren. Prüfe den aktiven Zielserver im Status, bevor du es erneut versuchst.", "The server-change confirmation was lost. Check the active server in Status before retrying."), true); break;
            case 4: Result(T("Der Serverwechsel ist bereits in einem anderen Fenster geöffnet. Schließe ihn dort ab; der Status wird automatisch aktualisiert.", "Server configuration is already open in another window. Complete it there; status refreshes automatically."), false); break;
            default: Result(T("Das Administratorfenster konnte den Serverwechsel nicht abschließen. Prüfe den aktiven Zielserver im Status.", "The administrator window could not complete the server change. Check the active server in Status."), true); break;
        }
    }
    private async Task LaunchServerChangeAsync() {
        if (_busy) return; _busy = true; UpdateControls(); Result(T("Der Serverwechsel öffnet sich mit Administratorrechten.", "Server configuration is opening with administrator rights."), false);
        try {
            using (var process = Process.Start(LanLensAgentTray.ServerConfigurationStartInfo())) {
                if (process == null) throw new IOException();
                await Task.Factory.StartNew(delegate { process.WaitForExit(); }, CancellationToken.None, TaskCreationOptions.None, TaskScheduler.Default);
                ApplyServerChangeResult(process.ExitCode);
            }
            await RefreshStatusAsync();
        } catch (Win32Exception error) { Result(error.NativeErrorCode == 1223 ? T("Administratorabfrage abgebrochen. Die Verbindung bleibt unverändert.", "Administrator prompt cancelled. The connection is unchanged.") : T("Das Administratorfenster konnte nicht geöffnet werden.", "The administrator window could not be opened."), error.NativeErrorCode != 1223); }
        catch (Exception error) { Result(TrayUi.TransportError(error, _german), true); }
        finally { _busy = false; if (!IsDisposed) UpdateControls(); }
    }
    public async Task RefreshLogsAsync() {
        if (_logsLoading || IsDisposed) return; _logsLoading = true; _refreshLogs.Enabled = false;
        try { var reply = await _client.RequestAsync(TrayUi.Command("logs")); if (IsDisposed) return; if (!TrayUi.Ok(reply)) { _logNote.Text = TrayUi.Text(reply, "message"); _logNote.ForeColor = TrayUi.Error; return; } _logRows.Clear(); foreach (var row in TrayUi.Items(reply, "logs")) { var entry = row as Dictionary<string, object>; if (entry != null && _logRows.Count < 100) _logRows.Add(entry); } RenderLogs(); _logNote.Text = String.Format(T("{0} Einträge · lokale Zeit: {1} · Aufbewahrung: 30 Tage", "{0} entries · local time: {1} · retention: 30 days"), _logRows.Count, TimeZoneInfo.Local.Id); _logNote.ForeColor = TrayUi.Muted; }
        catch (Exception error) { if (!IsDisposed) { _logNote.Text = TrayUi.TransportError(error, _german); _logNote.ForeColor = TrayUi.Error; } }
        finally { _logsLoading = false; if (!IsDisposed) _refreshLogs.Enabled = true; }
    }
    private void RenderLogs() { _logs.Rows.Clear(); string level = _level.SelectedIndex == 0 ? "" : Convert.ToString(_level.SelectedItem); foreach (var row in _logRows) { string kind = TrayUi.Text(row, "level"); if (level.Length > 0 && kind != level) continue; int index = _logs.Rows.Add(TrayUi.LocalTime(TrayUi.Text(row, "timestamp"), _german), kind, TrayUi.Text(row, "message")); if (kind == "ERROR") _logs.Rows[index].Cells[1].Style.ForeColor = TrayUi.Error; } _copyLogs.Enabled = _logs.Rows.Count > 0; }
    public string VisibleLogText() { var text = new StringBuilder(); foreach (DataGridViewRow row in _logs.Rows) text.AppendLine(Convert.ToString(row.Cells[0].Value) + "\t" + Convert.ToString(row.Cells[1].Value) + "\t" + Convert.ToString(row.Cells[2].Value)); return text.ToString(); }
}

public sealed class AgentServerForm : Form
{
    private readonly IAgentControlClient _client;
    private readonly bool _german;
    private readonly TextBox _server, _token;
    private readonly CheckBox _trust;
    private readonly Label _message;
    private readonly Button _test, _apply, _cancel;
    private readonly Panel _viewport;
    private readonly Panel _content, _actions;
    private bool _busy, _layingOut, _layoutQueued;
    public bool Succeeded { get; private set; }
    public bool OutcomeUnknown { get; private set; }
    public AgentServerForm(IAgentControlClient client, bool german)
    {
        _client = client; _german = german;
        Text = T("Serverwechsel – LanLens Agent", "Change server – LanLens Agent"); Name = "AgentServerForm"; Icon = TrayUi.Logo();
        Font = new Font("Segoe UI", 9.5f); AutoScaleDimensions = new SizeF(96, 96); AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(590, 500); MinimumSize = new Size(540, 440); StartPosition = FormStartPosition.CenterScreen;
        Padding = new Padding(22);
        _viewport = new Panel { Name = "ServerViewport", Dock = DockStyle.Fill, Padding = Padding.Empty, AutoScroll = true };
        _content = new Panel { Name = "ServerContent", Margin = Padding.Empty, Location = Point.Empty };
        var root = _content;
        root.Controls.Add(TrayUi.Label("ChangeHeading", T("Mit einem neuen Server verbinden", "Connect to a new server"), true));
        root.Controls.Add(TrayUi.Label("ChangeHint", T("Die bisherige Verbindung bleibt erhalten, bis Registrierung und Geräteidentität am neuen Server geprüft wurden und die neue Konfiguration gespeichert ist.", "The current connection is kept until enrollment and device identity are verified with the new server and the new configuration is saved."), false));
        root.Controls.Add(TrayUi.Label("NewServerCaption", T("HTTPS-Zielserver", "HTTPS server URL"), false));
        _server = new TextBox { Name = "NewServer", Dock = DockStyle.Fill, MaxLength = 2048, AccessibleName = T("Neuer HTTPS-Zielserver", "New HTTPS server URL") }; root.Controls.Add(_server);
        root.Controls.Add(TrayUi.Label("TokenCaption", T("Registrierungstoken des neuen Servers", "Enrollment token from the new server"), false));
        _token = new TextBox { Name = "EnrollmentToken", Dock = DockStyle.Fill, UseSystemPasswordChar = true, MaxLength = 512, AutoCompleteMode = AutoCompleteMode.None, AccessibleName = T("Registrierungstoken", "Enrollment token") }; root.Controls.Add(_token);
        _trust = new CheckBox { Name = "TrustUntrustedCertificate", AutoSize = false, Dock = DockStyle.Fill, Text = T("Nicht vertrauenswürdiges Zertifikat für dieses Ziel bewusst zulassen", "Explicitly trust an untrusted certificate for this server"), CheckAlign = ContentAlignment.TopLeft, TextAlign = ContentAlignment.TopLeft, Margin = new Padding(0, 12, 0, 8) }; root.Controls.Add(_trust);
        _actions = new Panel { Name = "ServerActions", Margin = Padding.Empty };
        var buttons = _actions;
        _test = TrayUi.Button("TestNewServer", T("Verbindung &prüfen", "&Test connection"), false); _test.Click += async delegate { await TestAsync(); };
        _apply = TrayUi.Button("ApplyServer", T("&Registrieren und wechseln", "&Enroll and switch"), true); _apply.Click += async delegate { if (Succeeded) Close(); else await ChangeAsync(); };
        _cancel = TrayUi.Button("CancelServer", T("&Abbrechen", "&Cancel"), false); _cancel.Click += delegate { Close(); };
        buttons.Controls.AddRange(new Control[] { _test, _apply, _cancel }); root.Controls.Add(buttons);
        _message = TrayUi.Label("ServerResult", T("Der Token wird ausschließlich an den bestätigten lokalen Agent-Dienst übergeben.", "The token is sent only to the authenticated local agent service."), false); _message.ForeColor = TrayUi.Muted; root.Controls.Add(_message);
        foreach (Control control in root.Controls) {
            control.Dock = DockStyle.None; control.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            var label = control as Label;
            if (label != null) { label.AutoSize = false; label.TextChanged += delegate { QueueLayoutContent(); }; label.FontChanged += delegate { QueueLayoutContent(); }; }
        }
        foreach (Button button in new[] { _test, _apply, _cancel }) {
            button.TextChanged += delegate { QueueLayoutContent(); };
            button.VisibleChanged += delegate { QueueLayoutContent(); };
        }
        _viewport.Controls.Add(_content); Controls.Add(_viewport);
        _viewport.SizeChanged += delegate { QueueLayoutContent(); };
        LayoutContent();
        AcceptButton = _apply; CancelButton = _cancel;
        FormClosing += delegate(object sender, FormClosingEventArgs e) { if (_busy && e.CloseReason == CloseReason.UserClosing) { e.Cancel = true; _message.Text = T("Bitte warte auf die Bestätigung. Der Serverwechsel wird noch geprüft.", "Please wait for confirmation. The server change is still being checked."); } else _token.Clear(); };
        Shown += async delegate { QueueLayoutContent(); try { var reply = await _client.RequestAsync(TrayUi.Command("status")); if (!IsDisposed && _server.Text.Length == 0) _server.Text = TrayUi.Text(reply, "serverUrl"); } catch { } };
    }
    private string T(string de, string en) { return TrayUi.T(_german, de, en); }
    private void QueueLayoutContent() {
        if (_layoutQueued || IsDisposed || Disposing || !IsHandleCreated) return;
        _layoutQueued = true;
        try {
            // A SizeChanged callback can run inside WinForms' suspended parent
            // layout. Measure only after that pass, then refresh scroll extents.
            BeginInvoke(new Action(delegate {
                _layoutQueued = false;
                if (!IsDisposed && !Disposing && IsHandleCreated) {
                    LayoutContent();
                    // Finish the parent Dock layout before recalculating the
                    // viewport. A resize can otherwise leave stale scrollbars
                    // until another unrelated parent layout happens.
                    PerformLayout();
                    _viewport.PerformLayout();
                }
            }));
        } catch (InvalidOperationException) { _layoutQueued = false; }
    }
    private void LayoutContent() {
        if (_layingOut || IsDisposed || _content == null || _trust == null || _actions == null) return;
        _layingOut = true;
        _viewport.SuspendLayout(); _content.SuspendLayout();
        try {
            // This dialog has one explicitly measured column. Avoid AutoSize
            // and Min/MaxSize feedback while WinForms adds/removes scrollbars.
            // Width is stable whether the reserved vertical gutter is in use.
            // Outer spacing belongs to Form.Padding, outside scroll coordinates.
            int width = Math.Max(1, _viewport.Width - SystemInformation.VerticalScrollBarWidth);
            int top = 0;
            foreach (Control control in _content.Controls) {
                int available = Math.Max(1, width - control.Margin.Horizontal);
                int height;
                if (control == _actions) {
                    int left = 0, rowTop = 0, rowHeight = 0;
                    foreach (Button button in new[] { _test, _apply, _cancel }) {
                        if (!button.Visible) continue;
                        Size size = button.GetPreferredSize(Size.Empty);
                        int occupied = size.Width + button.Margin.Horizontal;
                        if (left > 0 && left + occupied > available) { rowTop += rowHeight; left = 0; rowHeight = 0; }
                        button.SetBounds(left + button.Margin.Left, rowTop + button.Margin.Top, size.Width, size.Height);
                        left += occupied; rowHeight = Math.Max(rowHeight, size.Height + button.Margin.Vertical);
                    }
                    height = rowTop + rowHeight;
                } else if (control == _trust) {
                    int textWidth = Math.Max(1, available - SystemInformation.MenuCheckSize.Width - 8);
                    Size measured = TextRenderer.MeasureText(_trust.Text, _trust.Font, new Size(textWidth, Int32.MaxValue), TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl);
                    height = Math.Max(SystemInformation.MenuCheckSize.Height, measured.Height) + 6;
                } else {
                    height = control.GetPreferredSize(new Size(available, 0)).Height;
                }
                control.SetBounds(control.Margin.Left, top + control.Margin.Top, available, height);
                top += height + control.Margin.Vertical;
            }
            int scrollTop = Math.Max(0, -_viewport.AutoScrollPosition.Y);
            _content.SetBounds(0, -scrollTop, width, top);
            _viewport.AutoScrollMinSize = new Size(0, top);
            _viewport.AutoScrollPosition = new Point(0, scrollTop);
        } finally { _content.ResumeLayout(false); _viewport.ResumeLayout(false); _layingOut = false; }
        // AutoScrollMinSize does not request layout when its height is unchanged.
        // Recompute DisplayRectangle from the final child bounds after a resize.
        _viewport.PerformLayout();
    }
    protected override void WndProc(ref Message message) { if (message.Msg == TrayNative.ShowMessage) { Show(); WindowState = FormWindowState.Normal; Activate(); return; } base.WndProc(ref message); }
    protected override void Dispose(bool disposing) { if (disposing && Icon != null) Icon.Dispose(); base.Dispose(disposing); }
    private void SetBusy(bool value) { _busy = value; _server.Enabled = _token.Enabled = _trust.Enabled = _test.Enabled = _apply.Enabled = _cancel.Enabled = !value; }
    private void Result(string message, bool error) { if (!IsDisposed) { _message.Text = message; _message.ForeColor = error ? TrayUi.Error : TrayUi.Muted; } }
    private Dictionary<string, object> ServerRequest(string command) {
        string server = _server.Text.Trim().TrimEnd('/');
        if (!TrayUi.ValidServer(server)) throw new InvalidDataException(T("Gib eine gültige HTTPS-Adresse ohne Zugangsdaten, Query oder Fragment ein.", "Enter a valid HTTPS URL without credentials, query or fragment."));
        return new Dictionary<string, object> { { "command", command }, { "serverUrl", server }, { "trustUntrustedCertificate", _trust.Checked } };
    }
    public async Task TestAsync() {
        if (_busy || Succeeded || OutcomeUnknown) return;
        Dictionary<string, object> request; try { request = ServerRequest("test_server"); } catch (InvalidDataException error) { Result(error.Message, true); return; }
        SetBusy(true); Result(T("HTTPS-Verbindung wird geprüft …", "Checking HTTPS connection…"), false);
        try { var reply = await _client.RequestAsync(request); Result(TrayUi.Text(reply, "message"), !TrayUi.Ok(reply)); }
        catch (Exception error) { Result(TrayUi.TransportError(error, _german), true); }
        finally { if (!IsDisposed) SetBusy(false); }
    }
    public async Task ChangeAsync() {
        if (_busy || Succeeded || OutcomeUnknown) return;
        Dictionary<string, object> request;
        try { request = ServerRequest("change_server"); if (!Regex.IsMatch(_token.Text.Trim(), "\\A[A-Za-z0-9_-]{20,512}\\z")) throw new InvalidDataException(T("Ein gültiger Registrierungstoken des neuen Servers mit mindestens 20 Zeichen ist erforderlich.", "A valid enrollment token from the new server with at least 20 characters is required.")); request["token"] = _token.Text.Trim(); }
        catch (InvalidDataException error) { Result(error.Message, true); return; }
        SetBusy(true); _token.Clear(); Result(T("Registrierung und Geräteidentität werden geprüft …", "Checking enrollment and device identity…"), false);
        try { var reply = await _client.RequestAsync(request); Succeeded = TrayUi.Ok(reply); string warning = TrayUi.Text(reply, "warning"); Result(TrayUi.Text(reply, "message") + (warning.Length > 0 ? "\n" + warning : ""), !Succeeded); }
        catch (Exception error) {
            OutcomeUnknown = !(error is UnauthorizedAccessException);
            Result(TrayUi.TransportError(error, _german) + (OutcomeUnknown ? T("\nDer Ausgang ist unbestätigt. Prüfe den aktiven Zielserver im Status, bevor du erneut registrierst.", "\nThe outcome is unconfirmed. Check the active server in Status before enrolling again.") : ""), true);
        }
        finally { request.Remove("token"); if (!IsDisposed) { SetBusy(false); _token.Clear(); if (Succeeded) { _server.Enabled = _token.Enabled = _trust.Enabled = _test.Enabled = false; _apply.Text = T("&Schließen", "&Close"); _cancel.Visible = false; } else if (OutcomeUnknown) { _server.Enabled = _token.Enabled = _trust.Enabled = _test.Enabled = _apply.Enabled = false; _cancel.Text = T("&Schließen", "&Close"); } } }
    }
}
