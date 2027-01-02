using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Management;
using System.Net.Http;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Diagnostics;
using System.ServiceProcess;
using System.Text;
using System.Threading;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.Web.Script.Serialization;
using Microsoft.Win32;

public class LanLensAgent : ServiceBase
{
    private static readonly string InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LanLensAgent");
    private AgentControlRuntime _control;
    private AgentControlPipe _pipe;
    private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
    public LanLensAgent() { ServiceName = "LanLensAgent"; CanStop = true; AutoLog = true; }
    public static void Main() { ServiceBase.Run(new LanLensAgent()); }
    protected override void OnStart(string[] args) {
        // Services run as LocalSystem and do not inherit any PowerShell TLS
        // configuration used during enrollment. Require TLS 1.2 explicitly so
        // an internally hosted LanLens endpoint does not fail its first report
        // merely because the Framework falls back to legacy protocol defaults.
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        Log("INFO", "Windows inventory agent service started");
        // Always send one initial inventory after installation/service start. A
        // weekly schedule controls subsequent reports, not initial enrollment.
        _control = new AgentControlRuntime(InstallDir, new AgentControlHooks { Report = delegate { Report(null); } });
        _pipe = new AgentControlPipe("LanLensAgent.Control.v1", _control);
        _pipe.Start();
        _control.Start(true);
    }
    protected override void OnStop() { if (_pipe != null) _pipe.Dispose(); if (_control != null) _control.Dispose(); Log("INFO", "Service stopped"); }
    protected override void OnCustomCommand(int command) { if (command == 128 && _control != null) _control.RequestSync(); else base.OnCustomCommand(command); }

    private static void Log(string level, string message)
    {
        AgentControlRuntime.WriteLog(InstallDir, level, message);
    }

    private void Report(object state)
    {
        Dictionary<string, object> cfg;
        // Ask LanLens first. While it answers "wait", nothing is collected.
        if (_control == null || !_control.AcquireSlot()) return;
        if (!_control.TryBeginReport(out cfg)) { _control.ReleaseSlot("cancelled"); return; }
        string stage = "inventory collection";
        try {
            var adapterQuery = new ManagementObjectSearcher("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = True");
            adapterQuery.Options.Timeout = TimeSpan.FromSeconds(30);
            string enrolledMac = AgentControlRuntime.Text(cfg, "primary_mac");
            ManagementObject adapter;
            using (adapterQuery) {
                adapter = adapterQuery.Get().Cast<ManagementObject>().FirstOrDefault(x => x["MACAddress"] != null &&
                    (String.IsNullOrEmpty(enrolledMac) || String.Equals(Regex.Replace(Convert.ToString(x["MACAddress"]), "[^a-fA-F0-9]", ""), Regex.Replace(enrolledMac, "[^a-fA-F0-9]", ""), StringComparison.OrdinalIgnoreCase)));
            }
            if (adapter == null) throw new AgentControlException("Der registrierte Netzwerkadapter ist nicht verfügbar.");
            var osQuery = new ManagementObjectSearcher("SELECT * FROM Win32_OperatingSystem");
            osQuery.Options.Timeout = TimeSpan.FromSeconds(30);
            ManagementObject os;
            using (osQuery) { os = osQuery.Get().Cast<ManagementObject>().FirstOrDefault(); }
            Log("INFO", "Collecting hardware, OS, applications and services");
            var ips = ((string[])adapter["IPAddress"] ?? new string[0]).Where(ip => !ip.Contains(":")).ToArray();
            List<Dictionary<string, string>> software;
            bool softwareCollected = true;
            try { software = InstalledSoftware(); }
            catch {
                software = new List<Dictionary<string, string>>(); softwareCollected = false;
                Log("WARN", "Installed software collection unavailable or exceeds 2000 applications; previous inventory retained");
            }
            var payload = new Dictionary<string, object> {
                { "sequence", cfg["sequence"] }, { "hostname", Environment.MachineName }, { "primary_mac", Convert.ToString(adapter["MACAddress"]) },
                { "os_info", os == null ? "Windows" : String.Format("{0} {1}", os["Caption"], os["Version"]) },
                { "kernel_version", os == null ? "" : Convert.ToString(os["BuildNumber"]) }, { "ip_addresses", ips },
                { "software", software }, { "software_collected", softwareCollected }, { "findings", AgentFindings() }, { "platform", "windows" }
            };
            _control.AddReportMetadata(payload, cfg);
            stage = "HTTPS report";
            _control.AcceptReport(_control.TransmitReport(cfg, payload));
            Log("INFO", "Inventory report accepted");
        } catch (AgentControlException ex) { _control.ReportFailed(ex.Message, ex.Retryable); }
        catch (Exception ex) { _control.ReportFailed(stage + ": " + ex.GetType().Name, true); }
        finally { _control.EndReport(); }
    }

    public static TimeSpan CalculateNextDelay(Dictionary<string, object> cfg, int interval, DateTime now)
    {
        return CalculateNextDelay(cfg, interval, new DateTimeOffset(now), TimeZoneInfo.Local);
    }

    public static TimeSpan CalculateNextDelay(Dictionary<string, object> cfg, int interval, DateTimeOffset now, TimeZoneInfo zone)
    {
        object mode;
        if (cfg == null || !cfg.TryGetValue("schedule_mode", out mode) || Convert.ToString(mode) != "weekly") return TimeSpan.FromMinutes(interval);
        object daysValue, timeValue;
        var daysText = cfg.TryGetValue("schedule_days", out daysValue) ? Convert.ToString(daysValue) : "";
        var timeText = cfg.TryGetValue("schedule_time", out timeValue) ? Convert.ToString(timeValue) : "";
        TimeSpan time; var days = daysText.Split(',').Select(x => { int day; return Int32.TryParse(x, out day) ? day : -1; }).Where(day => day >= 0 && day <= 6).Distinct().ToList();
        if (days.Count == 0 || !TimeSpan.TryParseExact(timeText, @"hh\:mm", null, out time)) return TimeSpan.FromMinutes(interval);
        var localNow = TimeZoneInfo.ConvertTime(now, zone);
        for (var offset = 0; offset <= 7; offset++) {
            var candidate = DateTime.SpecifyKind(localNow.Date.AddDays(offset).Add(time), DateTimeKind.Unspecified);
            var weekday = ((int)candidate.DayOfWeek + 6) % 7;
            if (!days.Contains(weekday)) continue;
            if (zone.IsInvalidTime(candidate)) {
                // Preserve the requested minute through a spring-forward gap:
                // 02:30 becomes 03:30 for a one-hour daylight-saving change.
                var before = candidate; var after = candidate;
                for (var minute = 0; minute <= 1440 && zone.IsInvalidTime(before); minute++) before = before.AddMinutes(-1);
                for (var minute = 0; minute <= 1440 && zone.IsInvalidTime(after); minute++) after = after.AddMinutes(1);
                if (zone.IsInvalidTime(before) || zone.IsInvalidTime(after)) return TimeSpan.FromMinutes(interval);
                candidate = candidate.Add(zone.GetUtcOffset(after) - zone.GetUtcOffset(before));
            }
            // The greater UTC offset is the first of a repeated local time.
            // Once it has passed, do not run again in the repeated hour.
            var utcOffset = zone.IsAmbiguousTime(candidate) ? zone.GetAmbiguousTimeOffsets(candidate).Max() : zone.GetUtcOffset(candidate);
            var occurrence = new DateTimeOffset(candidate, utcOffset);
            if (occurrence > now) return occurrence - now;
        }
        return TimeSpan.FromMinutes(interval);
    }

    public static Dictionary<string, object> ParseSchedule(Dictionary<string, object> value, string intervalKey)
    {
        object item;
        if (!value.TryGetValue(intervalKey, out item)) throw new InvalidDataException("Missing schedule interval");
        int interval = Convert.ToInt32(item);
        if (interval < 5 || interval > 1440) throw new InvalidDataException("Invalid schedule interval");
        string mode = value.TryGetValue("schedule_mode", out item) ? Convert.ToString(item) : "interval";
        if (mode != "interval" && mode != "weekly") throw new InvalidDataException("Invalid schedule mode");
        var days = new List<int>();
        if (value.TryGetValue("schedule_days", out item) && item != null) {
            IEnumerable entries = item as IEnumerable;
            if (item is string) entries = ((string)item).Split(',');
            if (entries == null) throw new InvalidDataException("Invalid schedule days");
            foreach (object day in entries) {
                string text = Convert.ToString(day);
                if (String.IsNullOrEmpty(text)) continue;
                int number;
                if (!Int32.TryParse(text, out number) || number < 0 || number > 6) throw new InvalidDataException("Invalid schedule day");
                if (!days.Contains(number)) days.Add(number);
            }
        }
        days.Sort();
        string time = value.TryGetValue("schedule_time", out item) ? Convert.ToString(item) : "";
        if (mode == "weekly" && (days.Count == 0 || !Regex.IsMatch(time ?? "", @"\A([01]\d|2[0-3]):[0-5]\d\z"))) throw new InvalidDataException("Invalid weekly schedule");
        return new Dictionary<string, object> {
            { "interval_minutes", interval }, { "schedule_mode", mode },
            { "schedule_days", mode == "weekly" ? String.Join(",", days) : "" },
            { "schedule_time", mode == "weekly" ? time : "" }
        };
    }

    private static string ScheduleFingerprint(Dictionary<string, object> schedule)
    {
        return String.Join("|", new[] { Convert.ToString(schedule["interval_minutes"]), Convert.ToString(schedule["schedule_mode"]),
            Convert.ToString(schedule["schedule_days"]), Convert.ToString(schedule["schedule_time"]) });
    }

    // Applying a week/time change must not depend on the numerical interval.
    // An unchanged local file is applied once; later central changes can then
    // take effect without being overwritten on every subsequent report.
    public static bool ApplyServerSchedule(Dictionary<string, object> cfg, Dictionary<string, object> acknowledgement)
    {
        if (AgentControlRuntime.Text(cfg, "schedule_owner") == "local") return false;
        var schedule = ParseSchedule(acknowledgement, "report_interval_minutes");
        if (AgentControlRuntime.Text(cfg, "schedule_owner") == "server") {
            bool changed = ScheduleFingerprint(ParseSchedule(cfg, "interval_minutes")) != ScheduleFingerprint(schedule);
            foreach (var item in schedule) cfg[item.Key] = item.Value;
            cfg["last_server_schedule"] = ScheduleFingerprint(schedule);
            return changed;
        }
        string fingerprint = ScheduleFingerprint(schedule);
        object previous;
        bool known = cfg.TryGetValue("last_server_schedule", out previous);
        if (known && Convert.ToString(previous) == fingerprint) return false;
        if (known || !cfg.ContainsKey("last_tray_schedule")) {
            foreach (var item in schedule) cfg[item.Key] = item.Value;
        }
        cfg["last_server_schedule"] = fingerprint;
        return true;
    }

    public static bool ApplyLocalSchedule(Dictionary<string, object> cfg, Dictionary<string, object> local)
    {
        var schedule = ParseSchedule(local, "interval_minutes");
        string fingerprint = ScheduleFingerprint(schedule);
        object revision;
        Guid parsedRevision;
        if (local.TryGetValue("revision", out revision) && Guid.TryParse(Convert.ToString(revision), out parsedRevision)) fingerprint += "|" + parsedRevision.ToString("N");
        object previous;
        if (cfg.TryGetValue("last_tray_schedule", out previous) && Convert.ToString(previous) == fingerprint) return false;
        foreach (var item in schedule) cfg[item.Key] = item.Value;
        cfg["last_tray_schedule"] = fingerprint;
        return true;
    }

    public static bool ValidateUntrustedCertificate(X509Certificate cert, SslPolicyErrors errors, bool enabled)
    {
        // Explicit per-agent opt-in only. A presented certificate is still required.
        return enabled && cert != null;
    }

    public static bool ValidatePinnedCertificate(X509Certificate cert, SslPolicyErrors errors, string pin)
    {
        if (cert == null || String.IsNullOrEmpty(pin) || (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) != SslPolicyErrors.None) return false;
        using (var leaf = new X509Certificate2(cert))
        using (var sha = SHA256.Create()) {
            var now = DateTime.UtcNow;
            return now >= leaf.NotBefore.ToUniversalTime() && now <= leaf.NotAfter.ToUniversalTime()
                && String.Equals(BitConverter.ToString(sha.ComputeHash(leaf.RawData)).Replace("-", ""), pin, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static List<Dictionary<string, string>> InstalledSoftware()
    {
        using (var native = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"))
        using (var wow = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"))
            return CollectInstalledSoftware(new[] { native, wow });
    }

    public static List<Dictionary<string, string>> CollectInstalledSoftware(IEnumerable<RegistryKey> roots)
    {
        var result = new List<Dictionary<string, string>>();
        var sources = 0;
        foreach (var root in roots)
        {
            if (root == null) continue;
            sources++;
            foreach (var name in root.GetSubKeyNames()) using (var app = root.OpenSubKey(name))
            {
                var display = app == null ? null : app.GetValue("DisplayName") as string;
                if (String.IsNullOrWhiteSpace(display)) continue;
                if (result.Count >= 2000) throw new InvalidDataException("Installed software exceeds the report limit");
                result.Add(new Dictionary<string, string> { { "name", display }, { "version", Convert.ToString(app.GetValue("DisplayVersion")) }, { "publisher", Convert.ToString(app.GetValue("Publisher")) } });
            }
        }
        if (sources == 0) throw new InvalidDataException("Installed software registry sources unavailable");
        return result;
    }

    // Windows Update history plus Get-HotFix fallback. The server normalizes
    // the JSON; keep this string identical to the WinRM Deep Scan command.
    public const string PatchHistoryCommand = "$ProgressPreference='SilentlyContinue'; $r=New-Object System.Collections.ArrayList; try { $q=(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $n=$q.GetTotalHistoryCount(); if ($n -gt 0) { foreach ($h in $q.QueryHistory(0, [Math]::Min($n, 1000))) { if ($h.Operation -ne 1 -and $h.Operation -ne 2) { continue }; if ($h.Title -match 'KB2267602|KB4052623|KB2461484|Security Intelligence Update|Definition Update') { continue }; $kb=''; if ($h.Title -match 'KB\\d{6,8}') { $kb=$Matches[0] }; [void]$r.Add([pscustomobject]@{Id=$kb; Title=$h.Title; InstalledOn=$h.Date.ToString('s')+'Z'; Operation=[int]$h.Operation; Result=[int]$h.ResultCode; Source='windows_update'}); if ($r.Count -ge 200) { break } } } } catch { }; try { foreach ($f in (Get-HotFix -ErrorAction Stop | Sort-Object InstalledOn -Descending | Select-Object -First 150)) { $d=''; if ($f.InstalledOn) { $d=([datetime]$f.InstalledOn).ToString('yyyy-MM-dd') }; [void]$r.Add([pscustomobject]@{Id=$f.HotFixID; Title=$f.Description; InstalledOn=$d; Operation=1; Result=2; Source='hotfix'}) } } catch { }; ConvertTo-Json -InputObject @($r) -Compress -Depth 3";

    // Public certificates of the local computer stores, never private keys.
    // Keep this string identical to the WinRM Deep Scan command.
    public const string CertificateCommand = "$ProgressPreference='SilentlyContinue'; $r=New-Object System.Collections.ArrayList; $n=0; $omitted=0; $unreadable=@(); foreach ($s in @('My','WebHosting','Remote Desktop')) { try { $items=@(Get-ChildItem -LiteralPath ('Cert:\\LocalMachine\\'+$s) -ErrorAction Stop) } catch [System.Management.Automation.ItemNotFoundException] { continue } catch { $unreadable+=$s; continue }; foreach ($c in $items) { if ($c.RawData -eq $null) { continue }; $b=[Convert]::ToBase64String($c.RawData); if ($n+$b.Length -gt 100000) { $omitted++; continue }; $n+=$b.Length+200; [void]$r.Add([pscustomobject]@{Store=$s; Name=[string]$c.FriendlyName; PrivateKey=[bool]$c.HasPrivateKey; Der=$b}) } }; [pscustomobject]@{Format='lanlens-certificates'; Omitted=$omitted; Unreadable=$unreadable; Certificates=@($r.ToArray())} | ConvertTo-Json -Compress -Depth 4";

    // Use the same read-only local PowerShell collectors as WinRM Deep Scan.
    // Failures (for example an absent IIS or Hyper-V module) are omitted rather
    // than making the agent report fail.
    private List<Dictionary<string, object>> AgentFindings()
    {
        var commands = new[] {
            new [] { "hardware", "computer_system", "Get-CimInstance Win32_ComputerSystem | ConvertTo-Json -Compress" },
            new [] { "hardware", "bios", "Get-CimInstance Win32_BIOS | ConvertTo-Json -Compress" },
            new [] { "hardware", "processor", "Get-CimInstance Win32_Processor | Select Name,NumberOfCores,MaxClockSpeed | ConvertTo-Json -Compress" },
            new [] { "hardware", "physical_memory", "Get-CimInstance Win32_PhysicalMemory | Select Capacity,Speed,DeviceLocator,BankLabel,SerialNumber,Manufacturer,PartNumber,SMBIOSMemoryType | ConvertTo-Json -Compress" },
            new [] { "hardware", "disk_drives", "Get-CimInstance Win32_DiskDrive | Select Model,Size,MediaType,DeviceID,Index,SerialNumber,FirmwareRevision | ConvertTo-Json -Compress" },
            new [] { "service", "running_services", "Get-Service | ? {$_.Status -eq 'Running'} | Select Name,DisplayName,Status | ConvertTo-Json -Compress" },
            new [] { "audit", "windows_features", "if(Get-Command Get-WindowsFeature -EA SilentlyContinue){Get-WindowsFeature|?{$_.InstallState -eq 'Installed'}|Select Name,DisplayName|ConvertTo-Json -Compress}" },
            new [] { "audit", "licensing", "Get-CimInstance SoftwareLicensingProduct|?{$_.PartialProductKey -and $_.Name -like 'Windows*'}|Select Name,LicenseStatus|ConvertTo-Json -Compress" },
            new [] { "audit", "iis_sites", "if(Get-Module -ListAvailable WebAdministration){Import-Module WebAdministration;Get-Website|Select Name,State,PhysicalPath|ConvertTo-Json -Compress}" },
            new [] { "audit", "hyper_v_vms", "if(Get-Command Get-VM -EA SilentlyContinue){Get-VM|Select Name,State,Generation|ConvertTo-Json -Compress}" },
            new [] { "audit", "sql_instances", "Get-Service|?{$_.Name -like 'MSSQL*'}|Select Name,DisplayName,Status|ConvertTo-Json -Compress" },
            new [] { "audit", "ad_domain", "if(Get-Command Get-ADDomain -EA SilentlyContinue){(Get-ADDomain).DNSRoot|ConvertTo-Json -Compress}" },
            new [] { "audit", "dhcp_scopes", "if(Get-Command Get-DhcpServerv4Scope -EA SilentlyContinue){Get-DhcpServerv4Scope|Select ScopeId,Name,State|ConvertTo-Json -Compress}" },
            // Patch history: identical to WINDOWS_PATCH_COMMAND in backend/services/patch_history.py.
            new [] { "patch", "patch_history", PatchHistoryCommand },
            // Certificates: identical to WINDOWS_CERTIFICATE_COMMAND in backend/services/certificates.py.
            new [] { "certificate", "local_certificates", CertificateCommand },
        };
        var result = new List<Dictionary<string, object>>();
        foreach (var command in commands)
        {
            var value = PowerShellJson(command[2]);
            if (value == null) Log("INFO", "Collector unavailable or returned no data: " + command[0] + "/" + command[1]);
            if (value != null) result.Add(new Dictionary<string, object> {
                { "finding_type", command[0] }, { "key", command[1] }, { "value", value }, { "source", "lanlens_windows_agent" }
            });
        }
        return result;
    }

    // PowerShell writes in the console code page, the service would read another
    // one. Escaping every non-ASCII character keeps the JSON independent of both.
    public static string AsciiJsonCommand(string command)
    {
        return "$o=(& { " + command + " }) -join [Environment]::NewLine; "
            + "[regex]::Replace($o,'[^\\x00-\\x7F]',{param($m) '\\u{0:x4}' -f [int][char]$m.Value})";
    }

    private object PowerShellJson(string command)
    {
        try {
            command = AsciiJsonCommand(command);
            var psi = new ProcessStartInfo("powershell.exe", "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"" + command.Replace("\"", "\\\"") + "\"") {
                CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true
            };
            using (var process = Process.Start(psi)) {
                var output = new StringBuilder();
                process.OutputDataReceived += (sender, args) => {
                    if (args.Data != null && output.Length < 128000) output.AppendLine(args.Data);
                };
                process.BeginOutputReadLine();
                if (!process.WaitForExit(30000)) {
                    try { process.Kill(); } catch (InvalidOperationException) { }
                    return null;
                }
                process.WaitForExit();
                var json = output.ToString().Trim();
                return process.ExitCode != 0 || String.IsNullOrWhiteSpace(json) || json.Length > 128000 ? null : _json.DeserializeObject(json);
            }
        } catch { return null; }
    }
}

public sealed class AgentControlException : Exception
{
    public readonly int HttpStatus;
    public readonly bool Retryable;
    public AgentControlException(string message) : base(message) { }
    public AgentControlException(string message, int httpStatus, bool retryable) : base(message) { HttpStatus = httpStatus; Retryable = retryable; }
}

public delegate Dictionary<string, object> AgentHttpRequest(string method, string path, Dictionary<string, object> configuration, Dictionary<string, object> payload);
public sealed class AgentControlHooks
{
    public Action Report;
    public AgentHttpRequest Request;
    public Func<string, Dictionary<string, object>, byte[]> Download;
    public Action<Dictionary<string, object>> BeforeSave;
    public Func<DateTimeOffset> Clock;
    public Action<string, string, string, string> LaunchInstaller;
    public bool DisableTimers;
}

// The service owns credentials, transactions and timers. The tray receives only
// an allowlisted status projection and never opens the credential file.
public sealed class AgentControlRuntime : IDisposable
{
    public const string FallbackVersion = "1.8.1";
    public const string FallbackBuild = "20261220.0003";
    private readonly string _directory, _configuration;
    private readonly AgentControlHooks _hooks;
    private readonly object _gate = new object(), _operation = new object();
    private readonly HashSet<HttpWebRequest> _requests = new HashSet<HttpWebRequest>();
    private readonly Timer _timer, _poll;
    private volatile bool _stopping;
    private bool _syncing, _changing, _queued, _updating, _updateWorker;
    private long _scheduleRevision, _reportRevision;
    private DateTimeOffset? _nextDue;
    private string _lastError;
    // Staggered reporting. Only one slot request or report runs at a time.
    private static readonly Random Jitter = new Random();
    private int _askingSlot, _queuePosition;
    private bool _manual, _reportSucceeded, _reportRetryable;
    private string _lease;
    private Dictionary<string, object> _leaseOwner;
    private Dictionary<string, object> _pendingUpdate;
    private static readonly object LoggingGate = new object();
    private static readonly string[] UpdateFiles = { "install.ps1", "uninstall.ps1", "LanLensAgent.cs", "LanLensAgentTray.cs", "LanLensAgent.ico" };

    public AgentControlRuntime(string directory, AgentControlHooks hooks)
    {
        _directory = directory; _configuration = Path.Combine(directory, "agent.json"); _hooks = hooks ?? new AgentControlHooks();
        _timer = new Timer(delegate {
            try { if (_hooks.Report != null) _hooks.Report(); }
            catch { WriteLog(_directory, "ERROR", "Inventory worker failed; retry scheduled"); lock (_gate) { if (!_stopping) Arm(Now.AddMinutes(5), false); } }
        }, null, Timeout.Infinite, Timeout.Infinite);
        _poll = new Timer(delegate { PollSettings(); }, null, Timeout.Infinite, Timeout.Infinite);
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
    }

    private DateTimeOffset Now { get { return _hooks.Clock == null ? DateTimeOffset.UtcNow : _hooks.Clock(); } }
    public static string Text(Dictionary<string, object> value, string key)
    {
        object item; return value != null && value.TryGetValue(key, out item) && item != null ? Convert.ToString(item) : "";
    }
    private static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength = 1000000, RecursionLimit = 32 }; }
    private static Dictionary<string, object> Clone(Dictionary<string, object> value) { return Json().Deserialize<Dictionary<string, object>>(Json().Serialize(value)); }
    private static DateTimeOffset? DateValue(Dictionary<string, object> value, string key)
    {
        DateTimeOffset parsed; return DateTimeOffset.TryParse(Text(value, key), System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.RoundtripKind, out parsed) ? parsed : (DateTimeOffset?)null;
    }
    private static Dictionary<string, object> Result(bool ok, string message) { return new Dictionary<string, object> { { "ok", ok }, { "message", message } }; }
    private static bool Flag(Dictionary<string, object> value, string key) { object item; return value.TryGetValue(key, out item) && item is bool && (bool)item; }
    private static Dictionary<string, object> ReadObject(string path, int maximum)
    {
        using (var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
            if (stream.Length > maximum) throw new InvalidDataException("Configuration exceeds limit");
            using (var reader = new StreamReader(stream, Encoding.UTF8, true)) {
                var buffer = new char[maximum + 1]; int count = reader.ReadBlock(buffer, 0, buffer.Length);
                if (count > maximum) throw new InvalidDataException("Configuration exceeds limit");
                var text = new string(buffer, 0, count);
                var value = Json().Deserialize<Dictionary<string, object>>(text);
                if (value == null) throw new InvalidDataException("Configuration unavailable");
                return value;
            }
        }
    }
    private Dictionary<string, object> ReadConfiguration() { return ReadObject(_configuration, 65536); }
    private static void WriteObject(string path, Dictionary<string, object> value)
    {
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try {
            var bytes = Encoding.UTF8.GetBytes(Json().Serialize(value));
            using (var stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.WriteThrough)) { stream.Write(bytes, 0, bytes.Length); stream.Flush(true); }
            if (File.Exists(path)) File.Replace(temporary, path, null); else File.Move(temporary, path);
        } finally { try { if (File.Exists(temporary)) File.Delete(temporary); } catch { } }
    }
    private void Save(Dictionary<string, object> value)
    {
        if (_stopping) throw new AgentControlException("Der Dienst wird beendet; Änderungen wurden nicht übernommen.");
        if (_hooks.BeforeSave != null) _hooks.BeforeSave(value);
        WriteObject(_configuration, value);
    }
    public static string ValidateServer(string server)
    {
        Uri uri;
        if (String.IsNullOrWhiteSpace(server) || server.Length > 2048 || !Uri.TryCreate(server.Trim(), UriKind.Absolute, out uri) || uri.Scheme != "https" || String.IsNullOrEmpty(uri.Host) || !String.IsNullOrEmpty(uri.UserInfo) || !String.IsNullOrEmpty(uri.Query) || !String.IsNullOrEmpty(uri.Fragment))
            throw new AgentControlException("Eine HTTPS-Adresse ohne Zugangsdaten, Query oder Fragment ist erforderlich.");
        return uri.GetLeftPart(UriPartial.Path).TrimEnd('/');
    }
    private static string Mac(string value)
    {
        string mac = Regex.Replace(value ?? "", "[^a-fA-F0-9]", "").ToUpperInvariant();
        if (!Regex.IsMatch(mac, "\\A[0-9A-F]{12}\\z") || mac == "000000000000" || (Convert.ToInt32(mac.Substring(0, 2), 16) & 1) != 0) throw new AgentControlException("Die registrierte Netzwerkidentität ist nicht verfügbar.");
        return String.Join(":", Enumerable.Range(0, 6).Select(index => mac.Substring(index * 2, 2)));
    }

    public void Start(bool initialReport)
    {
        lock (_gate) {
            var cfg = ReadConfiguration(); ValidateServer(Text(cfg, "server_url"));
            if (!cfg.ContainsKey("schedule_owner")) {
                LegacySchedule(cfg);
                var normalized = LanLensAgent.ParseSchedule(cfg, "interval_minutes");
                string fingerprint = String.Join("|", new[] { Text(normalized, "interval_minutes"), Text(normalized, "schedule_mode"), Text(normalized, "schedule_days"), Text(normalized, "schedule_time") });
                cfg["schedule_owner"] = Text(cfg, "last_tray_schedule") != "" && fingerprint != Text(cfg, "last_server_schedule") ? "local" : "server";
                Save(cfg);
            }
            RecoverUpdate();
            if (!_updating) ArmSpread(cfg, initialReport ? EarliestSend(cfg) : NextSchedule(cfg), initialReport);
        }
        if (!_hooks.DisableTimers) _poll.Change(TimeSpan.FromSeconds(5), TimeSpan.FromSeconds(60));
    }
    private DateTimeOffset EarliestSend(Dictionary<string, object> cfg)
    {
        var timestamps = new[] { DateValue(cfg, "last_report_sent_at"), DateValue(cfg, "last_report_finished_at"), DateValue(cfg, "last_success_at") }.Where(value => value.HasValue).Select(value => value.Value).ToList();
        var earliest = timestamps.Count == 0 ? Now : timestamps.Max().AddSeconds(31);
        return earliest > Now ? earliest : Now;
    }
    private DateTimeOffset NextSchedule(Dictionary<string, object> cfg)
    {
        return Now.Add(LanLensAgent.CalculateNextDelay(cfg, Convert.ToInt32(cfg["interval_minutes"]), Now, TimeZoneInfo.Local));
    }
    // Every regular due time gets one random delay, so agents with the same
    // schedule (or after a power failure) do not all contact LanLens at once.
    private void ArmSpread(Dictionary<string, object> cfg, DateTimeOffset due, bool queued)
    {
        Arm(due, queued); _queuePosition = 0;
        int spread = Number(Policy(cfg), "start_delay_seconds", 0, 0, 600);
        if (spread <= 0 || _stopping || _updating || _hooks.DisableTimers) return;
        var delay = (due > Now ? due - Now : TimeSpan.Zero) + TimeSpan.FromSeconds(Spread(0, spread));
        _timer.Change(delay, Timeout.InfiniteTimeSpan);
    }
    private static double Spread(double low, double high) { lock (Jitter) { return low + Jitter.NextDouble() * (high - low); } }
    private static Dictionary<string, object> Policy(Dictionary<string, object> cfg)
    {
        object value; return cfg.TryGetValue("reporting", out value) ? value as Dictionary<string, object> : null;
    }
    private static int Number(Dictionary<string, object> value, string key, int fallback, int minimum, int maximum)
    {
        object item; if (value == null || !value.TryGetValue(key, out item) || !(item is int)) return fallback;
        return Math.Max(minimum, Math.Min(maximum, (int)item));
    }
    private static void RememberPolicy(Dictionary<string, object> cfg, Dictionary<string, object> settings)
    {
        var policy = Policy(settings);
        if (policy == null) { cfg.Remove("reporting"); return; }
        cfg["reporting"] = new Dictionary<string, object> { { "start_delay_seconds", Number(policy, "start_delay_seconds", 0, 0, 600) }, { "max_retry_seconds", Number(policy, "max_retry_seconds", 1800, 60, 14400) } };
    }
    // Increasing, slightly random delay, so a fleet does not retry in step.
    private DateTimeOffset RetryDue(Dictionary<string, object> cfg, int failures)
    {
        double seconds = Math.Min(Number(Policy(cfg), "max_retry_seconds", 1800, 60, 14400), 60 * Math.Pow(2, Math.Min(10, Math.Max(1, failures)) - 1));
        return Now.AddSeconds(Math.Max(31, seconds * Spread(0.8, 1.2)));
    }
    // Asks LanLens before any inventory is collected. False means that the
    // timer is armed for the next attempt.
    public bool AcquireSlot()
    {
        if (Interlocked.Exchange(ref _askingSlot, 1) != 0) return false;
        try {
            Dictionary<string, object> cfg; bool manual; string reason;
            lock (_gate) {
                if (_stopping || _changing || _updating || _syncing) return false;
                cfg = ReadConfiguration(); var earliest = EarliestSend(cfg);
                if (earliest > Now) { Arm(earliest, true); return false; }
                manual = _manual; _lease = null; _leaseOwner = null;
                reason = manual ? "manual" : Number(cfg, "report_failures", 0, 0, 1000) > 0 ? "retry" : !DateValue(cfg, "last_success_at").HasValue ? "initial" : "scheduled";
            }
            Dictionary<string, object> answer;
            try {
                answer = Request("POST", "/api/agents/report-slot", cfg, new Dictionary<string, object> { { "reason", reason }, { "ip_addresses", new string[0] } });
                if (Text(answer, "decision") != "go" && Text(answer, "decision") != "wait") throw new AgentControlException("LanLens hat eine ungültige Antwort geliefert.", 0, true);
            } catch (AgentControlException ex) {
                // 404/405: the server does not stagger reports yet. Other
                // refusals are explained precisely by the report itself. A
                // person waiting for a manual sync gets the real result now.
                if (!ex.Retryable || manual) return true;
                lock (_gate) {
                    if (_stopping || _changing || _updating) return false;
                    var latest = ReadConfiguration(); int failures = Number(latest, "report_failures", 0, 0, 1000) + 1;
                    latest["report_failures"] = failures; latest["last_error"] = ex.Message; _lastError = ex.Message; Save(latest);
                    _queuePosition = 0;
                    if (_manual) Arm(Now.AddSeconds(1), true); else Arm(RetryDue(latest, failures), false);
                }
                WriteLog(_directory, "WARN", "LanLens did not answer the report request; retry scheduled");
                return false;
            }
            lock (_gate) {
                if (Text(answer, "decision") == "go") {
                    _queuePosition = 0;
                    if (Regex.IsMatch(Text(answer, "lease_id"), "\\A[0-9a-f]{32}\\z")) { _lease = Text(answer, "lease_id"); _leaseOwner = cfg; }
                    return true;
                }
                if (_stopping || _changing || _updating) return false;
                int retry = Number(answer, "retry_after_seconds", 300, 5, 3600);
                // A manual request made while this answer was on its way asks again with its own priority.
                if (_manual && !manual) { Arm(Now.AddSeconds(1), true); return false; }
                _queuePosition = Number(answer, "position", 0, 0, Int32.MaxValue); Arm(Now.AddSeconds(retry), manual);
                WriteLog(_directory, "INFO", "Report queued by LanLens; position=" + _queuePosition + " retry_seconds=" + retry);
                return false;
            }
        } finally { Interlocked.Exchange(ref _askingSlot, 0); }
    }
    public void ReleaseSlot(string result)
    {
        string lease; Dictionary<string, object> owner;
        lock (_gate) { lease = _lease; owner = _leaseOwner; _lease = null; _leaseOwner = null; }
        if (lease == null || _stopping) return;
        try { Request("POST", "/api/agents/report-slot/release", owner, new Dictionary<string, object> { { "lease_id", lease }, { "result", result } }); }
        catch { WriteLog(_directory, "WARN", "Report slot could not be returned; it expires automatically"); }
    }
    private void Arm(DateTimeOffset due, bool queued)
    {
        if (_stopping || _updating) return;
        _nextDue = due; _queued = queued;
        var delay = due > Now ? due - Now : TimeSpan.Zero;
        if (!_hooks.DisableTimers) _timer.Change(delay, Timeout.InfiniteTimeSpan);
    }
    private void LegacySchedule(Dictionary<string, object> cfg)
    {
        if (cfg.ContainsKey("schedule_owner")) return;
        try {
            var local = ReadObject(Path.Combine(_directory, "UserSettings", "tray-settings.json"), 16384);
            if (local.ContainsKey("schedule_mode")) LanLensAgent.ApplyLocalSchedule(cfg, local);
        } catch { }
    }
    public bool TryBeginReport(out Dictionary<string, object> configuration)
    {
        configuration = null;
        if (!Monitor.TryEnter(_operation)) return false;
        try {
            lock (_gate) {
                if (_stopping || _changing || _updating) { Monitor.Exit(_operation); return false; }
                var cfg = ReadConfiguration();
                var earliest = EarliestSend(cfg);
                if (earliest > Now) { Arm(earliest, true); Monitor.Exit(_operation); return false; }
                LegacySchedule(cfg);
                cfg["sequence"] = Convert.ToInt64(cfg["sequence"]) + 1;
                cfg["last_attempt_at"] = Now.ToString("o");
                Save(cfg);
                _syncing = true; _queued = false; _nextDue = null; _reportRevision = _scheduleRevision;
                _manual = false; _reportSucceeded = false; _reportRetryable = false; _queuePosition = 0;
                configuration = cfg; return true;
            }
        } catch {
            Monitor.Exit(_operation); ReportFailed("Agent-Konfiguration konnte nicht sicher gelesen oder gespeichert werden.");
            lock (_gate) { if (!_stopping) Arm(Now.AddMinutes(5), false); }
            return false;
        }
    }
    public Dictionary<string, object> TransmitReport(Dictionary<string, object> cfg, Dictionary<string, object> payload)
    {
        int bytes = Encoding.UTF8.GetByteCount(Json().Serialize(payload));
        if (bytes > 900000) throw new AgentControlException("Inventar überschreitet das Berichtslimit; es wurde nichts gesendet.");
        lock (_gate) { var latest = ReadConfiguration(); latest["last_report_sent_at"] = Now.ToString("o"); Save(latest); }
        WriteLog(_directory, "INFO", "Sending report sequence=" + Text(cfg, "sequence") + " bytes=" + bytes + " applications=" + ((ICollection)payload["software"]).Count + " findings=" + ((ICollection)payload["findings"]).Count + " TLS exception=" + Flag(cfg, "trust_untrusted_certificate"));
        try { return Request("POST", "/api/agents/report", cfg, payload); }
        finally { lock (_gate) { if (!_stopping) { var latest = ReadConfiguration(); latest["last_report_finished_at"] = Now.ToString("o"); Save(latest); } } }
    }
    public void AcceptReport(Dictionary<string, object> acknowledgement)
    {
        if (Text(acknowledgement, "status") != "accepted") throw new AgentControlException("Der Server hat den Inventarbericht nicht bestätigt.");
        lock (_gate) {
            var cfg = ReadConfiguration();
            if (LanLensAgent.ApplyServerSchedule(cfg, acknowledgement)) _scheduleRevision++;
            cfg["last_success_at"] = Now.ToString("o"); cfg["last_error"] = ""; cfg.Remove("report_failures");
            Save(cfg); _lastError = null; _reportSucceeded = true; _lease = null; _leaseOwner = null; // the accepted report freed the slot
            WriteLog(_directory, "INFO", "Report accepted device_id=" + Text(acknowledgement, "device_id") + " run_id=" + Text(acknowledgement, "run_id") + " sequence=" + Text(cfg, "sequence"));
        }
        ConsiderUpdate(acknowledgement);
    }
    public void ReportFailed(string message, bool retryable = false)
    {
        lock (_gate) {
            _lastError = message; _reportRetryable = retryable;
            try { var cfg = ReadConfiguration(); cfg["last_error"] = message; Save(cfg); } catch { }
        }
        WriteLog(_directory, "ERROR", message);
    }
    public void EndReport()
    {
        try {
            lock (_gate) {
                _syncing = false;
                if (!_stopping) {
                    var cfg = ReadConfiguration();
                    var due = _reportRevision != _scheduleRevision && _nextDue.HasValue ? _nextDue.Value : NextSchedule(cfg);
                    if (!_reportSucceeded) {
                        int failures = Number(cfg, "report_failures", 0, 0, 1000) + 1; cfg["report_failures"] = failures; Save(cfg);
                        // Do not lose a whole day because of one busy minute.
                        if (_reportRetryable) { var retry = RetryDue(cfg, failures); if (retry < due) due = retry; }
                    }
                    if (due < EarliestSend(cfg)) due = EarliestSend(cfg);
                    ArmSpread(cfg, due, false);
                }
            }
        } catch { WriteLog(_directory, "ERROR", "Could not calculate next inventory; retrying in five minutes"); lock (_gate) { Arm(Now.AddMinutes(5), false); } }
        finally { Monitor.Exit(_operation); }
        ReleaseSlot("failed"); // no-op after an accepted report
        QueueUpdate();
    }
    public Dictionary<string, object> RequestSync()
    {
        lock (_gate) {
            if (_stopping || _changing || _updating) return Result(false, "Der Dienst verarbeitet eine Änderung. Bitte kurz warten.");
            if (_syncing) return Result(true, "Eine Synchronisierung läuft bereits.");
            var due = EarliestSend(ReadConfiguration()); _manual = true; Arm(due, true);
            return Result(true, due > Now ? "Synchronisierung vorgemerkt; das Mindestintervall von 30 Sekunden wird eingehalten." : "Synchronisierung wurde gestartet.");
        }
    }
    private static Dictionary<string, object> ScheduleProjection(Dictionary<string, object> cfg)
    {
        var schedule = LanLensAgent.ParseSchedule(cfg, "interval_minutes");
        return new Dictionary<string, object> { { "mode", schedule["schedule_mode"] }, { "intervalMinutes", schedule["interval_minutes"] },
            { "days", Text(schedule, "schedule_days").Split(',').Where(day => day != "").Select(Int32.Parse).ToArray() },
            { "time", Text(schedule, "schedule_time") == "" ? null : schedule["schedule_time"] } };
    }
    public Dictionary<string, object> Status()
    {
        lock (_gate) {
            var cfg = ReadConfiguration(); var release = ReadRelease(); var update = ReadUpdate();
            var reply = Result(true, "Agent-Status geladen.");
            reply["serverUrl"] = ValidateServer(Text(cfg, "server_url")); reply["hostname"] = Environment.MachineName;
            reply["state"] = _stopping ? "stopping" : _updating ? "updating" : _changing ? "changing_server" : _syncing ? "syncing" : _queued ? "queued" : !String.IsNullOrEmpty(_lastError ?? Text(cfg, "last_error")) ? "error" : "idle";
            reply["lastSuccessAt"] = DateValue(cfg, "last_success_at").HasValue ? DateValue(cfg, "last_success_at").Value.ToString("o") : null;
            reply["nextDueAt"] = _nextDue.HasValue ? _nextDue.Value.ToString("o") : null; reply["queuePosition"] = _queuePosition;
            reply["timezone"] = TimeZoneInfo.Local.Id; reply["owner"] = Text(cfg, "schedule_owner") == "local" ? "local" : "server";
            reply["schedule"] = ScheduleProjection(cfg); reply["lastError"] = _lastError ?? Text(cfg, "last_error");
            reply["warning"] = Text(cfg, "last_warning"); reply["agentVersion"] = Text(release, "version"); reply["agentBuild"] = Text(release, "build");
            reply["agentReleaseId"] = Text(release, "release_id"); reply["updateStatus"] = Text(update, "status") == "" ? "idle" : Text(update, "status");
            reply["updateMessage"] = Text(update, "message"); reply["lastUpdateAt"] = Text(update, "at"); return reply;
        }
    }
    public Dictionary<string, object> Handle(Dictionary<string, object> request, bool administrator)
    {
        try {
            if (request == null) return Result(false, "Ungültige Anfrage.");
            switch (Text(request, "command")) {
                case "status": return Status();
                case "logs": return Logs();
                case "sync": return RequestSync();
                case "set_schedule": return SetSchedule(request);
                case "test_server": return TestServer(request, administrator);
                case "change_server": return administrator ? ChangeServer(request) : Result(false, "Für einen Serverwechsel sind erhöhte Administratorrechte erforderlich.");
                default: return Result(false, "Unbekannter Agent-Befehl.");
            }
        } catch (AgentControlException ex) { return Result(false, ex.Message); }
        catch (Exception ex) { WriteLog(_directory, "ERROR", "Control " + Text(request, "command") + " failed: " + ex.GetType().Name + " HRESULT=" + ex.HResult.ToString("X8")); return Result(false, "Die Aktion ist fehlgeschlagen. Die bestehende Verbindung bleibt erhalten; Details stehen im Agent-Protokoll."); }
    }
    private Dictionary<string, object> SetSchedule(Dictionary<string, object> request)
    {
        string owner = Text(request, "owner");
        if (owner != "local" && owner != "server") throw new AgentControlException("Zeitplanverwaltung muss lokal oder zentral sein.");
        Dictionary<string, object> original;
        lock (_gate) { if (_stopping || _changing || _updating) throw new AgentControlException("Der Dienst verarbeitet eine Änderung. Bitte kurz warten."); original = ReadConfiguration(); }
        Dictionary<string, object> schedule;
        if (owner == "server") schedule = LanLensAgent.ParseSchedule(Request("GET", "/api/agents/settings", original, null), "report_interval_minutes");
        else {
            object value; var input = request.TryGetValue("schedule", out value) ? value as Dictionary<string, object> : null;
            if (input == null || !input.ContainsKey("intervalMinutes") || !input.ContainsKey("days")) throw new AgentControlException("Der Zeitplan ist unvollständig.");
            schedule = LanLensAgent.ParseSchedule(new Dictionary<string, object> { { "interval_minutes", input["intervalMinutes"] }, { "schedule_mode", Text(input, "mode") }, { "schedule_days", input["days"] }, { "schedule_time", Text(input, "time") } }, "interval_minutes");
        }
        lock (_gate) {
            if (_stopping || _changing || _updating) throw new AgentControlException("Der Dienst verarbeitet eine Änderung. Bitte kurz warten.");
            var cfg = ReadConfiguration();
            if (Text(cfg, "agent_id") != Text(original, "agent_id") || Text(cfg, "server_url") != Text(original, "server_url")) throw new AgentControlException("Das Ziel hat sich geändert. Bitte Einstellungen neu laden.");
            foreach (var item in schedule) cfg[item.Key] = item.Value;
            cfg["schedule_owner"] = owner; cfg.Remove("last_tray_schedule"); cfg.Remove("last_server_schedule");
            Save(cfg); _scheduleRevision++; ArmSpread(cfg, NextSchedule(cfg), false);
        }
        WriteLog(_directory, "INFO", "Reporting schedule saved (" + owner + ")");
        return Result(true, "Zeitplan gespeichert und nächster Termin neu berechnet.");
    }
    private Dictionary<string, object> TargetPolicy(Dictionary<string, object> request, Dictionary<string, object> previous, bool changing)
    {
        string target = ValidateServer(Text(request, "serverUrl"));
        if (!changing && !request.ContainsKey("trustUntrustedCertificate") && target == ValidateServer(Text(previous, "server_url"))) return Clone(previous);
        if (request.ContainsKey("trustUntrustedCertificate") && !(request["trustUntrustedCertificate"] is bool)) throw new AgentControlException("Ungültige Zertifikatseinstellung.");
        return new Dictionary<string, object> { { "server_url", target }, { "trust_untrusted_certificate", Flag(request, "trustUntrustedCertificate") } };
    }
    private void Probe(Dictionary<string, object> cfg)
    {
        var result = Request("GET", "/api/agents/connection", cfg, null);
        if (Text(result, "service") != "LanLens" || Text(result, "agent_api") != "1") throw new AgentControlException("Dieses Ziel bestätigt keine kompatible LanLens-Agent-API.");
    }
    private Dictionary<string, object> TestServer(Dictionary<string, object> request, bool administrator)
    {
        Dictionary<string, object> previous; lock (_gate) { previous = ReadConfiguration(); }
        if (!administrator && (ValidateServer(Text(request, "serverUrl")) != ValidateServer(Text(previous, "server_url")) || request.ContainsKey("trustUntrustedCertificate")))
            return Result(false, "Für die Prüfung eines neuen Zielservers oder einer TLS-Ausnahme sind erhöhte Administratorrechte erforderlich.");
        Probe(TargetPolicy(request, previous, false)); return Result(true, "LanLens ist über HTTPS erreichbar und kompatibel.");
    }
    private Dictionary<string, object> ChangeServer(Dictionary<string, object> request)
    {
        if (!Monitor.TryEnter(_operation)) return Result(false, "Eine Synchronisierung oder Änderung läuft. Bitte nach deren Ende erneut versuchen.");
        Dictionary<string, object> enrolled = null; bool committed = false;
        try {
            Dictionary<string, object> previous;
            lock (_gate) { if (_stopping || _updating) throw new AgentControlException("Der Dienst verarbeitet eine Änderung. Bitte kurz warten."); _changing = true; previous = ReadConfiguration(); }
            var target = TargetPolicy(request, previous, true);
            if (Text(target, "server_url") == ValidateServer(Text(previous, "server_url"))) throw new AgentControlException("Der Zielserver ist unverändert.");
            string token = Text(request, "token");
            if (!Regex.IsMatch(token, "\\A[A-Za-z0-9_-]{20,512}\\z")) throw new AgentControlException("Ein gültiger neuer Registrierungstoken mit mindestens 20 Zeichen ist erforderlich.");
            Probe(target);
            string mac = Text(previous, "primary_mac");
            if (String.IsNullOrEmpty(mac)) mac = Text(Request("GET", "/api/agents/identity", previous, null), "primary_mac");
            mac = Mac(mac);
            var schedule = ScheduleProjection(previous);
            var issued = Request("POST", "/api/agents/enroll", target, new Dictionary<string, object> {
                { "token", token }, { "hostname", Environment.MachineName }, { "primary_mac", mac }, { "platform", "windows" },
                { "os_info", Environment.OSVersion.VersionString }, { "kernel_version", Environment.OSVersion.Version.ToString() }, { "ip_addresses", new string[0] },
                { "report_interval_minutes", schedule["intervalMinutes"] }, { "schedule_mode", schedule["mode"] }, { "schedule_days", schedule["days"] }, { "schedule_time", schedule["time"] }
            });
            if (!Regex.IsMatch(Text(issued, "agent_id"), "\\A[A-Za-z0-9_-]{1,256}\\z") || !Regex.IsMatch(Text(issued, "agent_secret"), "\\A[A-Za-z0-9_-]{1,256}\\z")) throw new AgentControlException("Neue Registrierung wurde nicht vollständig bestätigt. Die alte Verbindung bleibt erhalten.");
            enrolled = Clone(target); enrolled["agent_id"] = issued["agent_id"]; enrolled["agent_secret"] = issued["agent_secret"];
            var identity = Request("GET", "/api/agents/identity", enrolled, null);
            if (Text(identity, "status") != "active" || Text(identity, "agent_id") != Text(enrolled, "agent_id") || Text(identity, "platform") != "windows" || Mac(Text(identity, "primary_mac")) != mac) throw new AgentControlException("Die neue Geräteidentität konnte nicht bestätigt werden. Die alte Verbindung bleibt erhalten.");
            var desired = Request("GET", "/api/agents/settings", enrolled, null);
            var candidate = Clone(previous);
            candidate["server_url"] = target["server_url"]; candidate["agent_id"] = enrolled["agent_id"]; candidate["agent_secret"] = enrolled["agent_secret"];
            candidate["primary_mac"] = mac; candidate["sequence"] = 0L; candidate["trust_untrusted_certificate"] = target["trust_untrusted_certificate"];
            candidate.Remove("certificate_sha256"); candidate.Remove("last_tray_schedule"); candidate.Remove("last_server_schedule");
            candidate.Remove("last_success_at"); candidate.Remove("last_report_sent_at"); candidate.Remove("last_report_finished_at"); candidate.Remove("last_attempt_at"); candidate["last_error"] = "";
            candidate.Remove("report_failures"); RememberPolicy(candidate, desired);
            candidate["schedule_owner"] = Text(previous, "schedule_owner") == "local" ? "local" : "server";
            // Validate the new API response even when local ownership retains its schedule.
            var central = LanLensAgent.ParseSchedule(desired, "report_interval_minutes");
            if (Text(candidate, "schedule_owner") == "server") foreach (var item in central) candidate[item.Key] = item.Value;
            candidate["last_warning"] = "Alte Registrierung noch nicht widerrufen. Bei einem Abbruch bitte im bisherigen LanLens-Server prüfen.";
            lock (_gate) {
                Save(candidate); committed = true; _lastError = null; _scheduleRevision++; _pendingUpdate = null;
                // Requests belong to one enrollment/endpoint. Even if this
                // cleanup write fails, ReadUpdate rejects the previous binding.
                try { SaveUpdate(new Dictionary<string, object>()); } catch { }
            }
            string warning = null;
            try {
                var revoked = Request("POST", "/api/agents/unenroll", previous, new Dictionary<string, object>());
                if (Text(revoked, "status") != "revoked") throw new InvalidDataException();
                lock (_gate) { var current = ReadConfiguration(); current["last_warning"] = ""; Save(current); }
            } catch { warning = "Der neue Server ist aktiv. Die alte Registrierung konnte nicht abschließend widerrufen werden; bitte im bisherigen LanLens-Server prüfen."; }
            WriteLog(_directory, warning == null ? "INFO" : "WARN", warning ?? "Agent server changed; previous registration revoked");
            var reply = Result(true, "Neuer Server registriert und sicher gespeichert."); if (warning != null) reply["warning"] = warning; return reply;
        } catch {
            if (!committed && enrolled != null) { try { Request("POST", "/api/agents/unenroll", enrolled, new Dictionary<string, object>()); } catch { WriteLog(_directory, "WARN", "New registration cleanup failed after cancelled server change; check the new server"); } }
            WriteLog(_directory, "WARN", "Server change failed before commit; previous registration retained"); throw;
        } finally {
            lock (_gate) { _changing = false; if (!_stopping) { try { Arm(committed ? EarliestSend(ReadConfiguration()) : NextSchedule(ReadConfiguration()), committed); } catch { } } }
            Monitor.Exit(_operation);
        }
    }

    private Dictionary<string, object> Request(string method, string path, Dictionary<string, object> cfg, Dictionary<string, object> payload)
    {
        if (_hooks.Request != null) return _hooks.Request(method, path, cfg, payload);
        var bytes = Http(method, path, cfg, payload == null ? null : Encoding.UTF8.GetBytes(Json().Serialize(payload)), 16384);
        try { var value = Json().Deserialize<Dictionary<string, object>>(new UTF8Encoding(false, true).GetString(bytes)); if (value != null) return value; } catch { }
        throw new AgentControlException("LanLens hat eine ungültige Antwort geliefert.");
    }
    // Agent transport intentionally reaches a configured LAN origin. New origins
    // require elevation; fixed routes, TLS, no redirects and no default auth are
    // enforced below. The generic SSRF rule cannot model this local trust boundary.
    private byte[] Http(string method, string path, Dictionary<string, object> cfg, byte[] body, int maximum) // nosemgrep: csharp.lang.security.ssrf.web-request.ssrf
    {
        string server = ValidateServer(Text(cfg, "server_url"));
        var getRoutes = new[] { "/api/agents/connection", "/api/agents/identity", "/api/agents/settings", "/api/agents/windows/manifest" }.Concat(UpdateFiles.Select(name => "/api/agents/windows/" + name));
        var postRoutes = new[] { "/api/agents/enroll", "/api/agents/unenroll", "/api/agents/report", "/api/agents/report-slot", "/api/agents/report-slot/release", "/api/agents/update-status" };
        if (!((method == "GET" && getRoutes.Contains(path)) || (method == "POST" && postRoutes.Contains(path)))) throw new AgentControlException("Nicht erlaubte Agent-API-Route wurde abgewiesen.");
        var endpoint = new Uri(server + path);
        if (endpoint.Scheme != "https" || endpoint.Authority != new Uri(server).Authority || endpoint.UserInfo != "" || endpoint.Query != "" || endpoint.Fragment != "") throw new AgentControlException("Ungültiger Agent-API-Endpunkt.");
        // This inventory agent intentionally reaches an operator-configured
        // LAN server. New origins require an elevated local caller; routes are
        // allowlisted above, TLS is explicit, and redirects/default auth are off.
        var request = (HttpWebRequest)WebRequest.Create(endpoint);
        int timeout = path == "/api/agents/report" ? 30000 : 8000;
        request.Method = method; request.AllowAutoRedirect = false; request.Timeout = timeout; request.ReadWriteTimeout = timeout;
        request.UseDefaultCredentials = false; request.Credentials = null; request.ContentType = "application/json";
        string pin = Text(cfg, "certificate_sha256"); bool trust = Flag(cfg, "trust_untrusted_certificate");
        if (pin != "" && !Regex.IsMatch(pin, "\\A[0-9a-fA-F]{64}\\z")) throw new AgentControlException("Gespeicherter Zertifikatsfingerabdruck ist ungültig.");
        if (pin != "" || trust) request.ServerCertificateValidationCallback = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) { return pin != "" ? LanLensAgent.ValidatePinnedCertificate(cert, errors, pin) : LanLensAgent.ValidateUntrustedCertificate(cert, errors, trust); };
        if (Text(cfg, "agent_id") != "" && path != "/api/agents/connection" && path != "/api/agents/enroll" && !path.StartsWith("/api/agents/windows/", StringComparison.Ordinal)) request.Headers[HttpRequestHeader.Authorization] = "Bearer " + Text(cfg, "agent_id") + "." + Text(cfg, "agent_secret");
        lock (_requests) { if (_stopping) throw new AgentControlException("Der Dienst wird beendet."); _requests.Add(request); }
        var deadline = new Timer(delegate { try { request.Abort(); } catch { } }, null, timeout, Timeout.Infinite);
        try {
            if (body != null) { request.ContentLength = body.Length; using (var output = request.GetRequestStream()) output.Write(body, 0, body.Length); }
            using (var response = (HttpWebResponse)request.GetResponse()) {
                if ((int)response.StatusCode < 200 || (int)response.StatusCode >= 300) throw new AgentControlException("LanLens hat eine Weiterleitung oder ungültigen HTTP-Status geliefert.");
                if (path == "/api/agents/report") WriteLog(_directory, "INFO", "Report HTTP " + (int)response.StatusCode);
                if (response.ContentLength > maximum) throw new AgentControlException("LanLens-Antwort überschreitet das Größenlimit.");
                using (var input = response.GetResponseStream()) using (var output = new MemoryStream()) {
                    byte[] buffer = new byte[8192]; int count;
                    while ((count = input.Read(buffer, 0, buffer.Length)) > 0) { if (output.Length + count > maximum) throw new AgentControlException("LanLens-Antwort überschreitet das Größenlimit."); output.Write(buffer, 0, count); }
                    return output.ToArray();
                }
            }
        } catch (WebException ex) {
            var response = ex.Response as HttpWebResponse;
            if (response != null) { int status = (int)response.StatusCode; response.Dispose(); throw new AgentControlException("LanLens HTTP " + status + ". Registrierung, Berechtigung und Serververbindung prüfen.", status, status == 408 || status == 429 || status >= 500); }
            WriteLog(_directory, "ERROR", "HTTPS " + ex.Status + " (" + ex.GetType().Name + ")" + (ex.InnerException == null ? "" : "; " + ex.InnerException.GetType().Name + " HRESULT=" + ex.InnerException.HResult.ToString("X8")));
            throw new AgentControlException("HTTPS-Verbindung fehlgeschlagen. Serveradresse, Zertifikatsvertrauen und Erreichbarkeit prüfen.", 0, true);
        } finally { deadline.Dispose(); lock (_requests) { _requests.Remove(request); } }
    }

    private int _polling;
    public void PollSettings()
    {
        if (Interlocked.Exchange(ref _polling, 1) != 0) return;
        try {
            Dictionary<string, object> original;
            lock (_gate) {
                if (_stopping || _changing || _updateWorker) return;
                bool waiting = _updating; RecoverUpdate(); if (_updating) return; original = ReadConfiguration();
                if (waiting) Arm(EarliestSend(original), true);
            }
            PublishUpdateStatus();
            var settings = Request("GET", "/api/agents/settings", original, null);
            lock (_gate) {
                if (_stopping || _changing || _updating) return;
                var cfg = ReadConfiguration();
                if (Text(cfg, "agent_id") != Text(original, "agent_id") || Text(cfg, "server_url") != Text(original, "server_url")) return;
                string policy = Json().Serialize(Policy(cfg)); RememberPolicy(cfg, settings);
                if (Text(cfg, "schedule_owner") == "server" && LanLensAgent.ApplyServerSchedule(cfg, settings)) { Save(cfg); _scheduleRevision++; ArmSpread(cfg, NextSchedule(cfg), false); }
                else if (Json().Serialize(Policy(cfg)) != policy) Save(cfg);
            }
            ConsiderUpdate(settings); QueueUpdate();
        } catch (AgentControlException ex) { WriteLog(_directory, "WARN", "Settings poll: " + ex.Message); }
        catch { WriteLog(_directory, "WARN", "Settings poll unavailable; existing schedule retained"); }
        finally { Interlocked.Exchange(ref _polling, 0); }
    }
    public void AddReportMetadata(Dictionary<string, object> payload, Dictionary<string, object> cfg)
    {
        var release = ReadRelease(); payload["agent_version"] = release["version"]; payload["agent_build"] = release["build"]; payload["update_capable"] = true;
        if (Regex.IsMatch(Text(release, "release_id"), "\\A[0-9a-f]{64}\\z")) payload["agent_release_id"] = release["release_id"];
        string owner = Text(cfg, "schedule_owner");
        if (owner == "local" || owner == "server") {
            var schedule = ScheduleProjection(cfg);
            payload["schedule_owner"] = owner; payload["effective_report_interval_minutes"] = schedule["intervalMinutes"];
            payload["effective_schedule_mode"] = schedule["mode"]; payload["effective_schedule_days"] = schedule["days"];
            payload["effective_schedule_time"] = schedule["time"]; payload["schedule_timezone"] = TimeZoneInfo.Local.Id;
        }
    }
    private Dictionary<string, object> ReadRelease()
    {
        try { var release = ReadObject(Path.Combine(_directory, "release.json"), 16384); if (Regex.IsMatch(Text(release, "release_id"), "\\A[0-9a-f]{64}\\z") && Text(release, "version") != "" && Text(release, "build") != "") return release; } catch { }
        return new Dictionary<string, object> { { "version", FallbackVersion }, { "build", FallbackBuild }, { "release_id", "" } };
    }
    private Dictionary<string, object> ReadUpdate()
    {
        try {
            var update = ReadObject(Path.Combine(_directory, "update-state.json"), 16384); var cfg = ReadConfiguration();
            if (Text(update, "server_url") == Text(cfg, "server_url") && Text(update, "agent_id") == Text(cfg, "agent_id")) return update;
        } catch { }
        return new Dictionary<string, object>();
    }
    private void SaveUpdate(Dictionary<string, object> update) { WriteObject(Path.Combine(_directory, "update-state.json"), update); }
    private void ConsiderUpdate(Dictionary<string, object> response)
    {
        object value; var update = response.TryGetValue("update", out value) ? value as Dictionary<string, object> : null;
        if (update == null) return;
        if (!Regex.IsMatch(Text(update, "request_id"), "\\A[0-9a-f]{32}\\z") || !Regex.IsMatch(Text(update, "release_id"), "\\A[0-9a-f]{64}\\z") || Text(update, "manifest_path") != "/api/agents/windows/manifest") throw new AgentControlException("Ungültige Updateanforderung wurde abgewiesen.");
        lock (_gate) { if (Text(ReadUpdate(), "request_id") != Text(update, "request_id")) _pendingUpdate = Clone(update); }
    }
    private void QueueUpdate()
    {
        lock (_gate) { if (_pendingUpdate == null || _stopping || _updating || _changing || _syncing) return; }
        ThreadPool.QueueUserWorkItem(delegate { PerformUpdate(); });
    }
    private void UpdateState(Dictionary<string, object> descriptor, string status, string message, string error)
    {
        var update = Clone(descriptor); update["status"] = status; update["message"] = message; update["at"] = Now.ToString("o"); update["published"] = false;
        var cfg = ReadConfiguration(); update["server_url"] = cfg["server_url"]; update["agent_id"] = cfg["agent_id"];
        if (error != null) update["error_code"] = error; else update.Remove("error_code");
        SaveUpdate(update);
    }
    private void PerformUpdate()
    {
        if (!Monitor.TryEnter(_operation)) return;
        Dictionary<string, object> descriptor = null; string stage = "download_failed";
        try {
            Dictionary<string, object> cfg;
            lock (_gate) {
                if (_stopping || _updating || _changing || _pendingUpdate == null) return;
                descriptor = _pendingUpdate; _pendingUpdate = null; _updating = true; _updateWorker = true; _nextDue = null; _timer.Change(Timeout.Infinite, Timeout.Infinite); cfg = ReadConfiguration();
            }
            UpdateState(descriptor, "downloading", "Update wird sicher heruntergeladen.", null); PublishUpdateStatus();
            var manifest = Request("GET", "/api/agents/windows/manifest", cfg, null);
            stage = "verification_failed";
            var files = ValidateManifest(manifest, Text(descriptor, "release_id"));
            var stagingRoot = Path.Combine(_directory, "Updates");
            EnsureRealDirectory(stagingRoot);
            string directory = Path.Combine(stagingRoot, Text(descriptor, "request_id"));
            if (Directory.Exists(directory) || File.Exists(directory)) throw new InvalidDataException("Update staging already exists");
            Directory.CreateDirectory(directory);
            foreach (var file in files) {
                if (_stopping) throw new OperationCanceledException();
                stage = "download_failed";
                byte[] bytes = _hooks.Download != null ? _hooks.Download(Text(file, "path"), cfg) : Http("GET", Text(file, "path"), cfg, null, 2 * 1024 * 1024);
                stage = "verification_failed";
                using (var sha = SHA256.Create()) {
                    string hash = BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant();
                    if (bytes.LongLength != Convert.ToInt64(file["size"]) || hash != Text(file, "sha256")) throw new InvalidDataException("Update hash mismatch");
                }
                using (var output = new FileStream(Path.Combine(directory, Text(file, "name")), FileMode.CreateNew, FileAccess.Write, FileShare.None)) { output.Write(bytes, 0, bytes.Length); output.Flush(true); }
            }
            WriteObject(Path.Combine(directory, "manifest.json"), manifest);
            stage = "install_failed";
            lock (_gate) { if (_stopping) throw new OperationCanceledException(); UpdateState(descriptor, "installing", "Update wird installiert. Tray danach über Start → LanLens Agent wieder öffnen.", null); }
            PublishUpdateStatus();
            if (_hooks.LaunchInstaller != null) _hooks.LaunchInstaller(directory, Text(cfg, "server_url"), Text(descriptor, "release_id"), Text(descriptor, "request_id"));
            else {
                var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe"),
                    "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File " + Quote(Path.Combine(directory, "install.ps1")) + " -ServerUrl " + Quote(ValidateServer(Text(cfg, "server_url"))) + " -UpdateExisting -AssetDirectory " + Quote(directory) + " -ExpectedReleaseId " + Text(descriptor, "release_id") + " -UpdateRequestId " + Text(descriptor, "request_id")) { UseShellExecute = false, CreateNoWindow = true };
                using (var child = Process.Start(start)) { if (child == null) throw new InvalidOperationException("Installer did not start"); }
            }
            WriteLog(_directory, "INFO", "Verified update handed off to the protected installer");
        } catch {
            if (descriptor != null) { try { UpdateState(descriptor, "failed", "Update fehlgeschlagen; vorhandene Installation bleibt erhalten.", _stopping ? "interrupted" : stage); PublishUpdateStatus(); } catch { } }
            lock (_gate) { _updating = false; if (!_stopping) { try { Arm(NextSchedule(ReadConfiguration()), false); } catch { } } }
            WriteLog(_directory, "ERROR", "Agent update failed before installer completion");
        } finally { lock (_gate) { _updateWorker = false; } Monitor.Exit(_operation); }
    }
    public static List<Dictionary<string, object>> ValidateManifest(Dictionary<string, object> manifest, string release)
    {
        object raw;
        if (Text(manifest, "protocol") != "1" || Text(manifest, "platform") != "windows" || Text(manifest, "release_id") != release || !Regex.IsMatch(release, "\\A[0-9a-f]{64}\\z") || !Regex.IsMatch(Text(manifest, "version"), "\\A[0-9A-Za-z._-]{1,64}\\z") || !Regex.IsMatch(Text(manifest, "build"), "\\A[0-9A-Za-z._-]{1,64}\\z") || !manifest.TryGetValue("files", out raw) || !(raw is IEnumerable)) throw new InvalidDataException("Invalid update manifest");
        var result = new List<Dictionary<string, object>>(); var names = new HashSet<string>(); long total = 0;
        foreach (var item in (IEnumerable)raw) {
            var file = item as Dictionary<string, object>; long size;
            if (file == null || !UpdateFiles.Contains(Text(file, "name")) || !names.Add(Text(file, "name")) || Text(file, "path") != "/api/agents/windows/" + Text(file, "name") || !Regex.IsMatch(Text(file, "sha256"), "\\A[0-9a-f]{64}\\z") || !Int64.TryParse(Text(file, "size"), out size) || size <= 0 || size > 2 * 1024 * 1024) throw new InvalidDataException("Invalid update asset");
            total += size; result.Add(file);
        }
        if (result.Count != UpdateFiles.Length || total > 5 * 1024 * 1024) throw new InvalidDataException("Incomplete update manifest");
        return result;
    }
    private static void EnsureRealDirectory(string path)
    {
        if (Directory.Exists(path) && (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Linked staging directory");
        Directory.CreateDirectory(path);
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0) throw new InvalidDataException("Linked staging directory");
    }
    private static string Quote(string value) { if (value.IndexOfAny(new[] { '"', '\r', '\n', '\0' }) >= 0) throw new InvalidDataException("Invalid process argument"); return "\"" + value + "\""; }
    private void RecoverUpdate()
    {
        var update = ReadUpdate(); string status = Text(update, "status");
        if (status != "downloading" && status != "installing") { _updating = false; return; }
        if (status == "installing" && Text(ReadRelease(), "release_id") == Text(update, "release_id")) { UpdateState(update, "succeeded", "Agent-Update erfolgreich installiert.", null); _updating = false; return; }
        var at = DateValue(update, "at");
        if (status == "downloading" || !at.HasValue || Now - at.Value > TimeSpan.FromMinutes(3)) { UpdateState(update, "failed", "Ein unterbrochenes Update wurde erkannt. Die vorhandene Installation bleibt aktiv.", "interrupted"); _updating = false; }
        else _updating = true;
    }
    private void PublishUpdateStatus()
    {
        var update = ReadUpdate(); string request = Text(update, "request_id");
        if (!Regex.IsMatch(request, "\\A[0-9a-f]{32}\\z") || Flag(update, "published")) return;
        var release = ReadRelease(); var payload = new Dictionary<string, object> { { "request_id", request }, { "status", update["status"] }, { "agent_version", release["version"] }, { "agent_build", release["build"] } };
        if (Text(release, "release_id") != "") payload["agent_release_id"] = release["release_id"];
        if (Text(update, "error_code") != "") payload["error_code"] = update["error_code"];
        try {
            var reply = Request("POST", "/api/agents/update-status", ReadConfiguration(), payload);
            if (Text(reply, "status") == "recorded") { var current = ReadUpdate(); if (Text(current, "request_id") == request && Text(current, "status") == Text(update, "status")) { current["published"] = true; SaveUpdate(current); } }
        } catch { WriteLog(_directory, "WARN", "Update status could not be reported; it will be retried"); }
    }

    public Dictionary<string, object> Logs()
    {
        var entries = new List<Dictionary<string, object>>(); Dictionary<string, object> cfg;
        lock (_gate) { cfg = ReadConfiguration(); }
        lock (LoggingGate) {
            var files = Directory.GetFiles(_directory, "agent*.log").Where(path => Regex.IsMatch(Path.GetFileName(path), "\\Aagent(?:-\\d{4}-\\d{2}-\\d{2})?\\.log\\z")).OrderByDescending(File.GetLastWriteTimeUtc).Take(30);
            foreach (var file in files) {
                if ((File.GetAttributes(file) & FileAttributes.ReparsePoint) != 0) continue;
                using (var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                    bool partial = stream.Length > 65536; if (partial) stream.Seek(-65536, SeekOrigin.End);
                    using (var reader = new StreamReader(stream, Encoding.UTF8, true)) {
                        if (partial) reader.ReadLine();
                        var lines = reader.ReadToEnd().Split(new[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        foreach (var line in lines.Reverse()) {
                            var match = Regex.Match(line, "\\A(\\S+) \\[(INFO|WARN|ERROR)\\] (.*)\\z"); DateTimeOffset timestamp;
                            if (!match.Success || !DateTimeOffset.TryParse(match.Groups[1].Value, out timestamp)) continue;
                            string message = match.Groups[3].Value;
                            foreach (string key in new[] { "agent_secret", "agent_id" }) if (Text(cfg, key) != "") message = message.Replace(Text(cfg, key), "[redacted]");
                            message = Regex.Replace(message, "(?i)Bearer\\s+\\S+|(?:agent_secret|token)\\s*[=:]\\s*\\S+", "[redacted]");
                            if (message.Length > 360) message = message.Substring(0, 360) + "…";
                            entries.Add(new Dictionary<string, object> { { "timestamp", timestamp.ToUniversalTime().ToString("o") }, { "level", match.Groups[2].Value }, { "message", message } });
                            if (entries.Count == 100) break;
                        }
                    }
                }
                if (entries.Count == 100) break;
            }
        }
        var result = Result(true, "Die letzten 100 Protokolleinträge; lokale Aufbewahrung 30 Tage."); result["logs"] = entries; return result;
    }
    public static void WriteLog(string directory, string level, string message)
    {
        try {
            lock (LoggingGate) {
                var today = DateTime.UtcNow.Date; string file = Path.Combine(directory, "agent.log");
                if (File.Exists(file) && File.GetLastWriteTimeUtc(file).Date != today) {
                    string archive = Path.Combine(directory, "agent-" + File.GetLastWriteTimeUtc(file).ToString("yyyy-MM-dd") + ".log");
                    using (var input = File.OpenRead(file)) using (var output = new FileStream(archive, FileMode.Append, FileAccess.Write, FileShare.Read)) input.CopyTo(output);
                    File.Delete(file);
                }
                foreach (var archive in Directory.GetFiles(directory, "agent-*.log")) {
                    DateTime date;
                    if (DateTime.TryParseExact(Path.GetFileNameWithoutExtension(archive).Substring(6), "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out date) && date < today.AddDays(-29)) File.Delete(archive);
                }
                File.AppendAllText(file, DateTime.UtcNow.ToString("o") + " [" + level + "] " + message.Replace("\r", " ").Replace("\n", " ") + Environment.NewLine);
            }
        } catch { }
    }
    public void Dispose()
    {
        lock (_gate) {
            if (!_stopping && _syncing) { try { var cfg = ReadConfiguration(); cfg["last_report_finished_at"] = Now.ToString("o"); WriteObject(_configuration, cfg); } catch { } }
            _stopping = true; _nextDue = null; _timer.Dispose(); _poll.Dispose();
        }
        lock (_requests) { foreach (var request in _requests) request.Abort(); }
    }
}

public sealed class AgentControlPipe : IDisposable
{
    private readonly string _name; private readonly AgentControlRuntime _runtime;
    private readonly List<NamedPipeServerStream> _listeners = new List<NamedPipeServerStream>();
    private volatile bool _stopping;
    [StructLayout(LayoutKind.Sequential)] private struct SecurityAttributes { public int Length; public IntPtr Descriptor; public int Inherit; }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern SafePipeHandle CreateNamedPipe(string name, uint openMode, uint mode, uint instances, uint outputSize, uint inputSize, uint timeout, ref SecurityAttributes security);
    public AgentControlPipe(string name, AgentControlRuntime runtime) { _name = name; _runtime = runtime; }
    public void Start()
    {
        try {
            for (int index = 0; index < 4; index++) {
                var security = new PipeSecurity(); security.SetAccessRuleProtection(true, false);
                foreach (string sid in new[] { "S-1-5-18", "S-1-5-32-544" }) security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(sid), PipeAccessRights.FullControl, AccessControlType.Allow));
                security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier("S-1-5-11"), PipeAccessRights.ReadWrite, AccessControlType.Allow));
                var descriptor = GCHandle.Alloc(security.GetSecurityDescriptorBinaryForm(), GCHandleType.Pinned);
                try {
                    var attributes = new SecurityAttributes { Length = Marshal.SizeOf(typeof(SecurityAttributes)), Descriptor = descriptor.AddrOfPinnedObject(), Inherit = 0 };
                    // FIRST_PIPE_INSTANCE protects service ownership; persistent
                    // instances avoid a name-hijacking gap between clients.
                    var handle = CreateNamedPipe(@"\\.\pipe\" + _name, 3u | 0x40000000u | (index == 0 ? 0x00080000u : 0u), 0x8u, 4, 65536, 16384, 0, ref attributes);
                    if (handle.IsInvalid) { handle.Dispose(); throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()); }
                    var pipe = new NamedPipeServerStream(PipeDirection.InOut, true, false, handle); _listeners.Add(pipe);
                } finally { descriptor.Free(); }
            }
            foreach (var pipe in _listeners) { var listener = pipe; new Thread(delegate() { Listen(listener); }) { IsBackground = true, Name = "LanLens local control" }.Start(); }
        } catch { Dispose(); throw; }
    }
    private static string ReadLine(NamedPipeServerStream pipe)
    {
        using (var result = new MemoryStream()) {
            byte[] buffer = new byte[1024]; var deadline = Stopwatch.StartNew();
            while (deadline.ElapsedMilliseconds < 5000) {
                var read = pipe.ReadAsync(buffer, 0, buffer.Length);
                if (!read.Wait(Math.Max(1, 5000 - (int)deadline.ElapsedMilliseconds))) throw new IOException("Control read timed out");
                int count = read.Result; if (count == 0) throw new IOException("Control client disconnected");
                int end = Array.IndexOf(buffer, (byte)'\n', 0, count); int length = end >= 0 ? end : count;
                if (result.Length + length > 16384) throw new InvalidDataException("Control request too large");
                result.Write(buffer, 0, length);
                if (end >= 0) return new UTF8Encoding(false, true).GetString(result.ToArray());
            }
        }
        throw new IOException("Control read timed out");
    }
    private void Listen(NamedPipeServerStream pipe)
    {
        while (!_stopping) {
            try {
                pipe.WaitForConnection(); string line = ReadLine(pipe); bool administrator = false;
                pipe.RunAsClient(delegate { using (var identity = WindowsIdentity.GetCurrent(true)) { administrator = identity != null && new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator); } });
                var json = new JavaScriptSerializer { MaxJsonLength = 65536, RecursionLimit = 32 };
                Dictionary<string, object> response;
                try { response = _runtime.Handle(json.Deserialize<Dictionary<string, object>>(line), administrator); }
                catch { response = new Dictionary<string, object> { { "ok", false }, { "message", "Ungültige Agent-Anfrage." } }; }
                byte[] bytes = Encoding.UTF8.GetBytes(json.Serialize(response) + "\n");
                if (bytes.Length > 65536) throw new InvalidDataException("Control reply too large");
                if (!pipe.WriteAsync(bytes, 0, bytes.Length).Wait(5000)) throw new IOException("Control write timed out");
                // DisconnectNamedPipe discards unread buffered bytes. Clients
                // close after reading the complete reply line; keep the pipe
                // alive until that EOF, with a bound for uncooperative clients.
                var finished = pipe.ReadAsync(new byte[1], 0, 1);
                if (!finished.Wait(5000)) throw new IOException("Control client did not finish reading");
            } catch { if (_stopping) return; }
            // Read EOF marks IsConnected false, but the server instance still
            // needs Disconnect before it can accept its next client.
            finally { try { pipe.Disconnect(); } catch { } }
        }
    }
    public void Dispose() { _stopping = true; foreach (var pipe in _listeners) { try { pipe.Dispose(); } catch { } } }
}
