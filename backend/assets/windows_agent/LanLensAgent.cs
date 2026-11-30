using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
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
using System.Web.Script.Serialization;
using Microsoft.Win32;

public class LanLensAgent : ServiceBase
{
    private static readonly string InstallDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "LanLensAgent");
    private static readonly string ConfigPath = Path.Combine(InstallDir, "agent.json");
    private static readonly string TraySettingsPath = Path.Combine(InstallDir, "UserSettings", "tray-settings.json");
    private static readonly object LogLock = new object();
    private Timer _timer;
    private int _reporting;
    private volatile bool _stopping;
    private readonly JavaScriptSerializer _json = new JavaScriptSerializer { MaxJsonLength = 16 * 1024 * 1024 };
    public LanLensAgent() { ServiceName = "LanLensAgent"; CanStop = true; AutoLog = true; }
    public static void Main() { ServiceBase.Run(new LanLensAgent()); }
    protected override void OnStart(string[] args) {
        _stopping = false;
        // Services run as LocalSystem and do not inherit any PowerShell TLS
        // configuration used during enrollment. Require TLS 1.2 explicitly so
        // an internally hosted LanLens endpoint does not fail its first report
        // merely because the Framework falls back to legacy protocol defaults.
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        Log("INFO", "Windows inventory agent service started");
        // Always send one initial inventory after installation/service start. A
        // weekly schedule controls subsequent reports, not initial enrollment.
        _timer = new Timer(Report, null, Timeout.InfiniteTimeSpan, Timeout.InfiniteTimeSpan);
        _timer.Change(TimeSpan.Zero, Timeout.InfiniteTimeSpan);
    }
    protected override void OnStop() { _stopping = true; if (_timer != null) _timer.Dispose(); Log("INFO", "Service stopped"); }
    protected override void OnCustomCommand(int command) { if (command == 128 && !_stopping) ThreadPool.QueueUserWorkItem(Report); else base.OnCustomCommand(command); }

    private static void Log(string level, string message)
    {
        try {
            lock (LogLock) {
                var today = DateTime.UtcNow.Date;
                var file = Path.Combine(InstallDir, "agent.log");
                if (File.Exists(file)) {
                    var day = File.GetLastWriteTimeUtc(file).Date;
                    if (day != today) {
                        var archive = Path.Combine(InstallDir, "agent-" + day.ToString("yyyy-MM-dd") + ".log");
                        if (File.Exists(archive)) { File.AppendAllText(archive, File.ReadAllText(file)); File.Delete(file); }
                        else File.Move(file, archive);
                    }
                }
                foreach (var archive in Directory.GetFiles(InstallDir, "agent-*.log")) {
                    DateTime date;
                    if (DateTime.TryParseExact(Path.GetFileNameWithoutExtension(archive).Substring(6), "yyyy-MM-dd",
                        System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out date)
                        && date < today.AddDays(-29)) File.Delete(archive);
                }
                File.AppendAllText(file, DateTime.UtcNow.ToString("o") + " [" + level + "] " + message.Replace("\r", " ").Replace("\n", " ") + Environment.NewLine);
            }
        } catch {
            try { EventLog.WriteEntry("LanLensAgent", "Could not write local agent log.", EventLogEntryType.Warning); } catch { }
        }
    }

    private int LogResponse(HttpWebResponse response, Dictionary<string, object> cfg, int currentInterval)
    {
        int status = (int)response.StatusCode;
        if (status < 200 || status >= 300) {
            string explanation = status == 401 ? "authentication invalid or revoked; create a new installation command in LanLens and run it on this device" :
                status == 409 ? "identity/sequence conflict; compare enrolled MAC and report sequence" :
                status == 422 ? "inventory validation failed" : status == 429 ? "report rate limited" :
                status == 413 ? "report too large" : "server rejected report";
            Log("ERROR", "HTTP " + status + " " + explanation);
            return currentInterval;
        }
        using (var stream = response.GetResponseStream())
        using (var reader = new StreamReader(stream)) {
            var buffer = new char[4096];
            int length = reader.ReadBlock(buffer, 0, buffer.Length);
            try {
                var ack = _json.Deserialize<Dictionary<string, object>>(new string(buffer, 0, length));
                if (Convert.ToString(ack["status"]) != "accepted") throw new InvalidDataException("unexpected acknowledgement");
                Log("INFO", "Report accepted HTTP " + status + " device_id=" + Convert.ToInt64(ack["device_id"]) +
                    " run_id=" + Convert.ToInt64(ack["run_id"]));
                if (ApplyServerSchedule(cfg, ack)) {
                    var temporary = ConfigPath + ".tmp";
                    File.WriteAllText(temporary, _json.Serialize(cfg));
                    File.Replace(temporary, ConfigPath, null);
                    Log("INFO", "Reporting schedule acknowledged and saved");
                }
                return Convert.ToInt32(cfg["interval_minutes"]);
            } catch { Log("WARN", "HTTP " + status + " but no valid inventory acknowledgement"); }
        }
        return currentInterval;
    }

    private void Report(object state)
    {
        if (_stopping || Interlocked.Exchange(ref _reporting, 1) != 0) return;
        var interval = 60;
        Dictionary<string, object> configuration = null;
        var stage = "configuration";
        try
        {
            var cfg = _json.Deserialize<Dictionary<string, object>>(File.ReadAllText(ConfigPath)); ApplyTraySchedule(cfg); configuration = cfg;
            interval = Math.Max(5, Math.Min(1440, Convert.ToInt32(cfg["interval_minutes"])));
            stage = "adapter selection";
            object enrolledMacValue;
            string enrolledMac = cfg.TryGetValue("primary_mac", out enrolledMacValue) ? Convert.ToString(enrolledMacValue) : "";
            var adapter = new ManagementObjectSearcher("SELECT * FROM Win32_NetworkAdapterConfiguration WHERE IPEnabled = True").Get().Cast<ManagementObject>().FirstOrDefault(x => x["MACAddress"] != null &&
                (String.IsNullOrEmpty(enrolledMac) || String.Equals(Regex.Replace(Convert.ToString(x["MACAddress"]), "[^a-fA-F0-9]", ""), Regex.Replace(enrolledMac, "[^a-fA-F0-9]", ""), StringComparison.OrdinalIgnoreCase)));
            if (adapter == null) { Log("ERROR", "Enrolled network adapter unavailable"); return; }
            stage = "inventory collection";
            Log("INFO", "Collecting hardware, OS, applications and services");
            var os = new ManagementObjectSearcher("SELECT * FROM Win32_OperatingSystem").Get().Cast<ManagementObject>().FirstOrDefault();
            var ips = ((string[])adapter["IPAddress"] ?? new string[0]).Where(ip => !ip.Contains(":")).ToArray();
            cfg["sequence"] = Convert.ToInt64(cfg["sequence"]) + 1;
            // Persist before sending: a lost acknowledgement must not cause replay after restart.
            var temp = ConfigPath + ".tmp";
            File.WriteAllText(temp, _json.Serialize(cfg));
            File.Replace(temp, ConfigPath, null);
            List<Dictionary<string, string>> software;
            bool softwareCollected = true;
            try { software = InstalledSoftware(); }
            catch {
                software = new List<Dictionary<string, string>>();
                softwareCollected = false;
                Log("WARN", "Installed software collection unavailable or exceeds 2000 applications; previous software inventory will be retained");
            }
            var payload = new Dictionary<string, object> {
                { "sequence", cfg["sequence"] }, { "hostname", Environment.MachineName }, { "primary_mac", adapter["MACAddress"].ToString() },
                { "os_info", os == null ? "Windows" : String.Format("{0} {1}", os["Caption"], os["Version"]) },
                { "kernel_version", os == null ? "" : Convert.ToString(os["BuildNumber"]) }, { "ip_addresses", ips }, { "software", software }, { "software_collected", softwareCollected },
                { "findings", AgentFindings() }, { "platform", "windows" }
            };
            object trustValue;
            bool trustUntrusted = cfg.TryGetValue("trust_untrusted_certificate", out trustValue) && trustValue is bool && (bool)trustValue;
            // Preserve explicit pins in existing installations; new installations need no pin.
            object pinValue;
            string pin = cfg.TryGetValue("certificate_sha256", out pinValue) ? Convert.ToString(pinValue) : "";
            stage = "report serialization";
            var endpoint = new Uri(Convert.ToString(cfg["server_url"]).TrimEnd('/') + "/api/agents/report");
            if (endpoint.Scheme != Uri.UriSchemeHttps || !String.IsNullOrEmpty(endpoint.UserInfo)) throw new InvalidDataException("HTTPS required");
            var request = (HttpWebRequest)WebRequest.Create(endpoint);
            request.AllowAutoRedirect = false;
            request.Timeout = 30000;
            request.ReadWriteTimeout = 30000;
            request.Method = "POST";
            request.ContentType = "application/json";
            if (trustUntrusted || !String.IsNullOrEmpty(pin)) {
                if (!String.IsNullOrEmpty(pin) && !Regex.IsMatch(pin, @"\A[0-9a-fA-F]{64}\z")) throw new InvalidDataException("Invalid certificate fingerprint");
                request.ServerCertificateValidationCallback = delegate(object sender, X509Certificate cert, X509Chain chain, SslPolicyErrors errors) {
                    return !String.IsNullOrEmpty(pin) ? ValidatePinnedCertificate(cert, errors, pin) : ValidateUntrustedCertificate(cert, errors, trustUntrusted);
                };
            }
            request.Headers[HttpRequestHeader.Authorization] = "Bearer " + Convert.ToString(cfg["agent_id"]) + "." + Convert.ToString(cfg["agent_secret"]);
            byte[] body = Encoding.UTF8.GetBytes(_json.Serialize(payload));
            Log("INFO", "Sending report to " + endpoint.Scheme + "://" + endpoint.Authority + endpoint.AbsolutePath +
                " sequence=" + cfg["sequence"] + " bytes=" + body.Length + " applications=" +
                ((ICollection)payload["software"]).Count + " findings=" + ((ICollection)payload["findings"]).Count +
                " TLS exception=" + trustUntrusted);
            if (body.Length > 900000) { Log("ERROR", "Inventory exceeds server report limit; report not sent"); return; }
            stage = "HTTPS report";
            request.ContentLength = body.Length;
            try {
                using (var stream = request.GetRequestStream()) stream.Write(body, 0, body.Length);
                using (var response = (HttpWebResponse)request.GetResponse()) interval = LogResponse(response, cfg, interval);
            } catch (WebException ex) {
                using (var response = ex.Response as HttpWebResponse) {
                    if (response == null) throw;
                    interval = LogResponse(response, cfg, interval);
                }
            }
        }
        catch (WebException ex) {
            var detail = ex.Message;
            if (ex.InnerException != null && !String.IsNullOrWhiteSpace(ex.InnerException.Message)) detail += "; " + ex.InnerException.Message;
            Log("ERROR", stage + ": " + ex.Status + " (" + ex.GetType().Name + "): " + detail);
        }
        catch (Exception ex) { Log("ERROR", stage + ": " + ex.GetType().Name); }
        finally {
            var delay = NextDelay(configuration, interval);
            Log("INFO", "Next report in " + Math.Ceiling(delay.TotalMinutes) + " minutes");
            Interlocked.Exchange(ref _reporting, 0);
            if (!_stopping) {
                try { _timer.Change(delay, Timeout.InfiniteTimeSpan); }
                catch (ObjectDisposedException) { }
            }
        }
    }

    private static TimeSpan NextDelay(Dictionary<string, object> cfg, int interval)
    {
        return CalculateNextDelay(cfg, interval, DateTimeOffset.UtcNow, TimeZoneInfo.Local);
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

    private static Dictionary<string, object> ParseSchedule(Dictionary<string, object> value, string intervalKey)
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
        var schedule = ParseSchedule(acknowledgement, "report_interval_minutes");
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

    private void ApplyTraySchedule(Dictionary<string, object> cfg)
    {
        try {
            using (var reader = new StreamReader(TraySettingsPath)) {
                var buffer = new char[16385];
                int count = reader.ReadBlock(buffer, 0, buffer.Length);
                if (count > 16384) return;
                var local = _json.Deserialize<Dictionary<string, object>>(new string(buffer, 0, count));
                if (local.ContainsKey("schedule_mode")) ApplyLocalSchedule(cfg, local);
            }
        } catch { }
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

    private object PowerShellJson(string command)
    {
        try {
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
