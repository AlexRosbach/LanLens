// Native Windows regressions: production runtime, real TLS/HTTP and real pipes.
using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using Microsoft.Win32.SafeHandles;

public sealed class LanLensControlFixtureServer : IDisposable
{
    private readonly TcpListener _listener;
    private readonly X509Certificate2 _certificate;
    private readonly object _gate = new object();
    private volatile bool _stopping;
    public readonly Dictionary<string, byte[]> Files = new Dictionary<string, byte[]>();
    public readonly List<string> Authorizations = new List<string>();
    public readonly List<string> Calls = new List<string>();
    public Dictionary<string, object> Manifest, Update;
    public string FailPath, CorruptAsset, Redirect;
    public bool BadIdentity;
    public Dictionary<string, object> Slot, Reporting; // null behaves like a server without staggered reporting
    public readonly List<string> SlotReasons = new List<string>(), Released = new List<string>();
    public string AgentId = "old-agent-fixture", AgentSecret = "old-secret-fixture-private-value";
    public int Interval = 60;
    public Action BeforeUnenroll;
    public readonly ManualResetEvent SettingsEntered = new ManualResetEvent(false), SettingsContinue = new ManualResetEvent(true);
    public string Address { get; private set; }
    public LanLensControlFixtureServer(X509Certificate2 certificate, string repository)
    {
        _certificate = certificate;
        foreach (string name in new[] { "install.ps1", "uninstall.ps1", "LanLensAgent.cs", "LanLensAgentTray.cs", "LanLensAgent.ico" }) Files[name] = File.ReadAllBytes(Path.Combine(repository, "backend", "assets", "windows_agent", name));
        RebuildManifest();
        _listener = new TcpListener(IPAddress.Loopback, 0); _listener.Start();
        Address = "https://localhost:" + ((IPEndPoint)_listener.LocalEndpoint).Port;
        new Thread(delegate() { while (!_stopping) { try { var client = _listener.AcceptTcpClient(); ThreadPool.QueueUserWorkItem(delegate { Serve(client); }); } catch { if (_stopping) return; } } }) { IsBackground = true }.Start();
    }
    public static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength = 1000000 }; }
    public static string Hash(byte[] bytes) { using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant(); }
    public void RebuildManifest()
    {
        var files = Files.OrderBy(item => item.Key, StringComparer.Ordinal).Select(item => new Dictionary<string, object> { { "name", item.Key }, { "path", "/api/agents/windows/" + item.Key }, { "size", item.Value.Length }, { "sha256", Hash(item.Value) } }).ToArray();
        Manifest = new Dictionary<string, object> { { "protocol", 1 }, { "platform", "windows" }, { "version", "1.7.0" }, { "build", "native-fixture" }, { "files", files }, { "release_id", Hash(Encoding.UTF8.GetBytes(Json().Serialize(files))) } };
    }
    public void RequestUpdate()
    {
        Update = new Dictionary<string, object> { { "request_id", Guid.NewGuid().ToString("N") }, { "release_id", Manifest["release_id"] }, { "manifest_path", "/api/agents/windows/manifest" }, { "version", Manifest["version"] }, { "build", Manifest["build"] } };
    }
    public int Count(string path) { lock (_gate) return Calls.Count(value => value == path); }
    private Dictionary<string, object> Settings()
    {
        return new Dictionary<string, object> { { "report_interval_minutes", Interval }, { "schedule_mode", "interval" }, { "schedule_days", new int[0] }, { "schedule_time", null }, { "update", Update }, { "reporting", Reporting } };
    }
    private void Serve(TcpClient client)
    {
        using (client) using (var ssl = new SslStream(client.GetStream(), false)) {
            try {
                client.ReceiveTimeout = 10000; client.SendTimeout = 10000;
                ssl.AuthenticateAsServer(_certificate, false, SslProtocols.Tls12, false);
                var header = new List<byte>();
                while (header.Count < 16384) { int value = ssl.ReadByte(); if (value < 0) return; header.Add((byte)value); int n = header.Count; if (n >= 4 && header[n-4] == 13 && header[n-3] == 10 && header[n-2] == 13 && header[n-1] == 10) break; }
                string text = Encoding.ASCII.GetString(header.ToArray()); string path = text.Split(' ')[1];
                string auth = text.Split(new[] { "\r\n" }, StringSplitOptions.None).FirstOrDefault(line => line.StartsWith("Authorization:", StringComparison.OrdinalIgnoreCase)) ?? "";
                lock (_gate) { Calls.Add(path); Authorizations.Add(auth); }
                if (text.IndexOf("100-continue", StringComparison.OrdinalIgnoreCase) >= 0) { var interim = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n"); ssl.Write(interim, 0, interim.Length); ssl.Flush(); }
                int length = 0;
                foreach (string line in text.Split(new[] { "\r\n" }, StringSplitOptions.None)) if (line.StartsWith("Content-Length:", StringComparison.OrdinalIgnoreCase)) length = Int32.Parse(line.Substring(15).Trim());
                if (length < 0 || length > 1000000) return;
                var body = new byte[length]; int used = 0;
                while (used < length) { int count = ssl.Read(body, used, length-used); if (count == 0) return; used += count; }
                var request = length == 0 ? new Dictionary<string, object>() : Json().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(body));
                if (path == FailPath) { Reply(ssl, 503, new { detail = "fixture unavailable" }); return; }
                if (path == "/api/agents/connection") { if (Redirect != null) Reply(ssl, 302, new { }, Redirect); else Reply(ssl, 200, new { service = "LanLens", agent_api = 1 }); return; }
                if (path == "/api/agents/enroll") { AgentId = "new-agent-" + Guid.NewGuid().ToString("N"); AgentSecret = "new-secret-" + Guid.NewGuid().ToString("N"); Reply(ssl, 200, new { agent_id = AgentId, agent_secret = AgentSecret }); return; }
                if (path == "/api/agents/identity") { Reply(ssl, 200, new { status = "active", agent_id = AgentId, primary_mac = BadIdentity ? "02:00:00:00:00:99" : "02:00:00:00:00:01", platform = "windows", last_sequence = 0 }); return; }
                if (path == "/api/agents/settings") { SettingsEntered.Set(); SettingsContinue.WaitOne(10000); Reply(ssl, 200, Settings()); return; }
                if (path == "/api/agents/report-slot" && Slot != null) { lock (_gate) SlotReasons.Add(Convert.ToString(request["reason"])); Reply(ssl, 200, Slot); return; }
                if (path == "/api/agents/report-slot/release") { lock (_gate) Released.Add(Convert.ToString(request["lease_id"]) + ":" + Convert.ToString(request["result"])); Reply(ssl, 200, new { released = true }); return; }
                if (path == "/api/agents/unenroll") { if (BeforeUnenroll != null) BeforeUnenroll(); Reply(ssl, 200, new { status = "revoked" }); return; }
                if (path == "/api/agents/report") { var ack = Settings(); ack["status"] = "accepted"; ack["device_id"] = 7; ack["run_id"] = 11; Reply(ssl, 200, ack); return; }
                if (path == "/api/agents/update-status") {
                    if (Convert.ToString(request["status"]) == "succeeded" && Convert.ToString(request["agent_release_id"]) != Convert.ToString(Manifest["release_id"])) { Reply(ssl, 422, new { detail = "wrong release" }); return; }
                    Reply(ssl, 200, new { status = "recorded" }); return;
                }
                if (path == "/api/agents/windows/manifest") { Reply(ssl, 200, Manifest); return; }
                const string prefix = "/api/agents/windows/";
                if (path.StartsWith(prefix) && Files.ContainsKey(path.Substring(prefix.Length))) {
                    string name = path.Substring(prefix.Length); byte[] bytes = Files[name];
                    if (name == CorruptAsset) bytes = bytes.Concat(new byte[] { 1 }).ToArray();
                    ReplyBytes(ssl, 200, bytes, null); return;
                }
                Reply(ssl, 404, new { detail = "unknown fixture route" });
            } catch { }
        }
    }
    private static void Reply(SslStream stream, int status, object value, string location = null) { ReplyBytes(stream, status, Encoding.UTF8.GetBytes(Json().Serialize(value)), location); }
    private static void ReplyBytes(SslStream stream, int status, byte[] bytes, string location)
    {
        byte[] header = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + " Fixture\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + bytes.Length + "\r\n" + (location == null ? "" : "Location: " + location + "\r\n") + "\r\n");
        stream.Write(header, 0, header.Length); stream.Write(bytes, 0, bytes.Length); stream.Flush();
    }
    public void Dispose() { _stopping = true; _listener.Stop(); SettingsContinue.Set(); }
}

public static class LanLensControlTests
{
    [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] private static extern bool LogonUser(string name, string domain, string password, int type, int provider, out IntPtr token);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr token);
    [DllImport("kernel32.dll", SetLastError=true)] private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint pid);
    public static void Check(bool value, string message) { if (!value) throw new InvalidOperationException(message); }
    private static Dictionary<string, object> Request(string command) { return new Dictionary<string, object> { { "command", command } }; }
    private static bool Ok(Dictionary<string, object> response) { return response.ContainsKey("ok") && (bool)response["ok"]; }
    private static Dictionary<string, object> Read(string directory) { return LanLensControlFixtureServer.Json().Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(directory, "agent.json"))); }
    private static void Write(string directory, Dictionary<string, object> value) { Directory.CreateDirectory(directory); File.WriteAllText(Path.Combine(directory, "agent.json"), LanLensControlFixtureServer.Json().Serialize(value)); }
    private static Dictionary<string, object> Config(LanLensControlFixtureServer server)
    {
        return new Dictionary<string, object> { { "server_url", server.Address }, { "agent_id", server.AgentId }, { "agent_secret", server.AgentSecret }, { "primary_mac", "02:00:00:00:00:01" }, { "sequence", 9 }, { "interval_minutes", 60 }, { "schedule_owner", "server" }, { "schedule_mode", "interval" }, { "schedule_days", "" }, { "schedule_time", "" }, { "trust_untrusted_certificate", true } };
    }
    private static Dictionary<string, object> Change(LanLensControlFixtureServer server)
    {
        return new Dictionary<string, object> { { "command", "change_server" }, { "serverUrl", server.Address }, { "token", "new-fixture-enrollment-token-not-secret" }, { "trustUntrustedCertificate", true } };
    }
    public static Dictionary<string, object> Pipe(string name, Dictionary<string, object> request, int readDelayMilliseconds = 0)
    {
        using (var pipe = new NamedPipeClientStream(".", name, PipeAccessRights.ReadWrite, PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation, HandleInheritability.None)) {
            pipe.Connect(5000); uint pid;
            Check(GetNamedPipeServerProcessId(pipe.SafePipeHandle, out pid) && pid == (uint)System.Diagnostics.Process.GetCurrentProcess().Id, "Fixture pipe identity check failed");
            byte[] bytes = Encoding.UTF8.GetBytes(LanLensControlFixtureServer.Json().Serialize(request) + "\n");
            Check(pipe.WriteAsync(bytes, 0, bytes.Length).Wait(5000), "Pipe write timed out");
            if (readDelayMilliseconds > 0) Thread.Sleep(readDelayMilliseconds);
            using (var result = new MemoryStream()) {
                var buffer = new byte[4096];
                while (result.Length <= 65536) {
                    var read = pipe.ReadAsync(buffer, 0, buffer.Length); Check(read.Wait(55000), "Pipe response timed out"); int count = read.Result; Check(count > 0, "Pipe closed without a response");
                    result.Write(buffer, 0, count); if (Array.IndexOf(buffer, (byte)'\n', 0, count) >= 0) return LanLensControlFixtureServer.Json().Deserialize<Dictionary<string, object>>(Encoding.UTF8.GetString(result.ToArray()));
                }
                throw new InvalidDataException("Oversized control reply");
            }
        }
    }
    private static void WaitFor(Func<bool> condition, string message)
    {
        var deadline = System.Diagnostics.Stopwatch.StartNew(); while (!condition() && deadline.ElapsedMilliseconds < 20000) Thread.Sleep(20); Check(condition(), message);
    }
    private static DateTimeOffset Due(AgentControlRuntime runtime) { return DateTimeOffset.Parse(Convert.ToString(runtime.Status()["nextDueAt"])); }
    private static void CheckStaggeredReporting(string directory, LanLensControlFixtureServer server)
    {
        Write(directory, Config(server)); var now = new DateTimeOffset(2026, 12, 1, 5, 0, 0, TimeSpan.Zero); int reports = server.Count("/api/agents/report");
        using (var runtime = new AgentControlRuntime(directory, new AgentControlHooks { DisableTimers = true, Clock = delegate { return now; } })) {
            runtime.Start(false); Dictionary<string, object> cfg;
            server.Reporting = new Dictionary<string, object> { { "start_delay_seconds", 99999 }, { "max_retry_seconds", 600 } }; runtime.PollSettings();
            var policy = (Dictionary<string, object>)Read(directory)["reporting"]; Check(Convert.ToInt32(policy["start_delay_seconds"]) == 600 && Convert.ToInt32(policy["max_retry_seconds"]) == 600, "Reporting limits were not stored or bounded");
            server.Slot = new Dictionary<string, object> { { "decision", "wait" }, { "retry_after_seconds", 120 }, { "position", 7 } };
            Check(!runtime.AcquireSlot(), "A waiting agent was allowed to collect");
            var status = runtime.Status(); Check(Due(runtime) == now.AddSeconds(120) && Convert.ToInt32(status["queuePosition"]) == 7 && Convert.ToString(status["state"]) == "idle", "Queue position or next attempt is wrong");
            Check(Convert.ToInt32(Read(directory)["sequence"]) == 9, "Waiting consumed a report sequence");
            runtime.RequestSync(); string lease = new string('a', 32);
            server.Slot = new Dictionary<string, object> { { "decision", "go" }, { "lease_id", lease }, { "lease_seconds", 900 } };
            Check(runtime.AcquireSlot() && runtime.TryBeginReport(out cfg), "A granted slot did not start the report");
            Check(server.SlotReasons.SequenceEqual(new[] { "initial", "manual" }), "Slot reasons are wrong: " + String.Join(",", server.SlotReasons));
            runtime.ReportFailed("fixture", true); runtime.EndReport();
            Check(server.Released.SequenceEqual(new[] { lease + ":failed" }), "A failed report did not return its slot");
            Check(Due(runtime) >= now.AddSeconds(31) && Due(runtime) <= now.AddSeconds(73), "A failed report was not retried soon");
            Check(runtime.AcquireSlot() && runtime.TryBeginReport(out cfg), "Retry did not start"); runtime.ReportFailed("fixture", false); runtime.EndReport();
            Check(Due(runtime) == now.AddMinutes(Convert.ToInt32(Read(directory)["interval_minutes"])), "A permanent refusal changed the schedule");
            server.FailPath = "/api/agents/report-slot"; Check(!runtime.AcquireSlot() && Due(runtime) > now && Due(runtime) <= now.AddSeconds(721), "An unavailable server was not retried with a bounded delay"); server.FailPath = null;
            server.Slot = null; Check(runtime.AcquireSlot(), "A server without staggered reporting blocked the agent");
            Check(runtime.TryBeginReport(out cfg), "Legacy server report did not start"); runtime.AcceptReport(runtime.TransmitReport(cfg, new Dictionary<string, object> { { "software", new object[0] }, { "findings", new object[0] } })); runtime.EndReport();
            Check(!Read(directory).ContainsKey("report_failures") && server.Count("/api/agents/report") == reports + 1 && server.Released.Count == 2, "Success did not reset the failure state");
            server.Reporting = null; runtime.PollSettings(); Check(!Read(directory).ContainsKey("reporting"), "Limits of a newer server were kept");
        }
    }
    public static string StageUpdate(string directory, LanLensControlFixtureServer server)
    {
        string staged = null; var hooks = new AgentControlHooks { DisableTimers = true, LaunchInstaller = delegate(string path, string target, string release, string request) { Check(target == server.Address && release == Convert.ToString(server.Manifest["release_id"]), "Installer arguments are not bound to the current endpoint/release"); staged = path; } };
        server.RequestUpdate();
        using (var runtime = new AgentControlRuntime(directory, hooks)) {
            runtime.Start(false); runtime.PollSettings(); WaitFor(delegate { return staged != null; }, "Verified update was not staged");
        }
        return staged;
    }
    public static void Run(string root, X509Certificate2 certificate, string repository, string user, string password)
    {
        using (var old = new LanLensControlFixtureServer(certificate, repository)) using (var target = new LanLensControlFixtureServer(certificate, repository)) {
            string directory = Path.Combine(root, "control"); var initial = Config(old); Write(directory, initial);
            var now = new DateTimeOffset(2026, 12, 1, 10, 0, 0, TimeSpan.Zero);
            using (var runtime = new AgentControlRuntime(directory, new AgentControlHooks { DisableTimers = true, Clock = delegate { return now; } })) {
                runtime.Start(false); string pipeName = "LanLensAgent.Test." + Guid.NewGuid().ToString("N");
                using (var pipe = new AgentControlPipe(pipeName, runtime)) {
                    pipe.Start(); IntPtr token; Check(LogonUser(user, ".", password, 2, 0, out token), "Could not impersonate a standard control client");
                    try {
                        using (var identity = new WindowsIdentity(token)) using (identity.Impersonate()) {
                            var status = Pipe(pipeName, Request("status"), 150);
                            Check(Ok(status), "Standard user could not read status");
                            string serialized = LanLensControlFixtureServer.Json().Serialize(status); Check(!serialized.Contains(old.AgentSecret) && !serialized.Contains("agent_secret"), "Status exposed credentials");
                            var schedule = Request("set_schedule"); schedule["owner"] = "local"; schedule["schedule"] = new Dictionary<string, object> { { "mode", "interval" }, { "intervalMinutes", 17 }, { "days", new int[0] }, { "time", null } };
                            Check(Ok(Pipe(pipeName, schedule)), "Standard user could not save a local schedule");
                            Check(Ok(Pipe(pipeName, Request("sync"))), "Standard user could not queue a sync");
                            Check(!Ok(Pipe(pipeName, Change(target))) && target.Count("/api/agents/enroll") == 0, "Non-elevated caller changed enrollment");
                            var unprivilegedProbe = Request("test_server"); unprivilegedProbe["serverUrl"] = target.Address;
                            Check(!Ok(Pipe(pipeName, unprivilegedProbe)) && target.Count("/api/agents/connection") == 0, "Standard user directed the privileged service to an arbitrary new origin");
                        }
                    } finally { CloseHandle(token); }
                    Check(Convert.ToString(Read(directory)["schedule_owner"]) == "local", "Local ownership was not persisted");
                    Dictionary<string, object> cfg; Check(runtime.TryBeginReport(out cfg), "Queued report could not begin");
                    var second = Task.Run(delegate { Dictionary<string, object> ignored; return runtime.TryBeginReport(out ignored); }); Check(!second.Result, "Reports overlapped");
                    Check(!Ok(Pipe(pipeName, Change(target))), "Server switch overlapped an inventory report");
                    var changedSchedule = Request("set_schedule"); changedSchedule["owner"] = "local"; changedSchedule["schedule"] = new Dictionary<string, object> { { "mode", "interval" }, { "intervalMinutes", 19 }, { "days", new int[0] }, { "time", null } };
                    Check(Ok(Pipe(pipeName, changedSchedule)) && DateTimeOffset.Parse(Convert.ToString(runtime.Status()["nextDueAt"])) == now.AddMinutes(19), "Schedule save did not recalculate immediately during a report");
                    var payload = new Dictionary<string, object> { { "software", new object[0] }, { "findings", new object[0] } }; runtime.AddReportMetadata(payload, cfg);
                    Check(Convert.ToString(payload["schedule_owner"]) == "local" && Convert.ToInt32(payload["effective_report_interval_minutes"]) == 17, "Effective report schedule is wrong");
                    var ack = runtime.TransmitReport(cfg, payload); now = now.AddSeconds(20); runtime.AcceptReport(ack); runtime.EndReport();
                    Check(Convert.ToInt32(Read(directory)["interval_minutes"]) == 19, "Report acknowledgement overwrote a newer local schedule");
                    runtime.RequestSync(); Check(DateTimeOffset.Parse(Convert.ToString(runtime.Status()["nextDueAt"])) == now.AddSeconds(31), "Cooldown ignored a delayed acknowledgement");
                    var central = Request("set_schedule"); central["owner"] = "server"; old.Interval = 23; Check(Ok(Pipe(pipeName, central)), "Central schedule was not fetched immediately");
                    Check(Convert.ToInt32(Read(directory)["interval_minutes"]) == 23, "Immediate settings endpoint was ignored");
                    old.Interval = 29; runtime.PollSettings(); Check(Convert.ToInt32(Read(directory)["interval_minutes"]) == 29 && old.Count("/api/agents/report") == 1, "Settings polling sent inventory or missed a changed central plan");
                    var logs = Pipe(pipeName, Request("logs")); string serializedLogs = LanLensControlFixtureServer.Json().Serialize(logs);
                    Check(Ok(logs) && serializedLogs.Contains("device_id=7") && serializedLogs.Contains("Report HTTP 200") && !serializedLogs.Contains(old.AgentSecret), "Actionable report logs missing or not redacted");
                }
            }
            CheckStaggeredReporting(Path.Combine(root, "staggered"), old);
            // Legacy migration preserves an actual local choice, while a
            // matching central fingerprint becomes explicitly server-owned.
            var legacy = Config(old); legacy.Remove("schedule_owner"); legacy["interval_minutes"] = 19; legacy["last_tray_schedule"] = "19|interval||"; legacy["last_server_schedule"] = "60|interval||";
            string legacyRoot = Path.Combine(root, "legacy"); Write(legacyRoot, legacy);
            using (var runtime = new AgentControlRuntime(legacyRoot, new AgentControlHooks { DisableTimers = true })) { runtime.Start(false); Check(Convert.ToString(Read(legacyRoot)["schedule_owner"]) == "local" && Convert.ToInt32(Read(legacyRoot)["interval_minutes"]) == 19, "Legacy local schedule was lost"); }
            legacy["last_server_schedule"] = "19|interval||"; Write(legacyRoot, legacy);
            using (var runtime = new AgentControlRuntime(legacyRoot, new AgentControlHooks { DisableTimers = true })) { runtime.Start(false); Check(Convert.ToString(Read(legacyRoot)["schedule_owner"]) == "server", "Legacy central schedule was misclassified"); }

            foreach (string failure in new[] { "/api/agents/connection", "/api/agents/enroll", "/api/agents/identity", "/api/agents/settings", "commit" }) {
                string path = Path.Combine(root, "failure-" + Guid.NewGuid().ToString("N")); Write(path, Config(old)); string before = File.ReadAllText(Path.Combine(path, "agent.json")); int revokes = old.Count("/api/agents/unenroll");
                target.FailPath = failure == "commit" ? null : failure;
                var hooks = new AgentControlHooks { DisableTimers = true, BeforeSave = delegate(Dictionary<string, object> value) { if (failure == "commit" && Convert.ToString(value["server_url"]) == target.Address) throw new IOException("fixture commit failure"); } };
                using (var runtime = new AgentControlRuntime(path, hooks)) { runtime.Start(false); var result = runtime.Handle(Change(target), true); Check(!Ok(result), "Fault did not abort server change: " + failure); Check(File.ReadAllText(Path.Combine(path, "agent.json")) == before && old.Count("/api/agents/unenroll") == revokes, "Precommit failure damaged the previous enrollment: " + failure); }
            }
            target.FailPath = null;
            string stopRoot = Path.Combine(root, "stopping"); Write(stopRoot, Config(old));
            using (var runtime = new AgentControlRuntime(stopRoot, new AgentControlHooks { DisableTimers = true })) {
                runtime.Start(false); string before = File.ReadAllText(Path.Combine(stopRoot, "agent.json")); int revokes = old.Count("/api/agents/unenroll");
                target.SettingsEntered.Reset(); target.SettingsContinue.Reset();
                try {
                    var change = Task.Run(delegate { return runtime.Handle(Change(target), true); });
                    Check(target.SettingsEntered.WaitOne(5000), "Switch did not reach the precommit request"); runtime.Dispose(); target.SettingsContinue.Set();
                    Check(change.Wait(10000) && !Ok(change.Result), "Stopped service committed a pending enrollment");
                    Check(File.ReadAllText(Path.Combine(stopRoot, "agent.json")) == before && old.Count("/api/agents/unenroll") == revokes, "Service stop damaged the old enrollment");
                } finally { target.SettingsContinue.Set(); }
            }
            string switchRoot = Path.Combine(root, "switch"); var pinned = Config(old); pinned["certificate_sha256"] = LanLensControlFixtureServer.Hash(certificate.RawData); Write(switchRoot, pinned);
            using (var runtime = new AgentControlRuntime(switchRoot, new AgentControlHooks { DisableTimers = true })) {
                runtime.Start(false); var strict = Change(target); strict.Remove("trustUntrustedCertificate");
                Check(!Ok(runtime.Handle(strict, true)), "A new server inherited the old untrusted-certificate exception");
                target.Redirect = old.Address + "/redirect-target"; var probe = Request("test_server"); probe["serverUrl"] = target.Address; probe["trustUntrustedCertificate"] = true;
                Check(!Ok(runtime.Handle(probe, true)) && old.Count("/redirect-target") == 0, "HTTPS probe followed a redirect"); target.Redirect = null;
                bool committedBeforeRevoke = false; old.BeforeUnenroll = delegate { committedBeforeRevoke = Convert.ToString(Read(switchRoot)["server_url"]) == target.Address; };
                Dictionary<string, object> changed; string pipeName = "LanLensAgent.Switch." + Guid.NewGuid().ToString("N");
                using (var pipe = new AgentControlPipe(pipeName, runtime)) { pipe.Start(); changed = Pipe(pipeName, Change(target)); }
                Check(Ok(changed) && committedBeforeRevoke, "Elevated pipe change failed or old enrollment was revoked before the durable new config"); old.BeforeUnenroll = null;
                var installed = Read(switchRoot); Check(!installed.ContainsKey("certificate_sha256") && Convert.ToInt64(installed["sequence"]) == 0, "New enrollment retained pin/sequence from the old host");
                Check(!target.Authorizations.Any(value => value.Contains(old.AgentSecret)), "Old credentials were forwarded to the new server");
            }
            string warningRoot = Path.Combine(root, "warning"); Write(warningRoot, Config(old)); old.FailPath = "/api/agents/unenroll";
            using (var runtime = new AgentControlRuntime(warningRoot, new AgentControlHooks { DisableTimers = true })) { runtime.Start(false); var response = runtime.Handle(Change(target), true); Check(Ok(response) && response.ContainsKey("warning") && Convert.ToString(Read(warningRoot)["server_url"]) == target.Address, "Old revocation failure did not leave a clear committed-success warning"); }
            old.FailPath = null;

            string updateRoot = Path.Combine(root, "updates"); Write(updateRoot, Config(old)); int launches = 0; string staged = null;
            var updateHooks = new AgentControlHooks { DisableTimers = true, LaunchInstaller = delegate(string path, string server, string release, string id) { Check(server == old.Address && release == Convert.ToString(old.Manifest["release_id"]), "Update launch was redirected"); staged = path; Interlocked.Increment(ref launches); } };
            using (var runtime = new AgentControlRuntime(updateRoot, updateHooks)) {
                runtime.Start(false); old.CorruptAsset = "LanLensAgent.cs"; old.RequestUpdate(); runtime.PollSettings();
                WaitFor(delegate { return Convert.ToString(runtime.Status()["updateStatus"]) == "failed"; }, "Corrupt update was not rejected"); Check(launches == 0, "Unverified installer was executed"); int manifests = old.Count("/api/agents/windows/manifest"); runtime.PollSettings(); Thread.Sleep(100); Check(old.Count("/api/agents/windows/manifest") == manifests, "Failed update request repeated indefinitely");
                old.CorruptAsset = null; old.RequestUpdate(); runtime.PollSettings(); WaitFor(delegate { return launches == 1; }, "Explicit retry did not stage a verified release");
                foreach (var file in old.Files) Check(File.ReadAllBytes(Path.Combine(staged, file.Key)).SequenceEqual(file.Value), "Staged asset differs from the verified release");
                Check(Convert.ToString(runtime.Status()["updateStatus"]) == "installing", "Handoff reported premature update success");
                File.WriteAllText(Path.Combine(updateRoot, "release.json"), LanLensControlFixtureServer.Json().Serialize(new { version = old.Manifest["version"], build = old.Manifest["build"], release_id = old.Manifest["release_id"] }));
                runtime.PollSettings(); Check(Convert.ToString(runtime.Status()["updateStatus"]) == "succeeded", "Installed release was not confirmed after restart recovery");
            }
            old.Update = null;
            Console.WriteLine("PASS: staggered reporting, native pipe roles/PID, real TLS/no redirects, schedule ownership/wake/cooldown/single-flight, transactional enrollment failures, redacted logs, manifest tampering/retry/recovery.");
        }
    }
}
