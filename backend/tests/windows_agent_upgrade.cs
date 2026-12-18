// Compiled twice: against the released agent, which has to accept the new
// package, and against the new agent, which takes over its installation.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

public static class LanLensUpgradeFixture
{
    private static readonly string[] Names = { "install.ps1", "uninstall.ps1", "LanLensAgent.cs", "LanLensAgentTray.cs", "LanLensAgent.ico" };
    private const string Request = "0123456789abcdef0123456789abcdef";
    private static JavaScriptSerializer Json() { return new JavaScriptSerializer { MaxJsonLength = 1000000 }; }
    private static void Check(bool value, string message) { if (!value) throw new InvalidOperationException(message); }
    private static string Hash(byte[] bytes) { using (var sha = SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-", "").ToLowerInvariant(); }
    private static Dictionary<string, object> Read(string directory, string name) { return Json().Deserialize<Dictionary<string, object>>(File.ReadAllText(Path.Combine(directory, name))); }
    private static Dictionary<string, object> Manifest(string assets)
    {
        var files = Names.Select(name => { var bytes = File.ReadAllBytes(Path.Combine(assets, name)); return new Dictionary<string, object> { { "name", name }, { "path", "/api/agents/windows/" + name }, { "size", bytes.Length }, { "sha256", Hash(bytes) } }; }).ToList();
        return new Dictionary<string, object> { { "protocol", 1 }, { "platform", "windows" }, { "version", "1.8.0" }, { "build", "upgrade-fixture" }, { "files", files }, { "release_id", Hash(Encoding.UTF8.GetBytes(Json().Serialize(files))) } };
    }
    private static AgentControlHooks Hooks(string assets, Dictionary<string, object> manifest, List<string> statuses, Action<string> launched)
    {
        return new AgentControlHooks {
            DisableTimers = true,
            Download = delegate(string path, Dictionary<string, object> configuration) { return File.ReadAllBytes(Path.Combine(assets, Path.GetFileName(path))); },
            LaunchInstaller = delegate(string path, string server, string release, string request) { Check(release == (string)manifest["release_id"] && request == Request, "Installer arguments are wrong"); launched(path); },
            Request = delegate(string method, string path, Dictionary<string, object> configuration, Dictionary<string, object> payload) {
                if (path == "/api/agents/windows/manifest") return manifest;
                if (path == "/api/agents/update-status") { lock (statuses) statuses.Add(Convert.ToString(payload["status"])); return new Dictionary<string, object> { { "status", "recorded" } }; }
                // The complete answer of a 1.8.0 server, including the new "reporting" part.
                if (path == "/api/agents/settings") return new Dictionary<string, object> { { "report_interval_minutes", 60 }, { "schedule_mode", "weekly" }, { "schedule_days", new object[] { 0, 1, 2, 3, 4, 5, 6 } }, { "schedule_time", "05:00" },
                    { "reporting", new Dictionary<string, object> { { "start_delay_seconds", 30 }, { "max_retry_seconds", 1800 } } },
                    { "update", new Dictionary<string, object> { { "request_id", Request }, { "release_id", manifest["release_id"] }, { "manifest_path", "/api/agents/windows/manifest" }, { "version", "1.8.0" }, { "build", "upgrade-fixture" } } } };
                throw new InvalidOperationException("Unexpected request " + path);
            }
        };
    }
    private static void WaitFor(Func<bool> condition, string message)
    {
        var time = Stopwatch.StartNew(); while (!condition() && time.ElapsedMilliseconds < 20000) Thread.Sleep(20); Check(condition(), message);
    }
    public static void Stage(string directory, string assets)
    {
        Check(AgentControlRuntime.FallbackVersion == "1.7.0", "The released agent was not loaded");
        Directory.CreateDirectory(directory);
        File.WriteAllText(Path.Combine(directory, "agent.json"), Json().Serialize(new Dictionary<string, object> { { "server_url", "https://lanlens.example.test" }, { "agent_id", "kept-agent" }, { "agent_secret", "kept-secret" }, { "primary_mac", "02:00:00:00:00:01" }, { "sequence", 41 }, { "interval_minutes", 60 }, { "schedule_owner", "server" }, { "schedule_mode", "weekly" }, { "schedule_days", "0,1,2,3,4,5,6" }, { "schedule_time", "05:00" } }));
        var manifest = Manifest(assets); var statuses = new List<string>(); string staged = null;
        using (var runtime = new AgentControlRuntime(directory, Hooks(assets, manifest, statuses, delegate(string path) { staged = path; }))) {
            runtime.Start(false); runtime.PollSettings();
            WaitFor(delegate { return staged != null; }, "The released agent did not accept the new package");
        }
        foreach (string name in Names) Check(File.ReadAllBytes(Path.Combine(staged, name)).SequenceEqual(File.ReadAllBytes(Path.Combine(assets, name))), "Staged file differs: " + name);
        lock (statuses) Check(statuses.SequenceEqual(new[] { "downloading", "installing" }), "Reported update steps are wrong: " + String.Join(",", statuses));
        // What the installer records once the new service is running.
        File.WriteAllText(Path.Combine(directory, "release.json"), Json().Serialize(new Dictionary<string, object> { { "version", "1.8.0" }, { "build", "upgrade-fixture" }, { "release_id", manifest["release_id"] } }));
    }
    public static void Confirm(string directory, string assets)
    {
        Check(AgentControlRuntime.FallbackVersion != "1.7.0", "The new agent was not loaded");
        var statuses = new List<string>();
        using (var runtime = new AgentControlRuntime(directory, Hooks(assets, Manifest(assets), statuses, delegate { throw new InvalidOperationException("The finished update was started again"); }))) {
            runtime.Start(true); runtime.PollSettings();
            WaitFor(delegate { lock (statuses) return statuses.Contains("succeeded"); }, "The new agent did not confirm the update");
            var status = runtime.Status();
            Check(Convert.ToString(status["agentVersion"]) == "1.8.0" && Convert.ToString(status["updateStatus"]) == "succeeded", "The installed version is not shown");
        }
        var config = Read(directory, "agent.json");
        Check((string)config["agent_id"] == "kept-agent" && (string)config["agent_secret"] == "kept-secret" && Convert.ToInt64(config["sequence"]) == 41, "Registration or sequence was lost");
        Check((string)config["schedule_time"] == "05:00" && (string)config["schedule_days"] == "0,1,2,3,4,5,6", "The schedule was lost");
        Check(config.ContainsKey("reporting"), "The new agent did not store the reporting limits");
    }
}
