# Native WinForms/IPC tests: run on Windows after compiling LanLensAgentTray.exe.
# No live LanLens server, enrollment credentials, or UAC prompt is used.
param([string]$TrayExecutable = (Join-Path $env:RUNNER_TEMP 'LanLensAgentTray.exe'))
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, System.Web.Extensions
[Reflection.Assembly]::LoadFrom($TrayExecutable) | Out-Null

$source = @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.IO.Pipes;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

public class TrayFixtureClient : IAgentControlClient
{
    public List<Dictionary<string, object>> Requests = new List<Dictionary<string, object>>();
    public Dictionary<string, object> Status = Parse("{\"ok\":true,\"serverUrl\":\"https://lanlens.example.test/base\",\"state\":\"idle\",\"lastSuccessAt\":\"2026-11-30T12:30:00Z\",\"nextDueAt\":\"2026-11-30T13:30:00Z\",\"timezone\":\"UTC\",\"owner\":\"local\",\"schedule\":{\"mode\":\"interval\",\"intervalMinutes\":60,\"days\":[0,1,2,3,4],\"time\":\"09:00\"},\"agentVersion\":\"1.7.0\",\"agentBuild\":\"abcdef0123456789\",\"updateStatus\":\"idle\"}");
    public Dictionary<string, object> Reply = Parse("{\"ok\":true,\"message\":\"Acknowledged by test service\"}");
    public Dictionary<string, object> Logs = Parse("{\"ok\":true,\"logs\":[{\"timestamp\":\"2026-11-30T12:30:00Z\",\"level\":\"INFO\",\"message\":\"Report accepted\"},{\"timestamp\":\"2026-11-30T12:20:00Z\",\"level\":\"ERROR\",\"message\":\"Server unreachable\"}]}");
    public bool FailTransport;
    public TaskCompletionSource<Dictionary<string, object>> Pending;
    public static Dictionary<string, object> Parse(string json) { return new JavaScriptSerializer().Deserialize<Dictionary<string, object>>(json); }
    public Task<Dictionary<string, object>> RequestAsync(Dictionary<string, object> request) {
        var json = new JavaScriptSerializer(); Requests.Add(Parse(json.Serialize(request)));
        if (FailTransport) { var failure = new TaskCompletionSource<Dictionary<string, object>>(); failure.SetException(new IOException("Synthetic offline service")); return failure.Task; }
        string command = Convert.ToString(request["command"]);
        if (command == "status") return Task.FromResult(Status);
        if (command == "logs") return Task.FromResult(Logs);
        if (Pending != null) return Pending.Task;
        if (command == "set_schedule" && (bool)Reply["ok"]) { Status["owner"] = request["owner"]; Status["schedule"] = request["schedule"]; }
        if (command == "sync" && (bool)Reply["ok"]) Status["state"] = "queued";
        return Task.FromResult(Reply);
    }
    public int Count(string command) { return Requests.FindAll(row => Convert.ToString(row["command"]) == command).Count; }
    public Dictionary<string, object> Last(string command) { return Requests.FindLast(row => Convert.ToString(row["command"]) == command); }
}

public static class TrayNativeTest
{
    public static void Await(Task task) {
        var deadline = DateTime.UtcNow.AddSeconds(12);
        while (!task.IsCompleted && DateTime.UtcNow < deadline) { Application.DoEvents(); Thread.Sleep(10); }
        if (!task.IsCompleted) throw new Exception("Tray action did not finish");
        task.GetAwaiter().GetResult(); Application.DoEvents();
    }
    public static Control Find(Control parent, string name) {
        var controls = parent.Controls.Find(name, true);
        if (controls.Length != 1) throw new Exception("Expected one control: " + name);
        return controls[0];
    }
    public static string ServerLayoutDetails(Form form) {
        var viewport = (Panel)Find(form, "ServerViewport");
        var content = Find(form, "ServerContent");
        var actions = Find(form, "ServerActions");
        var children = new List<string>();
        foreach (Control child in content.Controls) children.Add(child.Name + "=" + child.Bounds);
        foreach (Control child in actions.Controls) children.Add(child.Name + "=" + child.Bounds);
        return " Form.Size=" + form.Size + "; viewport.ClientSize=" + viewport.ClientSize
            + "; viewport.DisplayRectangle=" + viewport.DisplayRectangle + "; Content.Bounds=" + content.Bounds
            + "; AutoScrollPosition=" + viewport.AutoScrollPosition + "; horizontal=" + viewport.HorizontalScroll.Visible
            + "; vertical=" + viewport.VerticalScroll.Visible + "; controls: " + String.Join("; ", children);
    }
    public static void AssertServerLayout(Form form) {
        // Observe the application's settled event loop. The assertion must not
        // repair a layout that the real dialog fails to finish by itself.
        Application.DoEvents();
        var viewport = (Panel)Find(form, "ServerViewport");
        if (viewport.HorizontalScroll.Visible || viewport.AutoScrollPosition.X != 0)
            throw new Exception("Server dialog requires horizontal scrolling." + ServerLayoutDetails(form));
        foreach (string name in new[] { "ChangeHeading", "ChangeHint", "NewServerCaption", "NewServer", "TokenCaption", "EnrollmentToken", "TrustUntrustedCertificate", "TestNewServer", "ApplyServer", "CancelServer", "ServerResult" }) {
            Control control = Find(form, name);
            Rectangle bounds = viewport.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
            if (bounds.Left < viewport.Padding.Left - 1 || bounds.Right > viewport.ClientSize.Width - viewport.Padding.Right + 1)
                throw new Exception("Server dialog clips the sides of " + name + "." + ServerLayoutDetails(form));
            if (control.Bottom > control.Parent.ClientSize.Height + 1)
                throw new Exception("Server dialog clips a wrapped control: " + name + "." + ServerLayoutDetails(form));
            var label = control as Label;
            if (label != null && label.GetPreferredSize(new Size(label.Width, 0)).Height > label.Height + 1)
                throw new Exception("Server dialog clips wrapped text: " + name + "." + ServerLayoutDetails(form));
        }
        var hint = Find(form, "ChangeHint");
        if (hint.Height <= hint.Font.Height) throw new Exception("Server explanation did not wrap to the available width." + ServerLayoutDetails(form));
        foreach (string name in new[] { "NewServer", "EnrollmentToken", "TrustUntrustedCertificate", "TestNewServer", "ApplyServer", "CancelServer" }) {
            Control control = Find(form, name);
            viewport.ScrollControlIntoView(control); Application.DoEvents();
            Rectangle bounds = viewport.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
            if (viewport.HorizontalScroll.Visible || viewport.AutoScrollPosition.X != 0 || bounds.Left < 0 || bounds.Right > viewport.ClientSize.Width)
                throw new Exception("Focusing " + name + " shifts the dialog horizontally." + ServerLayoutDetails(form));
            if (bounds.Top < 0 || bounds.Bottom > viewport.ClientSize.Height)
                throw new Exception("Server action cannot be scrolled fully into view: " + name + "." + ServerLayoutDetails(form));
        }
        viewport.AutoScrollPosition = Point.Empty; Application.DoEvents();
    }
    public static int ImpostorReceivedBytes() {
        string name = "LanLensAgent.Tray.Test." + Guid.NewGuid().ToString("N");
        using (var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous)) {
            var read = Task.Factory.StartNew(delegate { server.WaitForConnection(); return server.ReadByte(); });
            try {
                var client = new NamedPipeAgentClient(name);
                Await(client.RequestAsync(ParseTokenRequest()));
                throw new Exception("An impostor service was accepted");
            } catch (UnauthorizedAccessException) { }
              catch (IOException) { }
            if (!read.Wait(5000)) throw new Exception("Impostor pipe was not disconnected");
            return read.Result;
        }
    }
    private static Dictionary<string, object> ParseTokenRequest() { return TrayFixtureClient.Parse("{\"command\":\"change_server\",\"serverUrl\":\"https://example.test\",\"token\":\"synthetic-secret-never-send\"}"); }
}
'@
# Windows PowerShell 5's Add-Type can treat an absolute .exe reference as an
# assembly display name and reject it before compiling. The Framework compiler
# accepts a managed executable through /reference; load only the resulting test
# library here. The production tray assembly remains the same compiled artifact.
$fixtureDirectory = Join-Path $env:RUNNER_TEMP ('lanlens-tray-fixture-' + [Guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($fixtureDirectory) | Out-Null
$fixtureSource = Join-Path $fixtureDirectory 'TrayNativeFixture.cs'
$fixtureAssembly = Join-Path $fixtureDirectory 'TrayNativeFixture.dll'
[IO.File]::WriteAllText($fixtureSource, $source, (New-Object Text.UTF8Encoding -ArgumentList $false))
$compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
if (-not (Test-Path -LiteralPath $compiler)) { $compiler = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\csc.exe' }
if (-not (Test-Path -LiteralPath $compiler)) { throw 'The .NET Framework C# compiler is required for native tray tests.' }
& $compiler /nologo /target:library "/out:$fixtureAssembly" "/reference:$TrayExecutable" /reference:System.dll /reference:System.Core.dll /reference:System.Windows.Forms.dll /reference:System.Drawing.dll /reference:System.Web.Extensions.dll $fixtureSource
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $fixtureAssembly)) { throw 'The native tray test fixture could not be compiled.' }
[Reflection.Assembly]::LoadFrom($fixtureAssembly) | Out-Null

function Assert-Tray([bool]$Condition, [string]$Message) { if (-not $Condition) { throw $Message } }
function Control($Form, [string]$Name) { [TrayNativeTest]::Find($Form, $Name) }
function Pump { [Windows.Forms.Application]::DoEvents() }
function Screenshot($Form, [string]$Name) {
    $folder = Join-Path $env:RUNNER_TEMP 'lanlens-tray-preview'
    [IO.Directory]::CreateDirectory($folder) | Out-Null
    $bitmap = New-Object Drawing.Bitmap($Form.Width, $Form.Height)
    try { $Form.DrawToBitmap($bitmap, (New-Object Drawing.Rectangle(0, 0, $Form.Width, $Form.Height))); $bitmap.Save((Join-Path $folder $Name), [Drawing.Imaging.ImageFormat]::Png) }
    finally { $bitmap.Dispose() }
}

$client = New-Object TrayFixtureClient
$form = New-Object AgentWindow($client, $false, $false)
try {
    $form.Show(); Pump
    [TrayNativeTest]::Await($form.RefreshStatusAsync())
    Assert-Tray ((Control $form 'AgentTabs').TabPages.Count -eq 3) 'Status/settings/logs tabs are missing.'
    Assert-Tray ((Control $form 'AgentState').Text -eq ('Service running ' + [char]0x2013 + ' ready')) 'Status was not loaded from the service.'
    Assert-Tray ((Control $form 'AgentState').AccessibilityObject.Name -eq ('Service running ' + [char]0x2013 + ' ready')) 'Screen readers receive stale status text.'
    Assert-Tray ((Control $form 'CurrentServer').ReadOnly) 'Normal settings must not edit service identity directly.'
    Assert-Tray ((Control $form 'CurrentServer').Text -eq 'https://lanlens.example.test/base') 'Current server was not populated.'
    Assert-Tray ((Control $form 'IntervalMinutes').Minimum -eq 5 -and (Control $form 'IntervalMinutes').Maximum -eq 1440) 'Interval bounds differ from the service.'
    Assert-Tray ((Control $form 'LastSuccess').Text -ne 'No record yet' -and (Control $form 'NextDue').Text -ne 'No record yet') 'Service timestamps were not rendered.'
    Assert-Tray ((Control $form 'AgentVersion').Text.Contains('1.7.0') -and (Control $form 'AgentVersion').Text.Contains('abcdef0123456789')) 'Installed version/build not displayed in full.'
    Screenshot $form 'status-en.png'

    $client.Status['state'] = 'updating'; $client.Status['updateStatus'] = 'installing'
    $form.ApplyStatus($client.Status)
    Assert-Tray ((Control $form 'UpdateStatus').Text -eq 'Installing update; service is restarting') 'Update handoff/restart is not explained.'
    Assert-Tray (-not (Control $form 'SyncNow').Enabled -and -not (Control $form 'SaveSchedule').Enabled -and -not (Control $form 'ChangeServer').Enabled) 'Update must block competing actions.'
    $client.Status['state'] = 'idle'; $client.Status['updateStatus'] = 'failed'; $client.Status['updateMessage'] = 'Package verification failed'
    $form.ApplyStatus($client.Status)
    Assert-Tray ((Control $form 'UpdateStatus').Text.Contains('Update failed') -and (Control $form 'UpdateStatus').Text.Contains('Package verification failed')) 'Update failure details were hidden.'
    $client.Status['updateStatus'] = 'idle'; $client.Status['updateMessage'] = ''; $form.ApplyStatus($client.Status)
    $client.Status['warning'] = 'Previous registration still needs revocation'
    $form.ApplyStatus($client.Status)
    Assert-Tray ((Control $form 'LastError').Text -eq 'Previous registration still needs revocation') 'Persistent server-change cleanup warning was hidden.'
    $client.Status['warning'] = ''

    $form.OpenTab(1); Pump
    (Control $form 'ScheduleOwner').SelectedIndex = 1; Pump
    Assert-Tray (-not (Control $form 'ScheduleMode').Enabled -and -not (Control $form 'IntervalMinutes').Enabled) 'Server ownership leaves local controls editable.'
    (Control $form 'SaveSchedule').PerformClick(); Pump
    Assert-Tray ($client.Last('set_schedule')['owner'] -eq 'server') 'Central ownership was not sent to the service.'
    (Control $form 'ScheduleOwner').SelectedIndex = 0
    (Control $form 'ScheduleMode').SelectedIndex = 1
    foreach ($day in 0..6) { (Control $form "Day$day").Checked = $false }
    $before = $client.Count('set_schedule')
    (Control $form 'SaveSchedule').PerformClick(); Pump
    Assert-Tray ($client.Count('set_schedule') -eq $before) 'Invalid weekly schedule reached the service.'
    Assert-Tray ((Control $form 'SettingsResult').Text -eq 'Select at least one weekday.') 'Missing weekdays did not produce an actionable error.'
    foreach ($day in @(0,2,4)) { (Control $form "Day$day").Checked = $true }
    (Control $form 'ScheduleTime').Value = [DateTime]::Today.AddHours(13).AddMinutes(37)
    (Control $form 'IntervalMinutes').Value = 17
    (Control $form 'SaveSchedule').PerformClick(); Pump
    $schedule = $client.Last('set_schedule')['schedule']
    Assert-Tray ($schedule['mode'] -eq 'weekly' -and $schedule['time'] -eq '13:37' -and ($schedule['days'] -join ',') -eq '0,2,4') 'Weekly controls mapped incorrectly.'
    Assert-Tray ($schedule['intervalMinutes'] -eq 17) 'The interval was lost when changing modes.'
    Assert-Tray ((Control $form 'SettingsResult').Text -eq 'Schedule acknowledged by the service.') 'Save was not acknowledged.'
    Screenshot $form 'settings-weekly-en.png'

    # Polling updates live status without destroying a user's unsaved draft.
    (Control $form 'IntervalMinutes').Value = 23
    $client.Status['schedule'] = [TrayFixtureClient]::Parse('{"mode":"interval","intervalMinutes":60,"days":[],"time":"09:00"}')
    $form.ApplyStatus($client.Status)
    Assert-Tray ((Control $form 'IntervalMinutes').Value -eq 23) 'Status polling overwrote an unsaved draft.'

    (Control $form 'TestServer').PerformClick(); Pump
    $connectionTest = $client.Last('test_server')
    Assert-Tray ($connectionTest['serverUrl'] -eq 'https://lanlens.example.test/base' -and -not $connectionTest.ContainsKey('token')) 'Connection test did not use real service IPC or included a token.'
    Assert-Tray (-not $connectionTest.ContainsKey('trustUntrustedCertificate')) 'Current-server test should let the service apply its own current TLS policy.'

    $form.OpenTab(0); (Control $form 'SyncNow').PerformClick(); Pump
    Assert-Tray ($client.Count('sync') -eq 1) 'Manual sync did not reach the service.'
    Assert-Tray ((Control $form 'AgentState').Text -eq 'Synchronization queued' -and -not (Control $form 'SyncNow').Enabled) 'Queued sync was shown as completed or allowed duplicate clicks.'
    $client.Status['state'] = 'idle'; $form.ApplyStatus($client.Status)
    $client.Reply = [TrayFixtureClient]::Parse('{"ok":false,"message":"Enrollment was revoked"}')
    (Control $form 'SyncNow').PerformClick(); Pump
    Assert-Tray ((Control $form 'ActionResult').Text -eq 'Enrollment was revoked') 'Actual service failure was concealed.'
    $client.FailTransport = $true
    [TrayNativeTest]::Await($form.RefreshStatusAsync())
    Assert-Tray ((Control $form 'AgentState').Text -eq 'Service unavailable' -and -not (Control $form 'SyncNow').Enabled -and -not (Control $form 'ChangeServer').Enabled) 'Unavailable service still appears ready or permits an unusable administrator prompt.'
    $client.FailTransport = $false; $client.Reply = [TrayFixtureClient]::Parse('{"ok":true,"message":"Accepted"}'); $form.ApplyStatus($client.Status)
    $form.ApplyServerChangeResult(4)
    Assert-Tray ((Control $form 'ActionResult').Text.Contains('already open') -and -not (Control $form 'ActionResult').Text.Contains('completed')) 'An existing configuration window was reported as a successful server change.'
    $form.ApplyServerChangeResult(3)
    Assert-Tray ((Control $form 'ActionResult').Text.Contains('confirmation was lost')) 'A lost elevated-dialog acknowledgement was reported as cancellation or success.'
    $form.ApplyServerChangeResult(2)
    Assert-Tray ((Control $form 'ActionResult').Text.Contains('cancelled')) 'Cancellation from the elevated dialog was concealed.'

    $form.OpenTab(2); Pump
    Assert-Tray ((Control $form 'LogEntries').Rows.Count -eq 2) 'Log entries were not loaded through IPC.'
    (Control $form 'LogLevel').SelectedIndex = 3; Pump
    Assert-Tray ((Control $form 'LogEntries').Rows.Count -eq 1 -and $form.VisibleLogText().Contains('Server unreachable') -and -not $form.VisibleLogText().Contains('Report accepted')) 'Log filtering/copy content is incorrect.'
    Screenshot $form 'logs-en.png'
    $form.Close(); Pump
    Assert-Tray (-not $form.IsDisposed -and -not $form.Visible) 'Closing the window must minimize to the tray.'
} finally { $form.AllowClose = $true; $form.Dispose() }

$german = New-Object AgentWindow((New-Object TrayFixtureClient), $true, $false)
try {
    $german.Show(); [TrayNativeTest]::Await($german.RefreshStatusAsync()); $german.OpenTab(1); Pump
    Assert-Tray ((Control $german 'AgentTabs').TabPages[1].Text -eq 'Einstellungen') 'German interface fallback failed.'
    Assert-Tray ((Control $german 'Day0').Text -eq 'Mo' -and (Control $german 'Day6').Text -eq 'So') 'German weekday controls are incorrect.'
    Screenshot $german 'settings-de.png'
} finally { $german.Dispose() }

$serverClient = New-Object TrayFixtureClient
$dialog = New-Object AgentServerForm($serverClient, $false)
try {
    $dialog.Show(); Pump
    (Control $dialog 'NewServer').Text = 'http://insecure.example.test'
    (Control $dialog 'ApplyServer').PerformClick(); Pump
    Assert-Tray ($serverClient.Count('change_server') -eq 0) 'Invalid HTTP URL reached enrollment.'
    (Control $dialog 'NewServer').Text = 'https://new.example.test/lanlens'
    (Control $dialog 'ApplyServer').PerformClick(); Pump
    Assert-Tray ($serverClient.Count('change_server') -eq 0 -and (Control $dialog 'ServerResult').Text.Contains('token')) 'Missing enrollment token was not validated.'
    (Control $dialog 'EnrollmentToken').Text = 'too-short'
    (Control $dialog 'ApplyServer').PerformClick(); Pump
    Assert-Tray ($serverClient.Count('change_server') -eq 0 -and (Control $dialog 'EnrollmentToken').Text -eq 'too-short') 'An invalid token reached the service or was discarded before the user could correct it.'
    (Control $dialog 'EnrollmentToken').Clear()
    Assert-Tray ((Control $dialog 'EnrollmentToken').UseSystemPasswordChar -and -not (Control $dialog 'TrustUntrustedCertificate').Checked) 'Token visibility or TLS default is unsafe.'
    Screenshot $dialog 'server-switch-en.png'
    [TrayNativeTest]::AssertServerLayout($dialog)
    $normalDialogSize = $dialog.Size
    $dialog.Size = $dialog.MinimumSize; Pump
    Screenshot $dialog 'server-switch-en-minimum.png'
    [TrayNativeTest]::AssertServerLayout($dialog)
    $dialog.Size = $normalDialogSize; Pump
    (Control $dialog 'TestNewServer').PerformClick(); Pump
    Assert-Tray ($serverClient.Last('test_server')['trustUntrustedCertificate'] -eq $false) 'New-server test inherited an insecure TLS policy.'
    $serverClient.Reply = [TrayFixtureClient]::Parse('{"ok":false,"message":"New server rejected enrollment; existing configuration retained"}')
    (Control $dialog 'EnrollmentToken').Text = 'synthetic-new-enrollment-token'
    (Control $dialog 'ApplyServer').PerformClick(); Pump
    Assert-Tray (-not $dialog.Succeeded -and (Control $dialog 'EnrollmentToken').Text -eq '') 'Failed enrollment retained the entered token or appeared successful.'
    Assert-Tray ((Control $dialog 'ServerResult').Text.Contains('existing configuration retained')) 'Transactional failure result is missing.'
    $serverClient.Pending = New-Object 'System.Threading.Tasks.TaskCompletionSource[System.Collections.Generic.Dictionary[string,object]]'
    (Control $dialog 'EnrollmentToken').Text = 'synthetic-new-enrollment-token'
    (Control $dialog 'ApplyServer').PerformClick(); Pump
    Assert-Tray (-not (Control $dialog 'ApplyServer').Enabled -and -not (Control $dialog 'CancelServer').Enabled) 'In-flight server change permits conflicting actions.'
    $dialog.Close(); Pump
    Assert-Tray (-not $dialog.IsDisposed) 'Closing interrupted a transactional server change.'
    $serverClient.Pending.SetResult([TrayFixtureClient]::Parse('{"ok":true,"message":"Enrollment and identity verified; configuration saved"}')); Pump
    Assert-Tray ($dialog.Succeeded -and (Control $dialog 'ApplyServer').Text -eq '&Close') 'Successful server change did not reach its final state.'
    Assert-Tray ((Control $dialog 'EnrollmentToken').Text -eq '' -and -not (Control $dialog 'EnrollmentToken').Enabled) 'Successful server change left an editable token.'
} finally { $dialog.Dispose() }

$germanDialog = New-Object AgentServerForm((New-Object TrayFixtureClient), $true)
try {
    $germanDialog.Show(); Pump
    Screenshot $germanDialog 'server-switch-de.png'
    [TrayNativeTest]::AssertServerLayout($germanDialog)
    $germanDialog.Size = $germanDialog.MinimumSize; Pump
    (Control $germanDialog 'ApplyServer').PerformClick(); Pump
    Screenshot $germanDialog 'server-switch-de-minimum.png'
    [TrayNativeTest]::AssertServerLayout($germanDialog)
} finally { $germanDialog.Dispose() }

$lostClient = New-Object TrayFixtureClient
$lost = New-Object AgentServerForm($lostClient, $false)
try {
    $lost.Show(); Pump
    (Control $lost 'NewServer').Text = 'https://new.example.test'
    (Control $lost 'EnrollmentToken').Text = 'synthetic-enrollment-token'
    $lostClient.FailTransport = $true
    (Control $lost 'ApplyServer').PerformClick(); Pump
    Assert-Tray ($lost.OutcomeUnknown -and -not $lost.Succeeded -and -not (Control $lost 'ApplyServer').Enabled) 'A lost enrollment acknowledgement permits blind retries or appears successful.'
    Assert-Tray ((Control $lost 'ServerResult').Text.Contains('unconfirmed')) 'Uncertain server-change outcome is not explained.'
} finally { $lost.Dispose() }

$start = [LanLensAgentTray]::ServerConfigurationStartInfo()
Assert-Tray ($start.Verb -eq 'runas' -and $start.UseShellExecute -and $start.Arguments -eq '--configure-server') 'Server configuration is not elevated or leaks parameters into the command line.'
Assert-Tray ($start.FileName -eq $TrayExecutable) 'Server configuration launches a different executable.'
Assert-Tray ([TrayNativeTest]::ImpostorReceivedBytes() -eq -1) 'An impostor named pipe received the enrollment token.'
Write-Host 'PASS: native tray controls, ownership/schedules, async result/error handling, update status, log filtering, transactional enrollment UI, close-to-tray and service-pipe authentication.'
