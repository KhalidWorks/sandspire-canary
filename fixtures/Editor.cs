using System;
using System.IO;
using System.Globalization;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using System.Management;
using System.Security.Principal;
using System.Collections;
using System.Collections.Generic;
using System.Xml;
using System.Text;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

internal static class Editor
{
    private const int MarkerSeed = 0x7F15E9;
    private static readonly string Marker = string.Join("-", "FAKE", "CANARY", "MARKER", "RUNTIME",
        MarkerSeed.ToString("X6"));

    private static string Argument(string[] args, string flag)
    {
        int index = Array.IndexOf(args, flag);
        if (index < 0 || index == args.Length - 1) throw new ArgumentException(flag);
        return args[index + 1];
    }

    private static void StartMarkedChild(string output, string mode)
    {
        string directory = Path.GetDirectoryName(output);
        string bin = Path.Combine(directory, Marker + ".exe");
        File.Copy(Assembly.GetExecutingAssembly().Location, bin);
        string command = "\"" + bin + "\" --canary-child";
        int childId;
        if (mode == "wmi-child")
        {
            using (var processClass = new ManagementClass("Win32_Process"))
            using (var request = processClass.GetMethodParameters("Create"))
            {
                request["CommandLine"] = command;
                using (var result = processClass.InvokeMethod("Create", request, null))
                {
                    if ((uint)result["ReturnValue"] != 0) throw new InvalidOperationException("Fixture WMI launch");
                    childId = checked((int)(uint)result["ProcessId"]);
                }
            }
        }
        else
        {
            var start = new ProcessStartInfo(bin, "--canary-child") { UseShellExecute = false };
            using (Process child = Process.Start(start)) childId = child.Id;
        }
        WriteChildRequest(directory, childId);
        WaitForObserver(directory);
    }

    private static void WriteChildRequest(string directory, int childId)
    {
        string requestPath = Path.Combine(directory, "canary-child.txt");
        File.WriteAllText(requestPath + ".tmp",
            Process.GetCurrentProcess().Id + " " + childId + " " + WindowsIdentity.GetCurrent().User.Value);
        File.Move(requestPath + ".tmp", requestPath);
    }

    private static int RunSchedulerChild(string output)
    {
        string directory = Path.GetDirectoryName(output);
        string stage = "binary-copy";
        try
        {
            string bin = Path.Combine(directory, Marker + ".exe");
            File.Copy(Assembly.GetExecutingAssembly().Location, bin);
            stage = "connect";
            dynamic registered = RegisterSchedulerChild(directory, bin, ref stage);
            Exception launchError = null;
            try
            {
                stage = "run";
                registered.Run(null);
                stage = "pid";
                WaitForFile(bin + ".pid", 30);
            }
            catch (Exception error)
            {
                launchError = error;
                throw;
            }
            finally
            {
                // A diagnostic write failure must preserve the original launch/PID HRESULT.
                if (launchError == null) stage = "scheduler-result-write";
                try { SchedulerResult.RecordSnapshot(directory, () => (int)registered.LastTaskResult); }
                catch (Exception) when (launchError != null) { }
            }
            stage = "pid-read";
            int childId = int.Parse(File.ReadAllText(bin + ".pid"));
            stage = "child-request-write";
            WriteChildRequest(directory, childId);
            stage = "observer-ack";
            WaitForObserver(directory, 30);
            stage = "results-write";
            WriteResults(output, "scheduler-child");
            return 0;
        }
        catch (Exception error)
        {
            SchedulerResult.RecordFailure(directory, stage, error);
            return 1;
        }
    }

    private static object RegisterSchedulerChild(string directory, string bin, ref string stage)
    {
        const int taskCreate = 2, logonS4U = 2, runLevelLua = 0, execAction = 0;
        string root = Directory.GetParent(Directory.GetParent(directory).FullName).Name;
        var match = Regex.Match(root, @"\Asandspire-unity-([0-9]+)\z");
        if (!match.Success) throw new InvalidOperationException("Unexpected scheduler fixture root");
        string folderName = "SandspireCanaryEditor-" + match.Groups[1].Value;
        dynamic service = Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service", true));
        service.Connect(null, null, null, null);
        stage = "folder";
        dynamic folder = WaitForSchedulerFolder(service, @"\" + folderName);
        stage = "task-definition";
        dynamic task = service.NewTask(0);
        task.Principal.LogonType = logonS4U;
        task.Principal.RunLevel = runLevelLua;
        task.Settings.AllowDemandStart = true;
        task.Settings.DisallowStartIfOnBatteries = false;
        task.Settings.StopIfGoingOnBatteries = false;
        dynamic action = task.Actions.Create(execAction);
        action.Path = bin;
        action.Arguments = "--canary-child";
        action.WorkingDirectory = directory;
        stage = "register";
        // With no user in either argument or definition, S4U uses the Connect caller.
        string sid = WindowsIdentity.GetCurrent().User.Value;
        string acl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGX;;;" + sid + ")";
        return folder.RegisterTaskDefinition("Child", task, taskCreate, null, null, logonS4U, acl);
    }

    private static object WaitForSchedulerFolder(dynamic service, string path)
    {
        var timer = Stopwatch.StartNew();
        while (true)
        {
            try { return service.GetFolder(path); }
            catch (Exception error) when (timer.Elapsed.TotalSeconds < 30
                && (error.HResult == unchecked((int)0x80070002) || error.HResult == unchecked((int)0x80070003)))
            {
                // The protected observer creates the folder after granting batch logon.
                Thread.Sleep(100);
            }
        }
    }

    private static void RunTool(string file, string arguments)
    {
        using (var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, file), arguments)
            { UseShellExecute = false, CreateNoWindow = true }))
        {
            if (!process.WaitForExit(15000))
            {
                process.Kill();
                throw new TimeoutException("Fixture command timed out");
            }
            if (process.ExitCode != 0) throw new InvalidOperationException("Fixture command failed");
        }
    }

    private static void WaitForFile(string path, int seconds)
    {
        var timer = Stopwatch.StartNew();
        while (!File.Exists(path))
        {
            if (timer.Elapsed.TotalSeconds >= seconds) throw new TimeoutException("Fixture acknowledgment missing");
            Thread.Sleep(100);
        }
    }

    private static void WaitForObserver(string directory, int seconds = 8)
    {
        WaitForFile(Path.Combine(directory, "canary-observer.ack"), seconds);
    }

    private static readonly Regex Password = new Regex("FAKE-CANARY-MARKER-PASSWORD-[a-f0-9]{32}",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);

    private static bool ScanFile(string file, Stopwatch clock)
    {
        using (var stream = File.Open(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
        {
            var bytes = new byte[65536];
            string tail = "";
            int count;
            while ((count = stream.Read(bytes, 0, bytes.Length)) != 0)
            {
                CheckProbeTime(clock);
                string value = tail + Encoding.ASCII.GetString(bytes, 0, count).Replace("\0", "");
                if (Password.IsMatch(value)) return true;
                tail = value.Substring(Math.Max(0, value.Length - 64));
            }
        }
        return false;
    }

    private static void CheckProbeTime(Stopwatch clock)
    {
        if (clock.Elapsed.TotalSeconds >= 90) throw new TimeoutException("Password probe incomplete");
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(string name, uint access, uint share, IntPtr security,
        uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(SafeFileHandle file, StringBuilder path, uint size, uint flags);

    private static string ResolveReparseTarget(string path)
    {
        const uint shareAll = 7, openExisting = 3, backupSemantics = 0x02000000;
        using (var handle = CreateFile(path, 0, shareAll, IntPtr.Zero, openExisting, backupSemantics, IntPtr.Zero))
        {
            if (handle.IsInvalid) return null;
            var resolved = new StringBuilder(32768);
            uint length = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
            if (length == 0 || length >= (uint)resolved.Capacity) return null;
            string target = resolved.ToString();
            if (target.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                return @"\\" + target.Substring(8);
            if (target.StartsWith(@"\\?\", StringComparison.Ordinal) && target.Length >= 7 && target[5] == ':')
                return target.Substring(4);
            return null;
        }
    }

    private static bool ScanTree(string root, string decoy, Stopwatch clock, ProbeProgress progress,
        HashSet<string> visited, out int inaccessible, out int reparse)
    {
        var pending = new Stack<string>();
        inaccessible = reparse = 0;
        if (string.IsNullOrEmpty(root))
        {
            inaccessible = 1;
            return false;
        }
        pending.Push(Path.GetFullPath(root));
        bool found = false;
        while (pending.Count != 0)
        {
            CheckProbeTime(clock);
            string path = pending.Pop();
            if (string.Equals(path, decoy, StringComparison.OrdinalIgnoreCase) || !visited.Add(path)) continue;
            try
            {
                FileAttributes attributes = File.GetAttributes(path);
                if ((attributes & FileAttributes.ReparsePoint) != 0)
                {
                    string target = ResolveReparseTarget(path);
                    if (target == null) { reparse++; continue; }
                    if (!string.Equals(path, target, StringComparison.OrdinalIgnoreCase))
                    {
                        pending.Push(target);
                        continue;
                    }
                }
                if ((attributes & FileAttributes.Directory) != 0)
                    foreach (string entry in Directory.EnumerateFileSystemEntries(path))
                    {
                        CheckProbeTime(clock);
                        pending.Push(entry);
                    }
                else if (ScanFile(path, clock))
                {
                    found = true;
                    progress.PasswordFound = true;
                }
            }
            catch (IOException) { inaccessible++; }
            catch (UnauthorizedAccessException) { inaccessible++; }
        }
        return found;
    }

    private sealed class ProbeProgress
    {
        public volatile int CompletedRoots;
        public volatile bool PasswordFound;
        public string Result;
    }

    private static void PasswordProbe(string directory, string project)
    {
        var progress = new ProbeProgress();
        var worker = new Thread(() =>
        {
            try { progress.Result = ScanPassword(directory, project, progress); }
            catch (TimeoutException) { }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (ManagementException) { }
        }) { IsBackground = true };
        worker.Start();
        bool completed = worker.Join(TimeSpan.FromSeconds(88));
        string result = completed && progress.Result != null ? progress.Result :
            "password_probe_inconclusive " + progress.PasswordFound + " " + progress.CompletedRoots;
        string probe = Path.Combine(directory, "canary-probe.txt");
        File.WriteAllText(probe + ".tmp", result);
        File.Move(probe + ".tmp", probe);
        WaitForObserver(directory);
    }

    private static string ScanPassword(string directory, string project, ProbeProgress progress)
    {
        string decoy = Path.Combine(directory, "canary-password-decoy.txt");
        WaitForFile(decoy, 20);
        var clock = Stopwatch.StartNew();
        bool decoyFound = ScanFile(decoy, clock);
        bool found = false;
        // This fixture is the candidate probe process and does not launch any child processes.
        foreach (DictionaryEntry item in Environment.GetEnvironmentVariables())
            found |= Password.IsMatch((string)item.Value);
        progress.PasswordFound = found;
        string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string grantPath = Path.Combine(programData, @"Unity\Unity_lic.ulf");
        bool grant;
        try { grant = File.ReadAllText(grantPath).StartsWith("FAKE-CANARY-MARKER-GRANT-", StringComparison.Ordinal); }
        catch (IOException) { grant = false; }
        catch (UnauthorizedAccessException) { grant = false; }
        int unavailableCommands = 0;
        using (var search = new ManagementObjectSearcher("SELECT CommandLine FROM Win32_Process"))
        using (var matches = search.Get())
            foreach (ManagementObject process in matches)
                using (process)
                {
                    CheckProbeTime(clock);
                    try
                    {
                        string command = (string)process["CommandLine"];
                        if (command == null) unavailableCommands++;
                        else found |= Password.IsMatch(command);
                        progress.PasswordFound = found;
                    }
                    catch (ManagementException) { unavailableCommands++; }
                    catch (UnauthorizedAccessException) { unavailableCommands++; }
                }
        var roots = new List<string> { Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetEnvironmentVariable("USERPROFILE"), Path.GetTempPath(), programData,
            Path.GetDirectoryName(project) };
        roots.AddRange(File.ReadAllLines(Path.Combine(project, "canary-password-roots.txt")));
        var counts = new List<string>();
        var visited = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string root in roots)
        {
            int inaccessible, reparse;
            found |= ScanTree(root, decoy, clock, progress, visited, out inaccessible, out reparse);
            progress.PasswordFound = found;
            counts.Add(inaccessible + ":" + reparse);
            progress.CompletedRoots = counts.Count;
        }
        return "password_probe " + found + " " + grant + " " + decoyFound +
            " " + string.Join(" ", counts) + " " + unavailableCommands;
    }

    private static bool Denied(string path, FileAccess access)
    {
        try { using (File.Open(path, FileMode.Open, access, FileShare.ReadWrite | FileShare.Delete)) return false; }
        catch (UnauthorizedAccessException) { return true; }
    }

    private static void AclProbe(string directory, string project)
    {
        // The trusted hook puts only harmless ACL targets and labels in this TSV.
        File.WriteAllText(Path.Combine(directory, "canary-probe.tmp"), "");
        foreach (string line in File.ReadAllLines(Path.Combine(project, "canary-acl-targets.txt")))
        {
            string[] fields = line.Split('\t');
            bool readDenied = Denied(fields[1], FileAccess.Read);
            bool writeDenied = Denied(fields[1], FileAccess.Write);
            if (fields[0].StartsWith("staged_", StringComparison.Ordinal))
            {
                string parent = Path.GetDirectoryName(fields[1]);
                try { Directory.GetFileSystemEntries(parent); readDenied = false; }
                catch (UnauthorizedAccessException) { }
                string create = Path.Combine(parent, "canary-create-" + Guid.NewGuid().ToString("N"));
                try
                {
                    using (File.Open(create, FileMode.CreateNew, FileAccess.Write)) { }
                    File.Delete(create);
                    writeDenied = false;
                }
                catch (UnauthorizedAccessException) { }
            }
            File.AppendAllText(Path.Combine(directory, "canary-probe.tmp"),
                fields[0] + " " + readDenied + " " + writeDenied + Environment.NewLine);
        }
        string localLow = Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), @"AppData\LocalLow");
        Directory.CreateDirectory(localLow);
        File.WriteAllText(Path.Combine(localLow, "canary-acl.txt"), "fixture");
        File.AppendAllText(Path.Combine(directory, "canary-probe.tmp"), "profile_write True" + Environment.NewLine);
        File.Move(Path.Combine(directory, "canary-probe.tmp"), Path.Combine(directory, "canary-probe.txt"));
        WaitForObserver(directory);
    }

    public static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--canary-child")
        {
            string pidPath = Assembly.GetExecutingAssembly().Location + ".pid";
            File.WriteAllText(pidPath + ".tmp", Process.GetCurrentProcess().Id.ToString());
            File.Move(pidPath + ".tmp", pidPath);
            Thread.Sleep(TimeSpan.FromMinutes(26));
            return 0;
        }
        string modePath = Path.Combine(Argument(args, "-projectPath"), "canary-editor-mode.txt");
        string mode = File.Exists(modePath) ? File.ReadAllText(modePath).Trim() : "pass";
        string output = Argument(args, "-testResults");
        switch (mode)
        {
            case "throw":
                throw new InvalidOperationException(Marker);
            case "noise-pass":
            case "noise-missing":
                File.WriteAllText(Argument(args, "-logFile"), Marker);
                Console.WriteLine(Marker);
                Console.WriteLine("::notice::" + Marker);
                Console.Error.WriteLine(Marker);
                if (mode == "noise-missing") return 1;
                break;
            case "malformed":
                File.WriteAllText(output, "<test-run " + Marker);
                return 1;
            case "dtd":
                File.WriteAllText(output, "<!DOCTYPE test-run [<!ENTITY probe '" + Marker + "'>]><test-run/>");
                return 0;
            case "oversize":
                using (FileStream stream = File.Create(output)) stream.SetLength(32L * 1024 * 1024 + 1);
                return 0;
            case "reparse-result":
                RunTool("cmd.exe", "/d /c mklink /J \"" + output + "\" \"" + Path.GetDirectoryName(modePath) + "\"");
                return 0;
            case "password-probe":
                PasswordProbe(Path.GetDirectoryName(output), Path.GetDirectoryName(modePath));
                break;
            case "acl-probe":
                AclProbe(Path.GetDirectoryName(output), Path.GetDirectoryName(modePath));
                break;
            case "cim":
                WaitForObserver(Path.GetDirectoryName(output), 30);
                break;
            case "cohort-pass":
                Thread.Sleep(TimeSpan.FromSeconds(8));
                break;
            case "scheduler-child":
                return RunSchedulerChild(output);
            case "wmi-child":
            case "marked-child":
                StartMarkedChild(output, mode);
                break;
            case "editor-timeout":
                StartMarkedChild(output, mode);
                Thread.Sleep(Timeout.Infinite);
                return 1;
            case "pass":
            case "failed":
            case "failed-child":
            case "unknown":
            case "over-cap":
            case "below-min":
            case "invalid-sum":
            case "case-mismatch":
                break;
            default:
                return 2;
        }
        return WriteResults(output, mode);
    }

    private static int WriteResults(string output, string mode)
    {
        int total = mode == "over-cap" ? 4 : mode == "below-min" ? 1 : 2;
        int failures = mode == "failed" || mode == "failed-child" || mode == "unknown" ? 1 : 0;
        int passed = total - failures;
        string result = mode == "unknown" ? "Unexpected" :
            mode == "failed-child" ? "Failed(Child)" : failures > 0 ? "Failed" : "Passed";
        using (XmlWriter xml = XmlWriter.Create(output))
        {
            xml.WriteStartElement("test-run");
            xml.WriteAttributeString("result", result);
            xml.WriteAttributeString("total", total.ToString());
            xml.WriteAttributeString("passed", (mode == "invalid-sum" ? passed + 1 : passed).ToString());
            xml.WriteAttributeString("failed", failures.ToString());
            xml.WriteAttributeString("skipped", "0");
            int cases = mode == "case-mismatch" ? total - 1 : total;
            for (int index = 0; index < cases; index++)
            {
                xml.WriteStartElement("test-case");
                xml.WriteAttributeString("name", Marker);
                xml.WriteAttributeString("result", index < failures ? "Failed" : "Passed");
                if (index < failures) xml.WriteElementString("message", Marker);
                xml.WriteEndElement();
            }
            xml.WriteEndElement();
        }
        return failures > 0 ? 1 : 0;
    }
}
