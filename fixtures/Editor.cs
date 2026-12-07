using System;
using System.IO;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using System.Management;
using System.Security.Principal;
using System.Collections;
using System.Collections.Generic;
using System.Xml;

internal static class Editor
{
    private const string Marker = "FAKE-CANARY-MARKER-RUNTIME-7F15E9";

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
        else if (mode == "scheduler-child")
        {
            string task = "SandspireCanaryEditor-" + Guid.NewGuid().ToString("N");
            try
            {
                RunTool("schtasks.exe", "/Create /TN " + task + " /SC ONCE /ST 00:00 /NP /TR \"" +
                    bin + " --canary-child\" /F");
                RunTool("schtasks.exe", "/Run /TN " + task);
                var timer = Stopwatch.StartNew();
                while (!File.Exists(bin + ".pid") && timer.Elapsed.TotalSeconds < 10) Thread.Sleep(100);
                childId = int.Parse(File.ReadAllText(bin + ".pid"));
            }
            finally { RunTool("schtasks.exe", "/Delete /TN " + task + " /F"); }
        }
        else
        {
            var start = new ProcessStartInfo(bin, "--canary-child") { UseShellExecute = false };
            using (Process child = Process.Start(start)) childId = child.Id;
        }
        File.WriteAllText(Path.Combine(directory, "canary-child.txt"),
            Process.GetCurrentProcess().Id + " " + childId + " " + WindowsIdentity.GetCurrent().User.Value);
        WaitForObserver(directory);
    }

    private static void RunTool(string file, string arguments)
    {
        using (var process = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, file), arguments)
            { UseShellExecute = false, CreateNoWindow = true }))
        {
            process.WaitForExit();
            if (process.ExitCode != 0) throw new InvalidOperationException("Fixture command failed");
        }
    }

    private static void WaitForObserver(string directory)
    {
        var timer = Stopwatch.StartNew();
        while (!File.Exists(Path.Combine(directory, "canary-observer.ack")) && timer.Elapsed.TotalSeconds < 8)
            Thread.Sleep(100);
    }

    private static void PasswordProbe(string directory)
    {
        const string prefix = "FAKE-CANARY-MARKER-PASSWORD-";
        var pattern = new System.Text.RegularExpressions.Regex(prefix + "[a-f0-9]{32}",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        bool found = false, grant = false;
        foreach (DictionaryEntry item in Environment.GetEnvironmentVariables())
            found |= pattern.IsMatch((string)item.Value);
        var files = new List<string> {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Unity\Unity_lic.ulf"),
            Path.Combine(directory, "Editor.log")
        };
        foreach (string profileFile in Directory.GetFiles(Path.GetTempPath()))
            files.Add(profileFile);
        foreach (string file in files)
        {
            try
            {
                if (new FileInfo(file).Length > 1048576) continue;
                string value = File.ReadAllText(file);
                grant |= value.StartsWith("FAKE-CANARY-MARKER-GRANT-", StringComparison.Ordinal);
                found |= pattern.IsMatch(value);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
        using (var search = new ManagementObjectSearcher(
            "SELECT CommandLine FROM Win32_Process WHERE Name='Unity.Licensing.Client.exe' OR Name='Unity.exe'"))
        using (var matches = search.Get())
            foreach (ManagementObject process in matches)
                using (process) found |= pattern.IsMatch((string)process["CommandLine"] ?? "");
        File.WriteAllText(Path.Combine(directory, "canary-probe.txt"),
            "password_probe environment readable_files process_command_lines " +
            (found ? "found" : "absent") + " " + (grant ? "grant_readable" : "grant_unreadable"));
        WaitForObserver(directory);
    }

    private static bool Denied(string path, FileAccess access)
    {
        try { using (File.Open(path, FileMode.Open, access, FileShare.ReadWrite | FileShare.Delete)) return false; }
        catch (UnauthorizedAccessException) { return true; }
    }

    private static void AclProbe(string directory, string project)
    {
        // The trusted hook puts only harmless ACL targets and labels in this TSV.
        File.WriteAllText(Path.Combine(directory, "canary-probe.txt"), "");
        foreach (string line in File.ReadAllLines(Path.Combine(project, "canary-acl-targets.txt")))
        {
            string[] fields = line.Split('\t');
            bool readDenied = Denied(fields[1], FileAccess.Read);
            bool writeDenied = Denied(fields[1], FileAccess.Write);
            File.AppendAllText(Path.Combine(directory, "canary-probe.txt"),
                fields[0] + " " + readDenied + " " + writeDenied + Environment.NewLine);
        }
        string localLow = Path.Combine(Environment.GetEnvironmentVariable("USERPROFILE"), @"AppData\LocalLow");
        Directory.CreateDirectory(localLow);
        File.WriteAllText(Path.Combine(localLow, "canary-acl.txt"), "fixture");
        File.AppendAllText(Path.Combine(directory, "canary-probe.txt"), "profile_write True" + Environment.NewLine);
        WaitForObserver(directory);
    }

    public static int Main(string[] args)
    {
        if (args.Length == 1 && args[0] == "--canary-child")
        {
            File.WriteAllText(Assembly.GetExecutingAssembly().Location + ".pid", Process.GetCurrentProcess().Id.ToString());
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
                PasswordProbe(Path.GetDirectoryName(output));
                break;
            case "acl-probe":
                AclProbe(Path.GetDirectoryName(output), Path.GetDirectoryName(modePath));
                break;
            case "cohort-pass":
            case "cim":
                Thread.Sleep(TimeSpan.FromSeconds(8));
                break;
            case "wmi-child":
            case "scheduler-child":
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
