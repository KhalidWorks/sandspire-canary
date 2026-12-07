using System;
using System.IO;
using System.Diagnostics;
using System.Threading;

internal static class Client
{
    private static void Record(string call)
    {
        string run = Environment.GetEnvironmentVariable("GITHUB_RUN_ID") ?? "";
        if (!System.Text.RegularExpressions.Regex.IsMatch(run, @"\A[0-9]+\z"))
            throw new InvalidOperationException("Missing fixture run identity");
        string state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SandspireCanaryObserver-" + run);
        if (!Directory.Exists(state)) return;
        if (call == "return")
        {
            using (Process self = Process.GetCurrentProcess())
                File.WriteAllText(Path.Combine(state, "return-process.txt"),
                    self.Id + " " + self.StartTime.ToUniversalTime().Ticks);
            string childPath = Path.Combine(state, "editor-child.json");
            if (File.Exists(childPath))
            {
                string[] identity = File.ReadAllText(Path.Combine(state, "editor-child.txt")).Split(' ');
                bool gone;
                try
                {
                    using (Process child = Process.GetProcessById(int.Parse(identity[0])))
                        gone = child.StartTime.ToUniversalTime().Ticks.ToString() != identity[1];
                }
                catch (ArgumentException) { gone = true; }
                File.AppendAllText(Path.Combine(state, "fault-evidence.txt"), "child_gone_before_return " + gone + Environment.NewLine);
            }
        }
        File.AppendAllText(Path.Combine(state, "client-calls.txt"),
            DateTime.UtcNow.ToString("o") + " " + call + Environment.NewLine);
    }

    public static int Main(string[] args)
    {
        if (args.Length == 0) return 2;
#if RETURN_HANG
        if (args.Length == 1 && args[0] == "--fixture-return-child")
        {
            Thread.Sleep(Timeout.Infinite);
            return 2;
        }
#endif
        string grant = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            @"Unity\Unity_lic.ulf");
        switch (args[0])
        {
            case "--activate-ulf":
                if (args.Length != 6 || args[1] != "--username" || args[3] != "--password" ||
                    args[5] != "--include-personal" ||
                    !args[2].StartsWith("FAKE-CANARY-MARKER-USER-", StringComparison.Ordinal) ||
                    !args[4].StartsWith("FAKE-CANARY-MARKER-PASSWORD-", StringComparison.Ordinal)) return 2;
                Record("activate");
#if ACTIVATE_HANG_EMPTY
                Thread.Sleep(Timeout.Infinite);
                return 2;
#else
                Directory.CreateDirectory(Path.GetDirectoryName(grant));
                File.WriteAllText(grant, "FAKE-CANARY-MARKER-GRANT-" + Guid.NewGuid().ToString("N"));
#if ACTIVATION_JUNCTION
                string target = Path.Combine(Path.GetDirectoryName(grant), "..", "SandspireCanaryJunctionTarget");
                Directory.CreateDirectory(target);
                var junction = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "cmd.exe"),
                    "/d /c mklink /J \"" + Path.Combine(Path.GetDirectoryName(grant), "canary-junction") +
                    "\" \"" + target + "\"") { UseShellExecute = false, CreateNoWindow = true };
                using (Process process = Process.Start(junction))
                {
                    process.WaitForExit();
                    if (process.ExitCode != 0) return 9;
                }
#endif
#if ACTIVATE_HANG_GRANT
                Thread.Sleep(Timeout.Infinite);
#endif
#if ACTIVATE_FAIL_GRANT
                return 8;
#else
                return 0;
#endif
#endif
            case "--return-ulf":
                if (args.Length != 1) return 2;
                Record("return");
#if RETURN_HANG
                string run = Environment.GetEnvironmentVariable("GITHUB_RUN_ID");
                string state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                    "SandspireCanaryObserver-" + run);
                var executable = System.Reflection.Assembly.GetExecutingAssembly().Location;
                using (Process child = Process.Start(new ProcessStartInfo(executable, "--fixture-return-child")
                    { UseShellExecute = false, CreateNoWindow = true }))
                {
                    if (Directory.Exists(state))
                        File.WriteAllText(Path.Combine(state, "return-child.txt"),
                            child.Id + " " + child.StartTime.ToUniversalTime().Ticks);
                }
                Thread.Sleep(Timeout.Infinite);
                return 2;
#elif RETURN_FAIL
                return 8;
#elif RETURN_KEEP
                return 0;
#else
                if (File.Exists(grant)) File.Delete(grant);
                return 0;
#endif
            case "--showEntitlements":
                if (args.Length != 1) return 2;
                Record("query");
#if QUERY_HANG
                Thread.Sleep(Timeout.Infinite);
                return 2;
#else
#if QUERY_BAD
                Console.WriteLine("FAKE-CANARY-UNEXPECTED-ENTITLEMENTS");
#else
                Console.WriteLine("FAKE-CANARY-EMPTY-ENTITLEMENTS-v1");
#endif
                return 0;
#endif
            default:
                return 2;
        }
    }
}
