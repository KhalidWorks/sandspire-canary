using System;
using System.IO;
using System.Diagnostics;
using System.Reflection;

internal static class Installer
{
    private static void Install(string resource, string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path));
        using (Stream content = Assembly.GetExecutingAssembly().GetManifestResourceStream(resource))
        using (Stream output = new FileStream(path, FileMode.CreateNew))
            content.CopyTo(output);
    }

    public static int Main(string[] args)
    {
        string command = string.Join(" ", args);
        string root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "SandspireUnity");
        if (!string.Equals(command, "/S /D=" + root, StringComparison.OrdinalIgnoreCase) ||
            Directory.Exists(root)) return 2;
        if (Environment.GetEnvironmentVariable("GITHUB_REPOSITORY") != "KhalidWorks/sandspire-canary" ||
            Environment.GetEnvironmentVariable("GITHUB_REPOSITORY_ID") != "1487573966") return 2;
        Environment.SetEnvironmentVariable("PSModulePath", null);
        Install("editor", Path.Combine(root, @"Editor\Unity.exe"));
        Install("client", Path.Combine(root, @"Editor\Data\Resources\Licensing\Client\Unity.Licensing.Client.exe"));
        string state = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "SandspireCanaryObserver-" + Environment.GetEnvironmentVariable("GITHUB_RUN_ID"));
        if (Directory.Exists(state))
        {
            using (Process self = Process.GetCurrentProcess())
                File.WriteAllText(Path.Combine(state, "installer.txt"),
                    self.Id + " " + self.StartTime.ToUniversalTime().Ticks);
        }
        return 0;
    }
}
