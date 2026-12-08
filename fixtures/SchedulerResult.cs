using System;
using System.Globalization;
using System.IO;

internal static class SchedulerResult
{
    internal static void RecordFailure(string directory, string stage, Exception error)
    {
        if (error.HResult == unchecked((int)0x80070569) && (stage == "register" || stage == "run"))
            stage += "-batch-logon-denied";
        File.WriteAllText(Path.Combine(directory, "canary-scheduler-status.txt"),
            stage + " " + error.HResult.ToString("X8", CultureInfo.InvariantCulture));
    }

    internal static void RecordSnapshot(string directory, Func<int> read)
    {
        string status;
        try
        {
            // This snapshot can be a Scheduler status if the task is still running.
            status = "last-task-result " + read().ToString(CultureInfo.InvariantCulture);
        }
        catch (Exception error)
        {
            status = "last-task-result-read " + error.HResult.ToString("X8", CultureInfo.InvariantCulture);
        }
        File.WriteAllText(Path.Combine(directory, "canary-scheduler-result.txt"), status);
    }
}
