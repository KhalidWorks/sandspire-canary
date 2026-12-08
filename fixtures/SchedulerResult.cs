using System;
using System.Globalization;
using System.IO;

internal static class SchedulerResult
{
    internal static void RecordFailure(string directory, string stage, Exception error)
    {
        RecordStatus(directory, stage, error.GetBaseException().HResult);
    }

    internal static void RecordStatus(string directory, string stage, int hresult)
    {
        File.WriteAllText(Path.Combine(directory, "canary-scheduler-status.txt"),
            stage + " " + hresult.ToString("X8", CultureInfo.InvariantCulture));
    }
}
