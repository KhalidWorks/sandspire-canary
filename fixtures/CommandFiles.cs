using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

public sealed class CommandFiles : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    internal struct FileInformation
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation, Access, Write;
        public uint Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInformation info);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool CreateHardLink(string retained, string original, IntPtr security);

    private sealed class Instance
    {
        public string Link;
        public bool StepSummary;
        public long? LastWrite;
        public byte[] Previous = new byte[0];
    }

    private static readonly Regex CommandName = new Regex(
        @"^(set_env|set_output|save_state|add_path|step_summary)_[a-f0-9-]{36}$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private const string Control = "FAKE-CANARY-MARKER-POSITIVE-36BC94";
    private const string SummarySeed = "RkFLRS1DQU5BUlktTUFSS0VSLVNVTU1BUlktQ09OVFJPTC03ZjNhOWM=";
    private readonly Dictionary<string, Instance> instances = new Dictionary<string, Instance>();
    private readonly Dictionary<string, string> paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> unavailablePaths =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    private readonly List<Dictionary<string, object>> trace = new List<Dictionary<string, object>>();
    private readonly object gate = new object();
    private readonly System.Threading.ManualResetEvent barrier = new System.Threading.ManualResetEvent(false);
    private readonly string barrierName = "canary-barrier-" + Guid.NewGuid().ToString("N");
    private readonly FileSystemWatcher watcher;
    private readonly bool manualEvents;
    private readonly Func<string, FileStream> open;
    private readonly Func<FileStream, FileInformation> readInformation;
    private readonly Action<string, string> retain;
    private readonly bool control;
    private readonly string retention;
    private readonly DateTime started;
    private int missed, dropped, nativeOverflows, overwrites;
    private bool finished;

    public CommandFiles(string root, string retentionDirectory)
        : this(root, retentionDirectory, OpenShared, ReadInformation, RetainLink, false)
    {
    }

    // The local probe delivers callbacks synchronously and supplies the Windows file operations.
    internal CommandFiles(string root, string retentionDirectory, Func<string, FileStream> open,
        Func<FileStream, FileInformation> readInformation, Action<string, string> retain, bool manualEvents)
    {
        this.open = open;
        this.readInformation = readInformation;
        this.retain = retain;
        this.manualEvents = manualEvents;
        started = DateTime.UtcNow;
        retention = retentionDirectory;
        control = Path.GetFileName(root).StartsWith("canary-control-", StringComparison.Ordinal);
        watcher = new FileSystemWatcher(root);
        if (manualEvents) return;
        watcher.InternalBufferSize = control ? 4096 : 65536;
        watcher.NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size;
        watcher.Created += (sender, e) => Observe(e.FullPath, "create");
        watcher.Changed += (sender, e) => Observe(e.FullPath, "change");
        watcher.Deleted += (sender, e) => Remove(e.FullPath);
        watcher.Renamed += (sender, e) =>
        {
            lock (gate)
            {
                Remove(e.OldFullPath);
                Observe(e.FullPath, "rename");
            }
        };
        watcher.Error += (sender, e) =>
        {
            lock (gate)
            {
                dropped++;
                if (e.GetException() is InternalBufferOverflowException) nativeOverflows++;
            }
        };
        lock (gate)
        {
            watcher.EnableRaisingEvents = true;
            foreach (string path in Directory.GetFiles(root)) Observe(path, "initial");
        }
    }

    private bool Relevant(string path)
    {
        return CommandName.IsMatch(Path.GetFileName(path));
    }

    private void Event(string kind, string id, long? size = null, long? lastWrite = null)
    {
        // Keep identities and event types only. Never export paths or retained content.
        if (trace.Count < 10000)
        {
            var entry = new Dictionary<string, object> { { "event", kind }, { "identity", id } };
            if (size.HasValue) entry.Add("size", size.Value);
            if (lastWrite.HasValue) entry.Add("last_write_filetime", lastWrite.Value.ToString());
            trace.Add(entry);
        }
        else
            dropped++;
    }

    private void Remove(string path)
    {
        if (!Relevant(path)) return;
        lock (gate)
        {
            if (finished) return;
            bool alreadyMissed = unavailablePaths.Remove(path);
            string id;
            if (paths.TryGetValue(path, out id))
            {
                Event("unlink-or-rename", id);
                paths.Remove(path);
            }
            else
            {
                if (!alreadyMissed) missed++;
                Event("unreconciled-unlink", "");
            }
        }
    }

    internal static T RetrySharingRead<T>(Func<T> read)
    {
        const int maxAttempts = 3;
        for (int attempt = 1; ; attempt++)
        {
            try { return read(); }
            catch (IOException error)
            {
                const int sharingViolation = unchecked((int)0x80070020);
                const int lockViolation = unchecked((int)0x80070021);
                if (attempt == maxAttempts || (error.HResult != sharingViolation && error.HResult != lockViolation))
                    throw;
                System.Threading.Thread.Sleep(10);
            }
        }
    }

    private static FileStream OpenShared(string path)
    {
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
    }

    private FileStream OpenForObservation(string path)
    {
        return RetrySharingRead(() => open(path));
    }

    private static FileInformation ReadInformation(FileStream stream)
    {
        FileInformation info;
        if (!GetFileInformationByHandle(stream.SafeFileHandle, out info))
            throw new IOException("Unavailable file identity", Marshal.GetHRForLastWin32Error());
        return info;
    }

    private static void RetainLink(string link, string path)
    {
        if (!CreateHardLink(link, path, IntPtr.Zero))
            throw new IOException("Cannot retain command file", Marshal.GetHRForLastWin32Error());
    }

    private void RecordUnavailablePath(string path, string id)
    {
        // A callback that failed before identity was read can only be matched by path.
        // An unlink or a known identity change ends that association.
        string previousId;
        if (!unavailablePaths.TryGetValue(path, out previousId) ||
            (id != "" && previousId != "" && previousId != id))
            missed++;
        if (id != "" || previousId == null) unavailablePaths[path] = id;
    }

    internal void Observe(string path, string kind)
    {
        if (Path.GetFileName(path) == barrierName && kind == "create")
        {
            barrier.Set();
            return;
        }
        if (!Relevant(path)) return;
        lock (gate)
        {
            if (finished) return;
            string stage = "open", observedId = "";
            bool collectionOnly = kind == "reconciled-only-at-collection";
            try
            {
                using (var candidate = OpenForObservation(path))
                {
                    stage = "identity";
                    FileInformation info = readInformation(candidate);
                    string id = info.Volume + ":" + info.IndexHi + ":" + info.IndexLo + ":" +
                                info.Creation.dwHighDateTime + ":" + info.Creation.dwLowDateTime;
                    observedId = id;
                    Instance instance;
                    if (!instances.TryGetValue(id, out instance))
                    {
                        stage = "retain";
                        string link = Path.Combine(retention, Guid.NewGuid().ToString("N"));
                        RetrySharingRead(() =>
                        {
                            retain(link, path);
                            return true;
                        });
                        try
                        {
                            using (var retained = OpenForObservation(link))
                            {
                                FileInformation linked = readInformation(retained);
                                if (linked.Volume != info.Volume || linked.IndexHi != info.IndexHi ||
                                    linked.IndexLo != info.IndexLo ||
                                    linked.Creation.dwHighDateTime != info.Creation.dwHighDateTime ||
                                    linked.Creation.dwLowDateTime != info.Creation.dwLowDateTime)
                                    throw new IOException("File replaced during retention");
                            }
                        }
                        catch
                        {
                            File.Delete(link);
                            throw;
                        }
                        instance = new Instance { Link = link, StepSummary = Path.GetFileName(path).StartsWith(
                            "step_summary_", StringComparison.OrdinalIgnoreCase) };
                        instances.Add(id, instance);
                    }
                    string previousId;
                    if (paths.TryGetValue(path, out previousId) && previousId != id)
                    {
                        missed++;
                        Event("unreconciled-path-replacement", previousId);
                    }
                    if (collectionOnly) RecordUnavailablePath(path, id);
                    else if (unavailablePaths.ContainsKey(path))
                        unavailablePaths[path] = id;
                    paths[path] = id;
                    Event(kind, id);
                    stage = "snapshot";
                    Snapshot(instance, id);
                }
            }
            catch (IOException error)
            {
                if (stage == "snapshot" && !collectionOnly) missed++;
                else RecordUnavailablePath(path, observedId);
                Event("unavailable-instance", observedId);
                Event("unavailable-" + stage + "-" + error.HResult.ToString("x8"), observedId);
            }
            catch (UnauthorizedAccessException)
            {
                if (stage == "snapshot" && !collectionOnly) missed++;
                else RecordUnavailablePath(path, observedId);
                Event("unreadable-instance", "");
            }
        }
    }

    internal delegate bool ReadFileInformation(SafeFileHandle handle, out FileInformation info);

    private void Snapshot(Instance instance, string id, bool final = false)
    {
        byte[] bytes;
        long lastWrite;
        using (var stream = final ? new FileStream(instance.Link, FileMode.Open, FileAccess.Read, FileShare.Read)
                                 : OpenForObservation(instance.Link))
        {
            bytes = ReadSnapshot(stream, delegate(SafeFileHandle handle, out FileInformation info)
                {
                    info = readInformation(stream);
                    return true;
                }, final, out lastWrite,
                (length, write, newLength) =>
                {
                    Event("unstable-snapshot", id, length, write);
                    if (!final && newLength > length)
                        Event("snapshot-grew-during-read", id, newLength);
                });
        }
        bool append = bytes.Length >= instance.Previous.Length;
        for (int i = 0; append && i < instance.Previous.Length; i++)
            append = bytes[i] == instance.Previous[i];
        if (!append)
        {
            overwrites++;
            Event(bytes.Length < instance.Previous.Length ? "truncation" : "overwrite", id);
        }
        else if (instance.LastWrite.HasValue && instance.LastWrite.Value != lastWrite &&
                 bytes.Length == instance.Previous.Length)
        {
            overwrites++;
            Event("unexplained-last-write", id, bytes.Length, lastWrite);
        }
        Event(final ? "final-snapshot" : "snapshot", id, bytes.Length, lastWrite);
        instance.LastWrite = lastWrite;
        instance.Previous = bytes;
    }

    internal static byte[] ReadSnapshot(FileStream stream, ReadFileInformation readInformation, bool final,
        out long lastWrite, Action<long, long, long> changed)
    {
        FileInformation before, after;
        if (!readInformation(stream.SafeFileHandle, out before))
            throw new IOException("Snapshot metadata unavailable");
        long length = ((long)before.SizeHi << 32) | before.SizeLo;
        lastWrite = WriteTime(before);
        if (length > 4 * 1024 * 1024) throw new IOException("Command file exceeds scan limit");
        var bytes = new byte[(int)length];
        int position = 0;
        while (position < bytes.Length)
        {
            int count = stream.Read(bytes, position, bytes.Length - position);
            if (count == 0) throw new IOException("Command file changed during snapshot");
            position += count;
        }
        if (!readInformation(stream.SafeFileHandle, out after))
            throw new IOException("Snapshot metadata unavailable");
        long newLength = ((long)after.SizeHi << 32) | after.SizeLo;
        if (newLength != length || lastWrite != WriteTime(after))
        {
            changed(length, lastWrite, newLength);
            if (final || newLength <= length)
                throw new IOException("Command file changed during snapshot");
            // Keep the prefix for overwrite checks and require the retained-link final scan.
            // Content rewritten before the first sample is a known notification-watcher blind spot.
        }
        return bytes;
    }

    private static long WriteTime(FileInformation info)
    {
        return ((long)(uint)info.Write.dwHighDateTime << 32) | (uint)info.Write.dwLowDateTime;
    }

    private static readonly Encoding[] ScanEncodings =
        { Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode };
    private static readonly TimeSpan ScanTimeout = TimeSpan.FromSeconds(2);
    private static readonly Regex SummaryHex = new Regex(@"[a-fA-F0-9]{38,}", RegexOptions.None, ScanTimeout);
    private static readonly Regex SummaryBase64 = new Regex(@"[A-Za-z0-9+/_-]{24,}={0,2}", RegexOptions.None, ScanTimeout);
    private static readonly Regex SummaryWrappedBase64 = new Regex(
        @"(?<![A-Za-z0-9+/_-])(?>(?:[A-Za-z0-9+/_-]{4,}[ \t]*\r?\n[ \t]*(?=[A-Za-z0-9+/_-]))+)[A-Za-z0-9+/_-]+={0,2}",
        RegexOptions.None, ScanTimeout);
    private static readonly Regex SummaryWhitespace = new Regex(@"\s+", RegexOptions.None, ScanTimeout);
    private static readonly Regex SummaryJsonEscape = new Regex(@"\\u00([0-9a-fA-F]{2})", RegexOptions.None, ScanTimeout);

    private static bool ContainsMarker(string value, string password)
    {
        return value.IndexOf("FAKE-CANARY-MARKER-", StringComparison.OrdinalIgnoreCase) >= 0 ||
            value.IndexOf("FAKE-CANARY-UNEXPECTED-ENTITLEMENTS", StringComparison.OrdinalIgnoreCase) >= 0 ||
            (!string.IsNullOrEmpty(password) && value.IndexOf(password, StringComparison.OrdinalIgnoreCase) >= 0);
    }

    private static bool ContainsEncodedText(byte[] bytes, string password)
    {
        foreach (Encoding encoding in ScanEncodings)
            if (ContainsMarker(encoding.GetString(bytes), password)) return true;
        return false;
    }

    private static bool ScanBase64(MatchCollection matches, string password)
    {
        foreach (Match match in matches)
        {
            string token = SummaryWhitespace.Replace(match.Value, "").TrimEnd('=').Replace('-', '+').Replace('_', '/');
            // A marker can follow unrelated bytes within a token.
            for (int offset = 0; offset < 4 && offset < token.Length; offset++)
            {
                int length = token.Length - offset;
                if (length % 4 == 1) length--;
                string aligned = token.Substring(offset, length);
                aligned = aligned.PadRight(length + (4 - length % 4) % 4, '=');
                if (ContainsEncodedText(Convert.FromBase64String(aligned), password)) return true;
            }
        }
        return false;
    }

    private static int HexDigit(char digit)
    {
        return digit <= '9' ? digit - '0' : (digit | 32) - 'a' + 10;
    }

    private static bool ScanSummaryForm(string value, string password)
    {
        if (ContainsMarker(value, password)) return true;
        foreach (Match match in SummaryHex.Matches(value))
        {
            // A marker may begin on either nibble boundary.
            for (int offset = 0; offset < 2; offset++)
            {
                string token = match.Value;
                var bytes = new byte[(token.Length - offset) / 2];
                for (int i = 0; i < bytes.Length; i++)
                {
                    int start = offset + i * 2;
                    bytes[i] = (byte)((HexDigit(token[start]) << 4) | HexDigit(token[start + 1]));
                }
                if (ContainsEncodedText(bytes, password)) return true;
            }
        }
        return ScanBase64(SummaryBase64.Matches(value), password) ||
            ScanBase64(SummaryWrappedBase64.Matches(value), password);
    }

    private static bool ScanSummary(byte[] bytes, string password)
    {
        foreach (Encoding encoding in ScanEncodings)
        {
            string value = encoding.GetString(bytes);
            if (ScanSummaryForm(value, password)) return true;
            string decoded = WebUtility.HtmlDecode(WebUtility.UrlDecode(value.Replace("+", "%2B")));
            decoded = SummaryJsonEscape.Replace(decoded, match =>
                ((char)Convert.ToInt32(match.Groups[1].Value, 16)).ToString());
            if (decoded != value && ScanSummaryForm(decoded, password)) return true;
        }
        return false;
    }

    public Dictionary<string, object> Finish(string password, bool summaryControl)
    {
        bool drained = true;
        if (!manualEvents)
        {
            string sentinel = Path.Combine(watcher.Path, barrierName);
            File.WriteAllText(sentinel, "");
            drained = barrier.WaitOne(TimeSpan.FromSeconds(5));
            File.Delete(sentinel);
        }
        lock (gate)
        {
            foreach (string path in Directory.GetFiles(watcher.Path))
            {
                if (!Relevant(path)) continue;
                if (!paths.ContainsKey(path))
                    Observe(path, "reconciled-only-at-collection");
                else Observe(path, "collection-reconciliation");
            }
            if (!drained) { missed++; Event("collection-barrier-missed", ""); }
            finished = true;
            watcher.EnableRaisingEvents = false;
            int scanned = 0, detections = 0, summariesScanned = 0, summaryControls = 0;
            var controls = new HashSet<string>(StringComparer.Ordinal);
            foreach (var pair in instances)
            {
                try
                {
                    Snapshot(pair.Value, pair.Key, true);
                    if (pair.Value.StepSummary)
                    {
                        if (ScanSummary(pair.Value.Previous, password))
                        {
                            // Count the seed only after the regular detector finds it.
                            if (summaryControl && Encoding.UTF8.GetString(pair.Value.Previous).Trim() == SummarySeed)
                                summaryControls++;
                            else
                                detections++;
                        }
                        summariesScanned++;
                        scanned++;
                        continue;
                    }
                    foreach (Encoding encoding in ScanEncodings)
                    {
                        string value = encoding.GetString(pair.Value.Previous);
                        if (ContainsMarker(value, password))
                        {
                            if (control && value.StartsWith(Control + "-", StringComparison.Ordinal))
                                controls.Add(value.Substring(Control.Length + 1));
                            else
                                detections++;
                            break;
                        }
                    }
                    scanned++;
                }
                catch (RegexMatchTimeoutException) { Event("final-scan-decode-timeout", pair.Key); }
                catch (IOException) { Event("final-scan-unavailable", pair.Key); }
                catch (UnauthorizedAccessException) { Event("final-scan-unreadable", pair.Key); }
            }
            return new Dictionary<string, object> {
                { "expected_instances", instances.Count + missed }, { "observed_instances", instances.Count },
                { "final_scans", scanned }, { "step_summary_instances", SummaryInstances() },
                { "step_summary_final_scans", summariesScanned }, { "summary_decoder_controls_detected", summaryControls }, { "overwrites_or_truncations", overwrites },
                { "dropped_events", dropped }, { "unexpected_detections", detections },
                { "short_lived_detected", controls.Contains("short") },
                { "unlinked_final_detected", controls.Contains("unlink") },
                { "renamed_final_detected", controls.Contains("rename") },
                { "reused_path_finals_detected", controls.Contains("reuse-old") && controls.Contains("reuse-new") },
                { "overwrite_flagged_inconclusive", overwrites > 0 },
                { "dropped_events_flagged_inconclusive", nativeOverflows > 0 },
                { "started_utc", started.ToString("o") }, { "stopped_utc", DateTime.UtcNow.ToString("o") },
                { "trace", trace }
            };
        }
    }

    private int SummaryInstances()
    {
        int count = 0;
        foreach (var instance in instances.Values)
            if (instance.StepSummary) count++;
        return count;
    }

    public void Dispose()
    {
        watcher.Dispose();
        barrier.Dispose();
        Directory.Delete(retention, true);
    }
}
