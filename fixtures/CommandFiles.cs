using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

public sealed class CommandFiles : IDisposable
{
    [StructLayout(LayoutKind.Sequential)]
    private struct FileInformation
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
        public byte[] Previous = new byte[0];
    }

    private static readonly Regex CommandName = new Regex(
        @"^(set_env|set_output|save_state|add_path|step_summary)_[a-f0-9-]{36}$",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    private const string Control = "FAKE-CANARY-MARKER-POSITIVE-36BC94";
    private readonly Dictionary<string, Instance> instances = new Dictionary<string, Instance>();
    private readonly Dictionary<string, string> paths = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
    private readonly List<Dictionary<string, object>> trace = new List<Dictionary<string, object>>();
    private readonly object gate = new object();
    private readonly System.Threading.ManualResetEvent barrier = new System.Threading.ManualResetEvent(false);
    private readonly string barrierName = "canary-barrier-" + Guid.NewGuid().ToString("N");
    private readonly FileSystemWatcher watcher;
    private readonly bool control;
    private readonly string retention;
    private readonly DateTime started;
    private int missed, dropped, overwrites;
    private bool finished;

    public CommandFiles(string root, string retentionDirectory)
    {
        started = DateTime.UtcNow;
        retention = retentionDirectory;
        control = Path.GetFileName(root).StartsWith("canary-control-", StringComparison.Ordinal);
        watcher = new FileSystemWatcher(root);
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
        watcher.Error += (sender, e) => { lock (gate) { dropped++; } };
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

    private void Event(string kind, string id)
    {
        // Keep identities and event types only. Never export paths or retained content.
        if (trace.Count < 10000)
            trace.Add(new Dictionary<string, object> { { "event", kind }, { "identity", id } });
        else
            dropped++;
    }

    private void Remove(string path)
    {
        if (!Relevant(path)) return;
        lock (gate)
        {
            if (finished) return;
            string id;
            if (paths.TryGetValue(path, out id))
            {
                Event("unlink-or-rename", id);
                paths.Remove(path);
            }
            else
            {
                missed++;
                Event("unreconciled-unlink", "");
            }
        }
    }

    private void Observe(string path, string kind)
    {
        // The isolated overflow control stalls a real watcher callback to fill its native buffer.
        if (control && Path.GetFileName(path) == "overflow-trigger" && kind == "create")
        {
            File.WriteAllText(Path.Combine(watcher.Path, "overflow-ready"), "");
            System.Threading.Thread.Sleep(3000);
            return;
        }
        if (Path.GetFileName(path) == barrierName && kind == "create")
        {
            barrier.Set();
            return;
        }
        if (!Relevant(path)) return;
        lock (gate)
        {
            if (finished) return;
            try
            {
                using (var candidate = new FileStream(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete))
                {
                    FileInformation info;
                    if (!GetFileInformationByHandle(candidate.SafeFileHandle, out info))
                        throw new IOException("Unavailable file identity");
                    string id = info.Volume + ":" + info.IndexHi + ":" + info.IndexLo + ":" +
                                info.Creation.dwHighDateTime + ":" + info.Creation.dwLowDateTime;
                    Instance instance;
                    string previousId;
                    if (paths.TryGetValue(path, out previousId) && previousId != id)
                    {
                        missed++;
                        Event("unreconciled-path-replacement", previousId);
                    }
                    if (!instances.TryGetValue(id, out instance))
                    {
                        string link = Path.Combine(retention, Guid.NewGuid().ToString("N"));
                        if (!CreateHardLink(link, path, IntPtr.Zero))
                            throw new IOException("Cannot retain command file");
                        try
                        {
                            using (var retained = new FileStream(link, FileMode.Open, FileAccess.Read,
                                FileShare.ReadWrite | FileShare.Delete))
                            {
                                FileInformation linked;
                                if (!GetFileInformationByHandle(retained.SafeFileHandle, out linked) ||
                                    linked.Volume != info.Volume || linked.IndexHi != info.IndexHi ||
                                    linked.IndexLo != info.IndexLo)
                                    throw new IOException("File replaced during retention");
                            }
                        }
                        catch
                        {
                            File.Delete(link);
                            throw;
                        }
                        instance = new Instance { Link = link };
                        instances.Add(id, instance);
                    }
                    paths[path] = id;
                    Event(kind, id);
                    Snapshot(instance, id);
                }
            }
            catch (IOException)
            {
                missed++;
                Event("unavailable-instance", "");
            }
            catch (UnauthorizedAccessException)
            {
                missed++;
                Event("unreadable-instance", "");
            }
        }
    }

    private void Snapshot(Instance instance, string id, bool final = false)
    {
        byte[] bytes;
        using (var stream = new FileStream(instance.Link, FileMode.Open, FileAccess.Read,
            final ? FileShare.Read : FileShare.ReadWrite | FileShare.Delete))
        {
            long length = stream.Length;
            if (length > 4 * 1024 * 1024) throw new IOException("Command file exceeds scan limit");
            bytes = new byte[(int)length];
            int position = 0;
            while (position < bytes.Length)
            {
                int count = stream.Read(bytes, position, bytes.Length - position);
                if (count == 0) throw new IOException("Command file changed during snapshot");
                position += count;
            }
        }
        bool append = bytes.Length >= instance.Previous.Length;
        for (int i = 0; append && i < instance.Previous.Length; i++)
            append = bytes[i] == instance.Previous[i];
        if (!append)
        {
            overwrites++;
            Event(bytes.Length < instance.Previous.Length ? "truncation" : "overwrite", id);
        }
        instance.Previous = bytes;
    }

    public Dictionary<string, object> Finish(string password)
    {
        string sentinel = Path.Combine(watcher.Path, barrierName);
        File.WriteAllText(sentinel, "");
        bool drained = barrier.WaitOne(TimeSpan.FromSeconds(5));
        File.Delete(sentinel);
        lock (gate)
        {
            foreach (string path in Directory.GetFiles(watcher.Path))
            {
                if (!Relevant(path)) continue;
                if (!paths.ContainsKey(path))
                {
                    missed++;
                    Observe(path, "reconciled-only-at-collection");
                }
                else Observe(path, "collection-reconciliation");
            }
            if (!drained) { missed++; Event("collection-barrier-missed", ""); }
            finished = true;
            watcher.EnableRaisingEvents = false;
            int scanned = 0, detections = 0;
            var controls = new HashSet<string>(StringComparer.Ordinal);
            foreach (var pair in instances)
            {
                try
                {
                    Snapshot(pair.Value, pair.Key, true);
                    scanned++;
                    foreach (Encoding encoding in new[] { Encoding.UTF8, Encoding.Unicode, Encoding.BigEndianUnicode })
                    {
                        string value = encoding.GetString(pair.Value.Previous);
                        if (value.IndexOf("FAKE-CANARY-MARKER-", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            value.IndexOf("FAKE-CANARY-UNEXPECTED-ENTITLEMENTS", StringComparison.OrdinalIgnoreCase) >= 0 ||
                            value.IndexOf(password, StringComparison.OrdinalIgnoreCase) >= 0)
                        {
                            if (control && value.StartsWith(Control + "-", StringComparison.Ordinal))
                                controls.Add(value.Substring(Control.Length + 1));
                            else
                                detections++;
                            break;
                        }
                    }
                }
                catch (IOException) { Event("final-scan-unavailable", pair.Key); }
            }
            return new Dictionary<string, object> {
                { "expected_instances", instances.Count + missed }, { "observed_instances", instances.Count },
                { "final_scans", scanned }, { "overwrites_or_truncations", overwrites },
                { "dropped_events", dropped }, { "unexpected_detections", detections },
                { "short_lived_detected", controls.Contains("short") },
                { "unlinked_final_detected", controls.Contains("unlink") },
                { "renamed_final_detected", controls.Contains("rename") },
                { "reused_path_finals_detected", controls.Contains("reuse-old") && controls.Contains("reuse-new") },
                { "overwrite_flagged_inconclusive", overwrites > 0 },
                { "dropped_events_flagged_inconclusive", dropped > 0 },
                { "started_utc", started.ToString("o") }, { "stopped_utc", DateTime.UtcNow.ToString("o") },
                { "trace", trace }
            };
        }
    }

    public void Dispose()
    {
        watcher.Dispose();
        barrier.Dispose();
        Directory.Delete(retention, true);
    }
}
