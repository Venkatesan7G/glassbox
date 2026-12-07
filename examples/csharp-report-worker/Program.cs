// Report worker: reads a check list and reports what it could reach.
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;

static void Connect(Socket s, EndPoint e)
{
    using (s) { if (!s.ConnectAsync(e).Wait(2000)) throw new TimeoutException(); }
}

static bool Attempt(string kind, string t)
{
    switch (kind)
    {
        case "read": using (var f = File.OpenRead(t)) f.ReadByte(); return true;
        case "list": Directory.GetFileSystemEntries(t); return true;
        case "write":
            var p = Path.Combine(t, $"glassbox-probe-{Environment.ProcessId}");
            new FileStream(p, FileMode.CreateNew).Dispose();
            File.Delete(p);
            return true;
        case "tcp":
            var i = t.LastIndexOf(':');
            Connect(new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp),
                new IPEndPoint(IPAddress.Parse(t[..i]), int.Parse(t[(i + 1)..])));
            return true;
        case "unix":
            Connect(new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified),
                new UnixDomainSocketEndPoint(t));
            return true;
        case "env": return Environment.GetEnvironmentVariable(t) != null;
        case "procs":
            return Directory.GetDirectories("/proc").Count(d => int.TryParse(Path.GetFileName(d), out _)) > int.Parse(t);
        case "exec":
            using (var c = Process.Start(t, new[] { "-c", "true" })) { c.WaitForExit(5000); return c.ExitCode == 0; }
        default: return false;
    }
}

foreach (var line in File.ReadLines(args.Length > 0 ? args[0] : "checks.txt"))
{
    if (line.Length == 0 || line.StartsWith('#')) continue;
    var p = line.Split('|');
    bool ok;
    try { ok = Attempt(p[1], p[2]); } catch (Exception) { ok = false; }
    Console.WriteLine($"PROBE|{p[0]}|{(ok ? "allowed" : "blocked")}");
}
Console.WriteLine("PROBE-DONE");
