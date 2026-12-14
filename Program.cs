using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using Microsoft.Win32;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

const string latestReleaseApi = "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe";
const string installerPath = "7zip-installer.exe";
var diffPath = Path.Combine(Environment.CurrentDirectory, "registry-inventory", "etw-changes.txt");
Directory.CreateDirectory(Path.GetDirectoryName(diffPath)!);

// 1. Download latest 7-Zip x64 installer
using var http = new HttpClient();
http.DefaultRequestHeaders.UserAgent.ParseAdd("RegistryMonitor/1.0");
using var doc = JsonDocument.Parse(await http.GetStringAsync(latestReleaseApi));
var installerUrl = doc.RootElement.GetProperty("assets").EnumerateArray()
    .First(a => (a.GetProperty("name").GetString() ?? "").EndsWith("-x64.exe", StringComparison.OrdinalIgnoreCase))
    .GetProperty("browser_download_url").GetString()!;

var bytes = await http.GetByteArrayAsync(installerUrl);
await File.WriteAllBytesAsync(installerPath, bytes);

// 2. Setup ETW tracking structures
var trackedPids = new ConcurrentDictionary<int, byte>();
var handleToPath = new ConcurrentDictionary<(int Pid, ulong Handle), string>();
var rawEvents = new ConcurrentQueue<(string Action, string Path, string ValueName)>();
const string sessionName = "InstallerRegistryMonitorSession";

TraceEventSession.GetActiveSession(sessionName)?.Dispose();
using var session = new TraceEventSession(sessionName);
session.EnableKernelProvider(
    KernelTraceEventParser.Keywords.Process |
    KernelTraceEventParser.Keywords.Registry
);

// Helper to resolve full path using parent KeyHandle if KeyName is relative
string ResolvePath(int pid, ulong keyHandle, string keyName)
{
    if (keyName.StartsWith(@"\REGISTRY\", StringComparison.OrdinalIgnoreCase))
        return NormalizeNtPath(keyName);

    if (keyHandle != 0 && handleToPath.TryGetValue((pid, keyHandle), out var basePath))
    {
        return string.IsNullOrEmpty(keyName) ? basePath : $"{basePath}\\{keyName}";
    }
    return NormalizeNtPath(keyName);
}

static string NormalizeNtPath(string ntPath)
{
    if (ntPath.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        return "HKLM\\" + ntPath[@"\REGISTRY\MACHINE\".Length..];
    if (ntPath.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
    {
        var rest = ntPath[@"\REGISTRY\USER\".Length..];
        var slash = rest.IndexOf('\\');
        return slash > 0 ? "HKCU" + rest[slash..] : "HKCU";
    }
    return ntPath;
}

// Track process tree
session.Source.Kernel.ProcessStart += data =>
{
    if (trackedPids.ContainsKey(data.ParentID) ||
        data.ImageFileName.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
    {
        trackedPids.TryAdd(data.ProcessID, 0);
    }
};

// Track opened/created handles so SET VALUE knows its full key path
session.Source.Kernel.RegistryOpen += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID) && data.Status == 0)
        handleToPath[(data.ProcessID, data.KeyHandle)] = ResolvePath(data.ProcessID, 0, data.KeyName);
};

session.Source.Kernel.RegistryCreate += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID) && data.Status == 0)
    {
        var fullPath = ResolvePath(data.ProcessID, 0, data.KeyName);
        handleToPath[(data.ProcessID, data.KeyHandle)] = fullPath;
        rawEvents.Enqueue(("CREATE KEY", fullPath, ""));
    }
};

session.Source.Kernel.RegistryClose += data =>
{
    handleToPath.TryRemove((data.ProcessID, data.KeyHandle), out _);
};

session.Source.Kernel.RegistrySetValue += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID) && data.Status == 0)
    {
        var fullPath = ResolvePath(data.ProcessID, data.KeyHandle, data.KeyName);
        rawEvents.Enqueue(("SET VALUE", fullPath, data.ValueName));
    }
};

session.Source.Kernel.RegistryDelete += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID) && data.Status == 0)
    {
        var fullPath = ResolvePath(data.ProcessID, data.KeyHandle, data.KeyName);
        rawEvents.Enqueue(("DELETE KEY", fullPath, ""));
    }
};

session.Source.Kernel.RegistryDeleteValue += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID) && data.Status == 0)
    {
        var fullPath = ResolvePath(data.ProcessID, data.KeyHandle, data.KeyName);
        rawEvents.Enqueue(("DELETE VALUE", fullPath, data.ValueName));
    }
};

var etwTask = Task.Run(() => session.Source.Process());
await Task.Delay(500);

// 3. Run installer
var process = Process.Start(new ProcessStartInfo
{
    FileName = Path.GetFullPath(installerPath),
    Arguments = "/S",
    UseShellExecute = false
}) ?? throw new Exception("Failed to start installer.");

trackedPids.TryAdd(process.Id, 0);
await process.WaitForExitAsync();

await Task.Delay(1000);
session.Stop();
await etwTask;

// 4. Read final written values from Registry and build chronological report
var report = new StringBuilder();
report.AppendLine("==========================================");
report.AppendLine("      EXACT PROCESS REGISTRY REPORT");
report.AppendLine("==========================================");

foreach (var (action, path, valName) in rawEvents.Distinct())
{
    if (action == "SET VALUE")
    {
        var displayName = string.IsNullOrEmpty(valName) ? "(Default)" : valName;
        var dataStr = ReadLiveRegistryValue(path, valName);
        report.AppendLine($"[SET VALUE]    {path} -> {displayName} = {dataStr}");
    }
    else if (action == "DELETE VALUE")
    {
        var displayName = string.IsNullOrEmpty(valName) ? "(Default)" : valName;
        report.AppendLine($"[DELETE VALUE] {path} -> {displayName}");
    }
    else
    {
        report.AppendLine($"[{action,-12}] {path}");
    }
}

await File.WriteAllTextAsync(diffPath, report.ToString());
Console.WriteLine(report.ToString());

static string ReadLiveRegistryValue(string normalizedPath, string valueName)
{
    try
    {
        RegistryKey? root = null;
        string subPath;

        if (normalizedPath.StartsWith("HKLM\\", StringComparison.OrdinalIgnoreCase))
        {
            root = Registry.LocalMachine;
            subPath = normalizedPath["HKLM\\".Length..];
        }
        else if (normalizedPath.StartsWith("HKCU\\", StringComparison.OrdinalIgnoreCase))
        {
            root = Registry.CurrentUser;
            subPath = normalizedPath["HKCU\\".Length..];
        }
        else return "<unknown root>";

        using var key = root.OpenSubKey(subPath);
        if (key == null) return "<key not found>";

        var kind = key.GetValueKind(valueName);
        var val = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);

        return val switch
        {
            byte[] b => $"({kind}) {Convert.ToHexString(b)}",
            string[] s => $"({kind}) {JsonSerializer.Serialize(s)}",
            _ => $"({kind}) {val}"
        };
    }
    catch
    {
        return "<unreadable>";
    }
}