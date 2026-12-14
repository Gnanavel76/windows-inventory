using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

const string installerUrl = "https://github.com";
const string installerPath = "7zip-installer.exe";

Console.WriteLine("Downloading 7-Zip...");
using (var http = new HttpClient())
{
    http.DefaultRequestHeaders.UserAgent.ParseAdd("RegistryMonitor/1.0");
    using var response = await http.GetAsync(installerUrl);
    response.EnsureSuccessStatusCode();

    var bytes = await response.Content.ReadAsByteArrayAsync();

    // Verify it is a valid Windows PE executable ("MZ" header)
    if (bytes.Length < 2 || bytes[0] != 0x4D || bytes[1] != 0x5A)
    {
        throw new InvalidOperationException(
            $"Downloaded file is not a valid Windows executable (received {bytes.Length} bytes)."
        );
    }

    await File.WriteAllBytesAsync(installerPath, bytes);
}

var diffPath = Path.Combine(Environment.CurrentDirectory, "registry-inventory", "etw-changes.txt");
Directory.CreateDirectory(Path.GetDirectoryName(diffPath)!);

var trackedPids = new ConcurrentDictionary<int, byte>();
var events = new ConcurrentBag<string>();
const string sessionName = "InstallerRegistryMonitorSession";

// Clean up any orphaned session from a previous crashed run
TraceEventSession.GetActiveSession(sessionName)?.Dispose();

using var session = new TraceEventSession(sessionName);
session.EnableKernelProvider(
    KernelTraceEventParser.Keywords.Process |
    KernelTraceEventParser.Keywords.Registry
);

// 1. Track child processes spawned by our installer
session.Source.Kernel.ProcessStart += data =>
{
    if (trackedPids.ContainsKey(data.ParentID))
    {
        trackedPids.TryAdd(data.ProcessID, 0);
        Console.WriteLine($"[PROCESS] Tracked child PID {data.ProcessID} ({data.ImageFileName})");
    }
};

// 2. Capture only registry mutations made by tracked PIDs
session.Source.Kernel.RegistryCreate += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID))
        events.Add($"[CREATE KEY]   {data.KeyName}");
};

session.Source.Kernel.RegistrySetValue += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID))
        events.Add($"[SET VALUE]    {data.KeyName} -> {data.ValueName}");
};

session.Source.Kernel.RegistryDelete += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID))
        events.Add($"[DELETE KEY]   {data.KeyName}");
};

session.Source.Kernel.RegistryDeleteValue += data =>
{
    if (trackedPids.ContainsKey(data.ProcessID))
        events.Add($"[DELETE VALUE] {data.KeyName} -> {data.ValueName}");
};

// Start listening on a background thread
var etwTask = Task.Run(() => session.Source.Process());

// Give the kernel provider a brief moment to initialize
await Task.Delay(500);

Console.WriteLine("\nStarting 7-Zip installer...");
var process = Process.Start(new ProcessStartInfo
{
    FileName = Path.GetFullPath(installerPath),
    Arguments = "/S",
    UseShellExecute = false
}) ?? throw new Exception("Failed to start installer.");

// Register the root installer PID immediately
trackedPids.TryAdd(process.Id, 0);
Console.WriteLine($"[PROCESS] Tracked root PID {process.Id}");

await process.WaitForExitAsync();

// Allow final buffered ETW events to flush before stopping
await Task.Delay(1000);
session.Stop();
await etwTask;

// Deduplicate and write report
var report = new StringBuilder();
report.AppendLine("==========================================");
report.AppendLine("      EXACT PROCESS REGISTRY REPORT");
report.AppendLine("==========================================");
foreach (var entry in events.Distinct())
{
    report.AppendLine(entry);
}

await File.WriteAllTextAsync(diffPath, report.ToString());
Console.WriteLine($"\nCaptured {events.Distinct().Count()} exact registry operations.");
Console.WriteLine($"Report saved to: {diffPath}");