using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Text;

const string installerUrl = "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe";
const string installerPath = "7zip-installer.exe";
var diffPath = Path.Combine(Environment.CurrentDirectory, "registry-inventory", "etw-changes.txt");
Directory.CreateDirectory(Path.GetDirectoryName(diffPath)!);

Console.WriteLine("Downloading 7-Zip...");
using (var http = new HttpClient())
{
    var bytes = await http.GetByteArrayAsync(installerUrl);
    await File.WriteAllBytesAsync(installerPath, bytes);
}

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