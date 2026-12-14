
using Microsoft.Win32;
using System.Diagnostics;
using System.Text;
using System.Text.Json;

const string installerUrl =
    "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-x64.exe";

const string installerPath = "7zip-installer.exe";

var outputDirectory = Path.Combine(
    Environment.CurrentDirectory,
    "registry-inventory"
);

Directory.CreateDirectory(outputDirectory);

var beforePath = Path.Combine(outputDirectory, "before.json");
var afterPath = Path.Combine(outputDirectory, "after.json");
var diffPath = Path.Combine(outputDirectory, "changes.txt");

var roots = Enum.GetValues<RegistryHive>()
    .Where(hive => hive != RegistryHive.PerformanceData)
    .ToArray();

var views = Enum.GetValues<RegistryView>()
    .Where(view => view != RegistryView.Default)
    .ToArray();

Console.WriteLine("Downloading 7-Zip...");

using (var http = new HttpClient())
{
    var bytes = await http.GetByteArrayAsync(installerUrl);
    await File.WriteAllBytesAsync(installerPath, bytes);
}

Console.WriteLine("Download completed.");

Console.WriteLine("\nTaking BEFORE snapshot...");

var before = TakeSnapshot();

await File.WriteAllTextAsync(
    beforePath,
    JsonSerializer.Serialize(before, new JsonSerializerOptions
    {
        WriteIndented = true
    })
);

Console.WriteLine($"Captured {before.Count:N0} registry entries.");

Console.WriteLine("\nInstalling 7-Zip...");

var process = Process.Start(new ProcessStartInfo
{
    FileName = Path.GetFullPath(installerPath),
    Arguments = "/S",
    UseShellExecute = true,
    Verb = "runas"
}) ?? throw new Exception("Failed to start installer.");

await process.WaitForExitAsync();

Console.WriteLine($"Installer exit code: {process.ExitCode}");

if (process.ExitCode != 0)
{
    throw new Exception("7-Zip installation failed.");
}

Console.WriteLine("\nTaking AFTER snapshot...");

var after = TakeSnapshot();

await File.WriteAllTextAsync(
    afterPath,
    JsonSerializer.Serialize(after, new JsonSerializerOptions
    {
        WriteIndented = true
    })
);

Console.WriteLine($"Captured {after.Count:N0} registry entries.");

Console.WriteLine("\nComparing snapshots...");

var added = after.Keys.Except(before.Keys).ToList();

var deleted = before.Keys.Except(after.Keys).ToList();

var modified = before.Keys
    .Intersect(after.Keys)
    .Where(key => before[key] != after[key])
    .ToList();

var report = new StringBuilder();

report.AppendLine("==========================================");
report.AppendLine("          REGISTRY CHANGE REPORT");
report.AppendLine("==========================================");

report.AppendLine($"\nAdded: {added.Count}");
report.AppendLine($"Modified: {modified.Count}");
report.AppendLine($"Deleted: {deleted.Count}");

report.AppendLine("\n========== ADDED ==========");

foreach (var key in added)
{
    report.AppendLine($"+ {key}");
    report.AppendLine($"  {after[key]}");
}

report.AppendLine("\n========== MODIFIED ==========");

foreach (var key in modified)
{
    report.AppendLine($"~ {key}");
    report.AppendLine($"  BEFORE: {before[key]}");
    report.AppendLine($"  AFTER:  {after[key]}");
}

report.AppendLine("\n========== DELETED ==========");

foreach (var key in deleted)
{
    report.AppendLine($"- {key}");
    report.AppendLine($"  {before[key]}");
}

await File.WriteAllTextAsync(diffPath, report.ToString());

Console.WriteLine(report.ToString());

Console.WriteLine("\n==========================================");
Console.WriteLine("INVENTORY COMPLETED");
Console.WriteLine($"Report: {diffPath}");
Console.WriteLine("==========================================");


Dictionary<string, string> TakeSnapshot()
{
    var snapshot = new Dictionary<string, string>(
        StringComparer.OrdinalIgnoreCase
    );

    foreach (var hive in roots)
    {
        foreach (var view in views)
        {
            var prefix = $"{hive} [{view}]";

            Console.WriteLine($"Scanning {prefix}...");

            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);

                ScanKey(baseKey, prefix, snapshot);
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[ERROR] {prefix}: {ex.Message}");
            }
        }
    }

    return snapshot;
}


void ScanKey(
    RegistryKey key,
    string path,
    Dictionary<string, string> snapshot)
{
    try
    {
        // Record the key itself.
        snapshot[$"{path}\\[KEY]"] = "EXISTS";

        foreach (var valueName in key.GetValueNames())
        {
            try
            {
                var kind = key.GetValueKind(valueName);

                var value = key.GetValue(
                    valueName,
                    null,
                    RegistryValueOptions.DoNotExpandEnvironmentNames
                );

                var formattedValue = value switch
                {
                    byte[] bytes => Convert.ToBase64String(bytes),
                    string[] strings => JsonSerializer.Serialize(strings),
                    _ => Convert.ToString(value) ?? ""
                };

                var name = string.IsNullOrEmpty(valueName)
                    ? "(Default)"
                    : valueName;

                snapshot[$"{path}\\[VALUE] {name}"] =
                    $"{kind}: {formattedValue}";
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"[VALUE ERROR] {path}\\{valueName}: {ex.Message}"
                );
            }
        }

        foreach (var subKeyName in key.GetSubKeyNames())
        {
            try
            {
                using var child = key.OpenSubKey(subKeyName);

                if (child != null)
                {
                    ScanKey(
                        child,
                        $"{path}\\{subKeyName}",
                        snapshot
                    );
                }
            }
            catch (Exception ex)
            {
                Console.WriteLine(
                    $"[SUBKEY ERROR] {path}\\{subKeyName}: {ex.Message}"
                );
            }
        }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[KEY ERROR] {path}: {ex.Message}");
    }
}
