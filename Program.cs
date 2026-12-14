
using System;
using System.IO;
using System.Collections.Generic;
using Microsoft.Win32;

Console.WriteLine("==========================================");
Console.WriteLine("             DRIVE INVENTORY");
Console.WriteLine("==========================================");

var drives = DriveInfo.GetDrives();

foreach (var drive in drives)
{
    Console.WriteLine();
    Console.WriteLine($"DRIVE: {drive.Name}");

    try
    {
        if (!drive.IsReady)
        {
            Console.WriteLine("Drive is not ready. Skipping.");
            continue;
        }

        Console.WriteLine($"Type: {drive.DriveType}");
        Console.WriteLine($"Format: {drive.DriveFormat}");
        Console.WriteLine($"Total Size: {drive.TotalSize:N0} bytes");
        Console.WriteLine($"Free Space: {drive.AvailableFreeSpace:N0} bytes");
        Console.WriteLine("Scanning...");

        // var directories = new Stack<string>();
        // directories.Push(drive.RootDirectory.FullName);

        // while (directories.Count > 0)
        // {
        //     var currentDirectory = directories.Pop();

        //     try
        //     {
        //         foreach (var entry in Directory.EnumerateFileSystemEntries(currentDirectory))
        //         {
        //             try
        //             {
        //                 var attributes = File.GetAttributes(entry);

        //                 if ((attributes & FileAttributes.Directory) != 0)
        //                 {
        //                     Console.WriteLine($"[DIR]  {entry}");

        //                     // Avoid junctions and symbolic-link loops.
        //                     if ((attributes & FileAttributes.ReparsePoint) == 0)
        //                     {
        //                         directories.Push(entry);
        //                     }
        //                 }
        //                 else
        //                 {
        //                     Console.WriteLine($"[FILE] {entry}");
        //                 }
        //             }
        //             catch (Exception ex)
        //             {
        //                 Console.WriteLine($"[ENTRY ERROR] {entry}: {ex.Message}");
        //             }
        //         }
        //     }
        //     catch (Exception ex)
        //     {
        //         Console.WriteLine($"[DIRECTORY ERROR] {currentDirectory}: {ex.Message}");
        //     }
        // }
    }
    catch (Exception ex)
    {
        Console.WriteLine($"[DRIVE ERROR] {drive.Name}: {ex.Message}");
    }
}

// ==========================================
// REGISTRY INVENTORY
// ==========================================

Console.WriteLine();
Console.WriteLine("==========================================");
Console.WriteLine("             REGISTRY INVENTORY");
Console.WriteLine("==========================================");

var hives = Enum.GetValues<RegistryHive>();
var views = Enum.GetValues<RegistryView>();

Console.WriteLine();
Console.WriteLine("Available Registry Hives:");

foreach (var hive in hives)
{
    Console.WriteLine($" - {hive}");
}

Console.WriteLine();
Console.WriteLine("Available Registry Views:");

foreach (var view in views)
{
    Console.WriteLine($" - {view}");
}

// Enumerate every discovered hive/view combination.
foreach (var hive in hives)
{
    foreach (var view in views)
    {
        Console.WriteLine();
        Console.WriteLine("==========================================");
        Console.WriteLine($"HIVE: {hive} | VIEW: {view}");
        Console.WriteLine("==========================================");

        RegistryKey? baseKey = null;

        try
        {
            baseKey = RegistryKey.OpenBaseKey(hive, view);

            var registryKeys = new Stack<RegistryKey>();
            registryKeys.Push(baseKey);

            while (registryKeys.Count > 0)
            {
                var currentKey = registryKeys.Pop();

                try
                {
                    Console.WriteLine();
                    Console.WriteLine($"[KEY] {currentKey.Name}");

                    // Print value names, not their actual contents.
                    foreach (var valueName in currentKey.GetValueNames())
                    {
                        Console.WriteLine(
                            string.IsNullOrEmpty(valueName)
                                ? "  [VALUE] (Default)"
                                : $"  [VALUE] {valueName}"
                        );
                    }

                    foreach (var subKeyName in currentKey.GetSubKeyNames())
                    {
                        try
                        {
                            var childKey = currentKey.OpenSubKey(subKeyName);

                            if (childKey != null)
                            {
                                registryKeys.Push(childKey);
                            }
                        }
                        catch (Exception ex)
                        {
                            Console.WriteLine(
                                $"[SUBKEY ERROR] {currentKey.Name}\\{subKeyName}: {ex.Message}"
                            );
                        }
                    }
                }
                catch (Exception ex)
                {
                    Console.WriteLine($"[KEY ERROR] {currentKey.Name}: {ex.Message}");
                }
                finally
                {
                    // The root key is disposed separately.
                    if (!ReferenceEquals(currentKey, baseKey))
                    {
                        currentKey.Dispose();
                    }
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[HIVE/VIEW ERROR] {hive} / {view}: {ex.Message}");
        }
        finally
        {
            baseKey?.Dispose();
        }
    }
}

Console.WriteLine();
Console.WriteLine("==========================================");
Console.WriteLine("INVENTORY COMPLETED");
Console.WriteLine("==========================================");
