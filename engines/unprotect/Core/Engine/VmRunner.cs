using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;

namespace MeruDevTools.Core.Engine
{
    // Bridges to the VM devirtualizers that ship as sibling executables in the shared bin:
    //   - vmanalyzer.exe                : our VMProtect (.NET) static devirtualizer (primary)
    //   - VMProtectDevirtualizer.exe    : alternative VMProtect (.NET) static devirtualizer (vendored de4vmp)
    //   - eaz/EazfuscatorVmDevirtualizer.exe : Eazfuscator.NET VM static devirtualizer (vendored EazyDevirt,
    //                          isolated output dir because it carries a different AsmResolver version)
    // They run as separate processes (the GUI is net48 while these target net8/net10), matching how the
    // tool already launches its net10 helpers.
    public static class VmRunner
    {
        public static bool DevirtualizeVmProtect(string inputPath, ICollection<string> log)
            => RunTool("VMProtectDevirtualizer.exe", $"\"{inputPath}\"", log);

        public static bool DevirtualizeReactorVm(string inputPath, ICollection<string> log)
            => RunTool("vmanalyzer.exe", $"\"{inputPath}\"", log);

        public static bool DevirtualizeEazfuscator(string inputPath, ICollection<string> log)
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(inputPath)) ?? ".";
            var outDir = Path.Combine(dir, "eazydevirt-output");
            return RunTool("EazfuscatorVmDevirtualizer.exe", $"\"{inputPath}\" \"{outDir}\"", log);
        }

        // VMAttack (vendored, modernized) — research devirtualizer for managed .NET VMs. vmType is one
        // of Eziriz | Eazfuscator | VmProtect | Autodetect.
        public static bool DevirtualizeWithVmAttack(string inputPath, string vmType, ICollection<string> log)
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(inputPath)) ?? ".";
            var name = Path.GetFileNameWithoutExtension(inputPath);
            var ext = Path.GetExtension(inputPath);
            var output = Path.Combine(dir, $"{name}-devirt{ext}");
            return RunTool("ManagedVmDevirtualizer.exe", $"\"{inputPath}\" \"{output}\" {vmType}", log);
        }

        // Venturi (vendored, modernized) — static KoiVM/EazVM/AgileVM call-handler hijacker/patcher.
        // mode is one of koivm | eazvm | agilevm | detect.
        public static bool HijackVmCalls(string inputPath, string mode, ICollection<string> log)
            => RunTool("VmCallHijacker.exe", $"\"{inputPath}\" {mode}", log);

        private static bool RunTool(string exeName, string args, ICollection<string> log)
        {
            var exe = LocateTool(exeName);
            if (exe == null)
            {
                log?.Add($"VM engine '{exeName}' not found next to the application.");
                return false;
            }

            var psi = new ProcessStartInfo
            {
                FileName = exe,
                Arguments = args,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                RedirectStandardInput = true,
                CreateNoWindow = true,
            };
            // Make orchestrated helpers take their non-interactive code paths (no prompts/ReadKey).
            psi.EnvironmentVariables["VMATTACK_NONINTERACTIVE"] = "1";

            using var process = Process.Start(psi);
            if (process == null)
            {
                log?.Add($"Failed to start '{exeName}'.");
                return false;
            }

            try { process.StandardInput.Close(); } catch { /* helper may not read stdin */ }

            var stdout = process.StandardOutput.ReadToEnd();
            var stderr = process.StandardError.ReadToEnd();
            process.WaitForExit();

            if (!string.IsNullOrWhiteSpace(stdout))
                foreach (var line in stdout.Split('\n'))
                    if (!string.IsNullOrWhiteSpace(line))
                        log?.Add(line.TrimEnd());
            if (!string.IsNullOrWhiteSpace(stderr))
                log?.Add(stderr.Trim());

            return process.ExitCode == 0;
        }

        private static string LocateTool(string exeName)
        {
            var baseDir = AppContext.BaseDirectory;
            var candidates = new List<string>
            {
                Path.Combine(baseDir, exeName),
                Path.Combine(baseDir, "..", "net10.0", exeName),
                Path.Combine(baseDir, "..", "..", "net10.0", exeName),
                Path.Combine(baseDir, "..", "eaz", exeName),
                Path.Combine(baseDir, "eaz", exeName),
                Path.Combine(baseDir, "..", "vmattack", exeName),
                Path.Combine(baseDir, "vmattack", exeName),
                Path.Combine(baseDir, "..", "venturi", exeName),
                Path.Combine(baseDir, "venturi", exeName),
            };

            // Also probe sibling net10.* and isolated 'eaz'/'vmattack' folders under the shared bin.
            var parent = Directory.GetParent(baseDir.TrimEnd(Path.DirectorySeparatorChar))?.FullName;
            if (parent != null && Directory.Exists(parent))
            {
                foreach (var dir in Directory.GetDirectories(parent, "net10*"))
                    candidates.Add(Path.Combine(dir, exeName));
                candidates.Add(Path.Combine(parent, "eaz", exeName));
                candidates.Add(Path.Combine(parent, "vmattack", exeName));
                candidates.Add(Path.Combine(parent, "venturi", exeName));
            }

            foreach (var candidate in candidates)
            {
                var full = Path.GetFullPath(candidate);
                if (File.Exists(full))
                    return full;
            }

            return null;
        }
    }
}
