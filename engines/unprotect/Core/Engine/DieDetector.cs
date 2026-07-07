using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;

namespace MeruDevTools.Core.Engine
{
    // One DIE detection entry (a single "values" item from the engine's JSON output).
    public sealed class DieDetection
    {
        public DieDetection(string type, string name, string version, string text)
        {
            Type = type;
            Name = name;
            Version = version;
            Text = text;
        }

        public string Type { get; }     // e.g. "protector", "packer", "compiler", "library", "linker"
        public string Name { get; }      // e.g. "VMProtect", ".NET Reactor", "Eazfuscator.NET"
        public string Version { get; }
        public string Text { get; }      // full DIE "string" field, e.g. "Protector: VMProtect(3.x)"

        public override string ToString() =>
            string.IsNullOrEmpty(Text) ? $"{Type}: {Name} {Version}".Trim() : Text;
    }

    public sealed class DieResult
    {
        public DieResult(bool ok, string fileType, IReadOnlyList<DieDetection> detections, string rawJson,
            string error)
        {
            Ok = ok;
            FileType = fileType;
            Detections = detections ?? new List<DieDetection>();
            RawJson = rawJson;
            Error = error;
        }

        public bool Ok { get; }
        public string FileType { get; }
        public IReadOnlyList<DieDetection> Detections { get; }
        public string RawJson { get; }
        public string Error { get; }
    }

    // Bridges to the native Detect It Easy engine (die.dll) via the bundled x64 DieScan helper, which
    // ships in bin/Release/die/ together with the signature database (db/). DIE gives the tool a broad,
    // updatable second opinion on packers/protectors/compilers on top of the dnlib routing detector.
    public static class DieDetector
    {
        public static bool IsAvailable => LocateDieScan() != null;

        public static DieResult Scan(string inputPath)
        {
            var exe = LocateDieScan();
            if (exe == null)
                return new DieResult(false, null, null, null,
                    "DIE engine (die/DieScan.exe) not found next to the application.");

            try
            {
                var psi = new ProcessStartInfo
                {
                    FileName = exe,
                    Arguments = $"\"{inputPath}\" --json",
                    UseShellExecute = false,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    CreateNoWindow = true,
                    StandardOutputEncoding = Encoding.UTF8,
                    StandardErrorEncoding = Encoding.UTF8,
                };

                using var process = Process.Start(psi);
                if (process == null)
                    return new DieResult(false, null, null, null, "Failed to start DieScan.exe.");

                var stdout = process.StandardOutput.ReadToEnd();
                var stderr = process.StandardError.ReadToEnd();
                process.WaitForExit();

                if (process.ExitCode != 0)
                    return new DieResult(false, null, null, stdout,
                        string.IsNullOrWhiteSpace(stderr) ? $"DieScan exit code {process.ExitCode}" : stderr.Trim());

                var (fileType, detections) = ParseJson(stdout);
                return new DieResult(true, fileType, detections, stdout, null);
            }
            catch (Exception ex)
            {
                return new DieResult(false, null, null, null, ex.Message);
            }
        }

        // Minimal, dependency-free parse of DIE's JSON: pull filetype and every {type,name,version,string}
        // entry under "values". DIE's schema is stable and shallow, so a targeted regex is enough and keeps
        // Core free of a JSON package on net48.
        private static (string fileType, List<DieDetection>) ParseJson(string json)
        {
            var detections = new List<DieDetection>();
            if (string.IsNullOrWhiteSpace(json))
                return (null, detections);

            string fileType = null;
            var ftMatch = Regex.Match(json, "\"filetype\"\\s*:\\s*\"(?<v>(?:\\\\.|[^\"\\\\])*)\"");
            if (ftMatch.Success)
                fileType = Unescape(ftMatch.Groups["v"].Value);

            // Each detection object has these four keys in this order in DIE's output.
            var rx = new Regex(
                "\\{\\s*\"info\"\\s*:\\s*\"(?:\\\\.|[^\"\\\\])*\"\\s*,\\s*" +
                "\"name\"\\s*:\\s*\"(?<name>(?:\\\\.|[^\"\\\\])*)\"\\s*,\\s*" +
                "\"string\"\\s*:\\s*\"(?<string>(?:\\\\.|[^\"\\\\])*)\"\\s*,\\s*" +
                "\"type\"\\s*:\\s*\"(?<type>(?:\\\\.|[^\"\\\\])*)\"\\s*,\\s*" +
                "\"version\"\\s*:\\s*\"(?<version>(?:\\\\.|[^\"\\\\])*)\"\\s*\\}",
                RegexOptions.Singleline);

            foreach (Match m in rx.Matches(json))
            {
                detections.Add(new DieDetection(
                    Unescape(m.Groups["type"].Value),
                    Unescape(m.Groups["name"].Value),
                    Unescape(m.Groups["version"].Value),
                    Unescape(m.Groups["string"].Value)));
            }

            return (fileType, detections);
        }

        private static string Unescape(string s)
        {
            if (string.IsNullOrEmpty(s))
                return s;
            return s.Replace("\\\"", "\"").Replace("\\\\", "\\").Replace("\\/", "/")
                    .Replace("\\n", "\n").Replace("\\r", "\r").Replace("\\t", "\t");
        }

        private static string LocateDieScan()
        {
            const string exeName = "DieScan.exe";
            var baseDir = AppContext.BaseDirectory;
            var candidates = new List<string>
            {
                Path.Combine(baseDir, "die", exeName),
                Path.Combine(baseDir, exeName),
                Path.Combine(baseDir, "..", "die", exeName),
                Path.Combine(baseDir, "..", "..", "die", exeName),
            };

            var parent = Directory.GetParent(baseDir.TrimEnd(Path.DirectorySeparatorChar))?.FullName;
            if (parent != null)
                candidates.Add(Path.Combine(parent, "die", exeName));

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
