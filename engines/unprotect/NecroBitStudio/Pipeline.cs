using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace NecroBitStudio
{
    public sealed class PipelineOptions
    {
        public string TargetExe;
        public string WorkDir;
        public string RepoRoot;
        public bool ForceDecrypt;
        public int BudgetSec = 30;
        public bool RawLower;
        public bool BuildToolsFirst = true;
        public bool Structure = true;   // run csstruct after decompile
    }

    public sealed class PipelineResult
    {
        public string DevirtExe;
        public string DecompiledCs;
        public string StructuredCs;
        public int GotoBefore = -1;
        public int GotoAfter = -1;
        public string DevirtReport;
    }

    // Orchestrates the proven run-devirt.ps1 flow end-to-end:
    //   vmtrace (live image dump / force-decrypt) + costura deps
    //   -> vmanalyzer devirt (840/569 min-goto config)
    //   -> ilspycmd decompile to C#
    //   -> csstruct structure (goto reduction)
    public sealed class Pipeline
    {
        private readonly Action<string> _log;
        private readonly CancellationToken _ct;

        public Pipeline(Action<string> log, CancellationToken ct)
        {
            _log = log;
            _ct = ct;
        }

        public PipelineResult Run(PipelineOptions o)
        {
            var res = new PipelineResult();
            if (string.IsNullOrWhiteSpace(o.TargetExe) || !File.Exists(o.TargetExe))
                throw new FileNotFoundException("Target .exe not found", o.TargetExe);

            var root = o.RepoRoot ?? FindRepoRoot();
            if (root == null)
                throw new DirectoryNotFoundException(
                    "Could not locate repo root (NETReactorSlayer.sln). Set it in the Repo field.");
            Log($"repo root: {root}");

            var dotnet = FindDotnet();
            var work = string.IsNullOrWhiteSpace(o.WorkDir)
                ? Path.Combine(Path.GetDirectoryName(o.TargetExe), "necrobit-work")
                : o.WorkDir;
            Directory.CreateDirectory(work);
            Log($"work dir : {work}");

            var vmtraceProj = Path.Combine(root, "Modules", "Vmtrace", "vmtrace.csproj");
            var vmanProj = Path.Combine(root, "Modules", "Vmanalyzer", "vmanalyzer.csproj");
            var csstructProj = Path.Combine(root, "Modules", "Csstruct", "csstruct.csproj");
            if (o.BuildToolsFirst
                || LocateNewest(VmtraceCandidates(root)) == null
                || LocateNewest(VmanalyzerCandidates(root)) == null
                || (o.Structure && LocateNewest(CsstructCandidates(root)) == null))
            {
                Section("BUILD TOOLS");
                Exec(dotnet, $"build -c Release \"{vmtraceProj}\"", root, null);
                Exec(dotnet, $"build -c Release \"{vmanProj}\"", root, null);
                if (o.Structure) Exec(dotnet, $"build -c Release \"{csstructProj}\"", root, null);
            }
            var vmtraceExe = LocateNewest(VmtraceCandidates(root)) ?? throw new FileNotFoundException("vmtrace.exe not found (build failed?)");
            var vmanDll = LocateNewest(VmanalyzerCandidates(root)) ?? throw new FileNotFoundException("vmanalyzer.dll not found (build failed?)");
            var csstructDll = LocateNewest(CsstructCandidates(root));
            var ana = Path.Combine(root, "vm-analysis");
            Log($"vmtrace   : {vmtraceExe}");
            Log($"vmanalyzer: {vmanDll}");

            var optab = Path.Combine(work, "optable.tsv");
            var img = optab + ".image.bin";
            var deps = Path.Combine(work, "deps");

            Section("RUNTIME IMAGE + OPCODE-TABLE DUMP" + (o.ForceDecrypt ? " (FORCE-DECRYPT)" : " (EXECUTES TARGET)"));
            Log("WARNING: this step executes the still-protected target. Run only inside a disposable VM.");
            if (o.ForceDecrypt)
                Exec(vmtraceExe, $"\"{o.TargetExe}\" \"{optab}\" --force-decrypt \"{Path.Combine(ana, "methodids.tsv")}\"", root, null);
            else
                Exec(vmtraceExe, $"\"{o.TargetExe}\" \"{optab}\" {o.BudgetSec}", root, null);
            Require(img, "live image dump (vmtrace produced no image)");

            Section("EXTRACT COSTURA-EMBEDDED DEPS");
            Exec(vmtraceExe, $"\"{o.TargetExe}\" \"{optab}\" --costura \"{deps}\"", root, null);

            Section("DEVIRT (VM bytecode -> CIL)");
            var outAsm = Path.Combine(work,
                Path.GetFileNameWithoutExtension(o.TargetExe) + "_devirt" + Path.GetExtension(o.TargetExe));
            var env = new Dictionary<string, string>
            {
                ["VM_SEMANTICS"] = Path.Combine(ana, "handler_semantics.tsv"),
                ["VM_DELTAS"] = Path.Combine(ana, "handler_deltas.tsv"),
                ["VM_EXTRA_REFS"] = deps,
                // always clear the structural passes that REGRESS goto here
                ["VM_UNFLATTEN"] = null,
                ["VM_DEFLATTEN"] = null,
                ["VM_COALESCE"] = null,
                ["VM_FOLD"] = null,
                ["VM_STRUCTURE"] = null,
            };
            if (!o.RawLower)
            {
                env["VM_EH"] = "1"; env["VM_EH_REGIONS"] = "1";
                env["VM_CLEAN_ARGS"] = "1"; env["VM_COPYPROP"] = "1"; env["VM_ALGEBRA"] = "1";
                env["VM_REBIND"] = "1"; env["VM_SCCP"] = "1"; env["VM_CLEAN_NONVM"] = "1";
                Log("cleanup: VM_EH+COPYPROP+ALGEBRA+REBIND+SCCP+CLEAN_ARGS+CLEAN_NONVM (min-goto, 569/569)");
            }
            var devirtArgs = $"\"{vmanDll}\" devirt \"{img}\" \"{Path.Combine(ana, "opcode_table.tsv")}\" " +
                             $"\"{Path.Combine(ana, "handlers.tsv")}\" \"{Path.Combine(ana, "methodids.tsv")}\" " +
                             $"\"{o.TargetExe}\" \"{outAsm}\"";
            Exec(dotnet, devirtArgs, root, env);
            Require(outAsm, "devirt output assembly");
            res.DevirtExe = outAsm;
            res.DevirtReport = outAsm + ".devirt-report.tsv";
            Log($"devirt output: {outAsm}");

            Section("DECOMPILE (ilspycmd -> C#)");
            var decompiled = Path.Combine(work, Path.GetFileNameWithoutExtension(outAsm) + ".cs");
            var ilspy = FindIlspy();
            ExecToFile(ilspy.file, ilspy.argPrefix + $"\"{outAsm}\"", root, decompiled);
            Require(decompiled, "decompiled .cs (ilspycmd failed?)");
            res.DecompiledCs = decompiled;
            res.GotoBefore = CountGotos(decompiled);
            Log($"decompiled: {decompiled}  (label-goto: {res.GotoBefore})");

            if (o.Structure)
            {
                Section("STRUCTURE (csstruct -> fewer goto)");
                Require(csstructDll, "csstruct.dll (build failed?)");
                var structured = Path.Combine(work, Path.GetFileNameWithoutExtension(outAsm) + ".structured.cs");
                Exec(dotnet, $"\"{csstructDll}\" \"{decompiled}\" \"{structured}\"", root, null);
                Require(structured, "structured .cs (csstruct failed?)");
                res.StructuredCs = structured;
                res.GotoAfter = CountGotos(structured);
                Log($"structured: {structured}  (label-goto: {res.GotoAfter})");
            }

            Section("DONE");
            Log($"goto: {res.GotoBefore} -> {(res.GotoAfter < 0 ? res.GotoBefore : res.GotoAfter)}");
            return res;
        }

        // ---- helpers ----

        private void Section(string title) => Log($"\r\n========== {title} ==========");
        private void Log(string s) => _log(s);

        private static void Require(string path, string what)
        {
            if (!File.Exists(path) && !Directory.Exists(path))
                throw new FileNotFoundException($"Missing expected output: {what}", path);
        }

        public static string FindRepoRoot()
        {
            var dir = AppContext.BaseDirectory;
            for (var i = 0; i < 10 && dir != null; i++)
            {
                if (File.Exists(Path.Combine(dir, "MeruDevTools.slnx"))
                    || File.Exists(Path.Combine(dir, "NETReactorSlayer.sln"))) return dir;
                dir = Path.GetDirectoryName(dir.TrimEnd(Path.DirectorySeparatorChar));
            }
            return null;
        }

        private static string[] VmtraceCandidates(string root) => new[]
        {
            Path.Combine(root, "bin", "Release", "net48", "vmtrace.exe"),
            Path.Combine(root, "Modules", "Vmtrace", "bin", "Release", "net48", "vmtrace.exe"),
        };

        private static string[] VmanalyzerCandidates(string root) => new[]
        {
            Path.Combine(root, "bin", "Release", "net10.0", "vmanalyzer.dll"),
            Path.Combine(root, "Modules", "Vmanalyzer", "bin", "Release", "net10.0", "vmanalyzer.dll"),
            Path.Combine(root, "va-build", "bin", "Release", "net10.0", "vmanalyzer.dll"),
        };

        private static string[] CsstructCandidates(string root) => new[]
        {
            Path.Combine(root, "bin", "Release", "net10.0", "csstruct.dll"),
            Path.Combine(root, "Modules", "Csstruct", "bin", "Release", "net10.0", "csstruct.dll"),
        };

        // pick the most-recently-written existing candidate (the repo builds vmanalyzer to two dirs)
        private static string LocateNewest(string[] candidates)
        {
            string best = null;
            DateTime bestTime = DateTime.MinValue;
            foreach (var c in candidates)
            {
                if (!File.Exists(c)) continue;
                var t = File.GetLastWriteTimeUtc(c);
                if (t >= bestTime) { bestTime = t; best = c; }
            }
            return best;
        }

        private static string FindDotnet()
        {
            foreach (var cand in new[] { @"C:\dotnet\dotnet.exe", @"C:\Program Files\dotnet\dotnet.exe" })
                if (File.Exists(cand)) return cand;
            return "dotnet"; // rely on PATH
        }

        private static (string file, string argPrefix) FindIlspy()
        {
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var toolExe = Path.Combine(home, ".dotnet", "tools", "ilspycmd.exe");
            if (File.Exists(toolExe)) return (toolExe, "");
            return ("ilspycmd", ""); // rely on PATH
        }

        private static int CountGotos(string csFile)
        {
            try
            {
                var rx = new Regex(@"goto [A-Za-z_][A-Za-z0-9_]*;");
                var n = 0;
                foreach (var line in File.ReadLines(csFile))
                    if (rx.IsMatch(line)) n++;
                return n;
            }
            catch { return -1; }
        }

        private void Exec(string file, string args, string cwd, Dictionary<string, string> env)
            => RunProcess(file, args, cwd, env, null);

        private void ExecToFile(string file, string args, string cwd, string stdoutFile)
            => RunProcess(file, args, cwd, null, stdoutFile);

        private void RunProcess(string file, string args, string cwd, Dictionary<string, string> env, string stdoutFile)
        {
            _ct.ThrowIfCancellationRequested();
            Log($"$ {Path.GetFileName(file)} {args}");
            var psi = new ProcessStartInfo
            {
                FileName = file,
                Arguments = args,
                WorkingDirectory = cwd ?? Environment.CurrentDirectory,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            if (env != null)
                foreach (var kv in env)
                {
                    if (kv.Value == null) psi.Environment.Remove(kv.Key);
                    else psi.Environment[kv.Key] = kv.Value;
                }

            using var p = new Process { StartInfo = psi };
            StreamWriter outWriter = stdoutFile != null ? new StreamWriter(stdoutFile, false, new UTF8Encoding(false)) : null;
            long outLines = 0;
            p.OutputDataReceived += (_, e) =>
            {
                if (e.Data == null) return;
                if (outWriter != null)
                {
                    outWriter.WriteLine(e.Data);
                    if ((++outLines % 2000) == 0) Log($"   ...decompiled {outLines} lines");
                }
                else Log(e.Data);
            };
            p.ErrorDataReceived += (_, e) => { if (e.Data != null) Log(e.Data); };
            p.Start();
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();

            while (!p.WaitForExit(200))
            {
                if (_ct.IsCancellationRequested)
                {
                    try { p.Kill(true); } catch { }
                    outWriter?.Dispose();
                    throw new OperationCanceledException();
                }
            }
            p.WaitForExit();
            outWriter?.Flush();
            outWriter?.Dispose();
            if (p.ExitCode != 0)
                throw new Exception($"{Path.GetFileName(file)} exited with code {p.ExitCode}");
        }
    }
}
