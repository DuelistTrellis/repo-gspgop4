/*
    Copyright (C) 2021 CodeStrikers.org
    This file is part of MeruDevTools.
    MeruDevTools is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.
    MeruDevTools is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.
    You should have received a copy of the GNU General Public License
    along with MeruDevTools.  If not, see <http://www.gnu.org/licenses/>.
*/

using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace MeruDevTools.GUI.Dialogs
{
    // Runs the runtime VM-devirtualization pipeline against a .NET Reactor 7.5 "437E017E" VM-protected
    // target entirely from the GUI (mirrors run-devirt.ps1):
    //   1. vmtrace: execute the target and dump the live mapped VM image + opcode table
    //   2. vmtrace --costura: extract the Costura.Fody-embedded dependencies (ilverify refs)
    //   3. vmanalyzer devirt: lower the VM bytecode back to verifiable CIL, write back the methods
    //      that pass ilverify and emit a report.
    //   4. ilspycmd: decompile the devirtualized assembly to C#.
    //   5. csstruct: post-decompile structuring that reduces ILSpy's label-goto soup.
    // The static reverse-engineering artifacts (vm-analysis\*.tsv) and the tools are located next
    // to the GUI (shipped by the build) with a dev-tree fallback.
    public sealed class VmDevirtDialog : Form
    {
        private static readonly Color Bg = Color.FromArgb(23, 23, 23);
        private static readonly Color Panel = Color.FromArgb(30, 30, 30);
        private static readonly Color Fg = Color.Silver;
        private static readonly Color Accent = Color.FromArgb(200, 60, 60);

        private static readonly string[] RequiredArtifacts =
        {
            "handler_semantics.tsv", "handler_deltas.tsv", "opcode_table.tsv", "handlers.tsv", "methodids.tsv"
        };

        private readonly string _target;

        private TextBox _log;
        private Button _run;
        private NumericUpDown _budget;
        private CheckBox _eh;
        private CheckBox _maxClean;
        private CheckBox _runDeobf;
        private CheckBox _structure;

        public string DevirtOutputPath { get; private set; }
        public string DecompiledCsPath { get; private set; }
        public string StructuredCsPath { get; private set; }
        public bool RunDeobfAfter => _runDeobf.Checked;

        public VmDevirtDialog(string targetPath)
        {
            _target = targetPath;
            BuildUi();
        }

        private void BuildUi()
        {
            Text = "VM Devirtualize";
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ClientSize = new Size(720, 520);
            BackColor = Bg;
            ForeColor = Fg;
            Font = new Font("Segoe UI", 8.5f);

            var warn = new Label
            {
                Text = "WARNING: devirtualization DUMPS the live VM image, which RUNS the target executable " +
                       "(still protected). Only do this in an isolated VM. Keep the target's dependency DLLs next to it.",
                ForeColor = Color.DarkGoldenrod,
                Location = new Point(12, 10),
                Size = new Size(696, 40)
            };

            var lblTarget = new Label
            {
                Text = "Target: " + _target,
                AutoEllipsis = true,
                Location = new Point(12, 54),
                Size = new Size(696, 18)
            };

            var lblBudget = new Label { Text = "Trace budget (sec):", Location = new Point(12, 84), Size = new Size(120, 20) };
            _budget = new NumericUpDown
            {
                Location = new Point(136, 82),
                Size = new Size(80, 22),
                Minimum = 5,
                Maximum = 3600,
                Value = 30,
                BackColor = Panel,
                ForeColor = Fg
            };

            _eh = new CheckBox
            {
                Text = "Reconstruct exception handlers (VM_EH)",
                Location = new Point(240, 82),
                Size = new Size(260, 22),
                Checked = true,
                ForeColor = Fg
            };

            _maxClean = new CheckBox
            {
                Text = "Min-goto cleanup (copyprop + algebra + rebind + SCCP + clean-args + non-VM)",
                Location = new Point(12, 108),
                Size = new Size(486, 22),
                Checked = true,
                ForeColor = Fg
            };

            _runDeobf = new CheckBox
            {
                Text = "Run full deobfuscation after devirt",
                Location = new Point(504, 82),
                Size = new Size(206, 22),
                Checked = false,
                ForeColor = Fg
            };

            _structure = new CheckBox
            {
                Text = "Decompile to C# + structure (ilspycmd + csstruct)",
                Location = new Point(504, 108),
                Size = new Size(206, 34),
                Checked = true,
                ForeColor = Fg
            };

            _run = MkButton("Devirtualize", 12, 134, async b => await RunPipeline());
            _run.Size = new Size(204, 34);
            _run.BackColor = Accent;
            _run.ForeColor = Color.White;

            _log = new TextBox
            {
                Location = new Point(12, 176),
                Size = new Size(696, 332),
                BackColor = Panel,
                ForeColor = Fg,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BorderStyle = BorderStyle.FixedSingle,
                Font = new Font("Consolas", 8.5f)
            };

            Controls.AddRange(new Control[] { warn, lblTarget, lblBudget, _budget, _eh, _maxClean, _runDeobf, _structure, _run, _log });
        }

        private Button MkButton(string text, int x, int y, Action<Button> onClick)
        {
            var b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(204, 28),
                FlatStyle = FlatStyle.Flat,
                BackColor = Panel,
                ForeColor = Fg
            };
            b.FlatAppearance.BorderColor = Color.FromArgb(60, 60, 60);
            b.Click += (_, _) => onClick(b);
            return b;
        }

        private async Task RunPipeline()
        {
            var startup = Application.StartupPath;
            var vmtrace = FindFile(startup, "vmtrace.exe", new[] { @"bin\Release\net48\vmtrace.exe" });
            var analysisDir = FindAnalysisDir(startup);
            var (vaExe, vaDll) = FindVmAnalyzer(startup);
            var dotnet = FindDotnet();

            if (vmtrace == null)
            {
                MsgBox.Show("vmtrace.exe not found next to the application.", "VM Devirtualize",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
                return;
            }

            if (analysisDir == null)
            {
                MsgBox.Show("VM analysis artifacts (vm-analysis\\*.tsv) not found. Expected next to the application " +
                            "in a 'vm-analysis' folder.", "VM Devirtualize",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
                return;
            }

            if (vaExe == null && vaDll == null)
            {
                MsgBox.Show("vmanalyzer not found (expected 'vmanalyzer\\vmanalyzer.exe' next to the application).",
                    "VM Devirtualize", MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
                return;
            }

            if (MsgBox.Show(
                    $"This will EXECUTE the target ({Path.GetFileName(_target)}) to dump the live VM image. " +
                    "Run only in an isolated VM. Continue?",
                    "Confirm", MsgBox.MsgButtons.YesNo, MsgBox.MsgIcon.Warning, this) != DialogResult.Yes)
                return;

            SetBusy(true);
            _log.Clear();

            var targetFull = Path.GetFullPath(_target);
            var dir = Path.GetDirectoryName(targetFull) ?? startup;
            var work = Path.Combine(dir, "meru-devirt-work");
            Directory.CreateDirectory(work);
            var optab = Path.Combine(work, "optable.tsv");
            var image = optab + ".image.bin";
            var deps = Path.Combine(work, "deps");
            var outAsm = Path.Combine(dir,
                Path.GetFileNameWithoutExtension(targetFull) + "_devirt" + Path.GetExtension(targetFull));

            try
            {
                // Prefer the framework-dependent dll via the dotnet muxer (works when the .NET runtime
                // lives in a non-default path); fall back to the self-locating apphost exe.
                var useDotnet = vaDll != null && dotnet != null;
                Log("[*] Tools:");
                Log("      vmtrace    : " + vmtrace);
                Log("      vmanalyzer : " + (useDotnet ? $"\"{dotnet}\" \"{vaDll}\"" : vaExe ?? "dotnet " + vaDll));
                Log("      vm-analysis: " + analysisDir);
                Log("");

                Log($"[1/3] Dumping live VM image (executes target, budget {(int)_budget.Value}s)...");
                var t1 = await Task.Run(() => RunProcess(vmtrace,
                    $"\"{targetFull}\" \"{optab}\" {(int)_budget.Value}", dir, null));
                if (!File.Exists(image))
                {
                    Log("[!] Image dump failed (no .image.bin produced). exit=" + t1);
                    SetBusy(false);
                    return;
                }

                Log("[2/3] Extracting Costura-embedded dependencies...");
                Directory.CreateDirectory(deps);
                await Task.Run(() => RunProcess(vmtrace,
                    $"\"{targetFull}\" \"{optab}\" --costura \"{deps}\"", dir, null));

                Log("[3/3] Devirtualizing (lower VM bytecode -> CIL, verify with ilverify)...");
                var env = new System.Collections.Generic.Dictionary<string, string>
                {
                    ["VM_SEMANTICS"] = Path.Combine(analysisDir, "handler_semantics.tsv"),
                    ["VM_DELTAS"] = Path.Combine(analysisDir, "handler_deltas.tsv"),
                    ["VM_EXTRA_REFS"] = deps
                };
                if (_eh.Checked) env["VM_EH"] = "1";
                // The DEFLATTEN/FOLD/COALESCE/UNFLATTEN/STRUCTURE passes were measured to REGRESS the
                // final ILSpy label-goto count (they reshape the CIL away from the compiler patterns
                // ILSpy's structurer recognises). Always clear them so the GUI reproduces the proven
                // min-goto config independent of the ambient environment.
                env["VM_DEFLATTEN"] = null;
                env["VM_FOLD"] = null;
                env["VM_COALESCE"] = null;
                env["VM_UNFLATTEN"] = null;
                env["VM_STRUCTURE"] = null;
                // Min-goto cleanup: the proven sound pipeline that yields the minimum goto at 569/569
                // (each phase trace-equiv and/or per-method ilverify gated; any regressing method
                // reverts to its VM stub).
                if (_maxClean.Checked)
                {
                    env["VM_CLEAN_ARGS"] = "1";
                    env["VM_COPYPROP"] = "1";
                    env["VM_ALGEBRA"] = "1";
                    env["VM_REBIND"] = "1";
                    env["VM_SCCP"] = "1";
                    // Clean the non-VM methods too: .NET Reactor control-flow-flattens the whole assembly, but
                    // only the VM-virtualised methods go through the devirt loop. This applies the same sound
                    // cleanup (SCCP opaque-predicate folding + dead code) to every other flattened method,
                    // ilverify-gated per method, which is what dissolves most of the residual goto soup.
                    env["VM_CLEAN_NONVM"] = "1";
                    // Exception-dispatch trace model (Phase 2.4) only matters when EH is reconstructed.
                    if (_eh.Checked)
                    {
                        env["VM_EH_REGIONS"] = "1";
                        env["VM_TRACE_EH"] = "1";
                        env["VM_TRACE_EH_LIFT"] = "1";
                    }
                }

                var devirtArgs = $"devirt \"{image}\" " +
                                 $"\"{Path.Combine(analysisDir, "opcode_table.tsv")}\" " +
                                 $"\"{Path.Combine(analysisDir, "handlers.tsv")}\" " +
                                 $"\"{Path.Combine(analysisDir, "methodids.tsv")}\" " +
                                 $"\"{targetFull}\" \"{outAsm}\"";

                int exit;
                if (useDotnet)
                    exit = await Task.Run(() => RunProcess(dotnet, $"\"{vaDll}\" " + devirtArgs, dir, env));
                else if (vaExe != null)
                    exit = await Task.Run(() => RunProcess(vaExe, devirtArgs, dir, env));
                else
                    exit = await Task.Run(() => RunProcess("dotnet", $"\"{vaDll}\" " + devirtArgs, dir, env));

                var report = outAsm + ".devirt-report.tsv";
                if (!File.Exists(outAsm))
                {
                    Log("[!] Devirtualization failed (no output produced). exit=" + exit);
                    SetBusy(false);
                    return;
                }

                SummarizeReport(report);
                DevirtOutputPath = outAsm;
                Log("");
                Log("[*] Devirtualized assembly: " + outAsm);

                var summary = "Devirtualization complete.\r\nAssembly: " + outAsm;
                if (_structure.Checked)
                    summary = await DecompileAndStructure(outAsm, dir, dotnet, startup) ?? summary;

                MsgBox.Show(summary, "VM Devirtualize",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Info, this);
                DialogResult = DialogResult.OK;
                Close();
            }
            catch (Exception ex)
            {
                Log("[!] Error: " + ex.Message);
                SetBusy(false);
            }
        }

        // Steps 4-5: decompile the devirt assembly to C# (ilspycmd) then structure it (csstruct).
        // Returns a summary string (with goto before/after) or null to fall back to the default summary.
        private async Task<string> DecompileAndStructure(string outAsm, string dir, string dotnet, string startup)
        {
            var ilspy = FindIlspy();
            if (ilspy == null)
            {
                Log("[!] ilspycmd not found. Install with: dotnet tool install -g ilspycmd");
                Log("    Skipping decompile/structure; the devirtualized assembly is still produced.");
                return null;
            }

            var decompiled = Path.Combine(dir, Path.GetFileNameWithoutExtension(outAsm) + ".cs");
            Log("");
            Log("[4/5] Decompiling to C# (ilspycmd)...");
            await Task.Run(() => RunProcessToFile(ilspy, $"\"{outAsm}\"", dir, decompiled));
            if (!File.Exists(decompiled))
            {
                Log("[!] Decompilation failed (no .cs produced).");
                return null;
            }

            DecompiledCsPath = decompiled;
            var gotoBefore = CountGotos(decompiled);
            Log($"      decompiled: {decompiled}  (label-goto: {gotoBefore})");

            var csstruct = FindCsstruct(startup);
            if (csstruct == null || dotnet == null)
            {
                Log("[!] csstruct.dll not found next to the application; skipping structuring.");
                return $"Devirtualization + decompilation complete.\r\nAssembly: {outAsm}\r\nC#: {decompiled}\r\nlabel-goto: {gotoBefore}";
            }

            var structured = Path.Combine(dir, Path.GetFileNameWithoutExtension(outAsm) + ".structured.cs");
            Log("[5/5] Structuring C# (csstruct, goto reduction)...");
            await Task.Run(() => RunProcess(dotnet, $"\"{csstruct}\" \"{decompiled}\" \"{structured}\"", dir, null));
            if (!File.Exists(structured))
            {
                Log("[!] Structuring failed (no .structured.cs produced).");
                return $"Devirtualization + decompilation complete.\r\nAssembly: {outAsm}\r\nC#: {decompiled}\r\nlabel-goto: {gotoBefore}";
            }

            StructuredCsPath = structured;
            var gotoAfter = CountGotos(structured);
            Log("");
            Log($"[*] Done. goto: {gotoBefore} -> {gotoAfter}");
            Log("      structured C#: " + structured);
            return $"Pipeline complete.\r\nAssembly: {outAsm}\r\nStructured C#: {structured}\r\n\r\nlabel-goto: {gotoBefore} -> {gotoAfter}";
        }

        private static int CountGotos(string csFile)
        {
            try
            {
                var rx = new Regex(@"goto [A-Za-z_][A-Za-z0-9_]*;");
                return File.ReadLines(csFile).Count(rx.IsMatch);
            }
            catch { return -1; }
        }

        // ilspycmd is shipped as a dotnet global tool; locate it next to the app, then the user tools dir, then PATH.
        private static string FindIlspy()
        {
            var startup = Application.StartupPath;
            var local = Path.Combine(startup, "ilspycmd.exe");
            if (File.Exists(local)) return local;
            var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            var tool = Path.Combine(home, ".dotnet", "tools", "ilspycmd.exe");
            if (File.Exists(tool)) return tool;
            var path = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var seg in path.Split(';'))
            {
                if (string.IsNullOrWhiteSpace(seg)) continue;
                try
                {
                    var cand = Path.Combine(seg.Trim(), "ilspycmd.exe");
                    if (File.Exists(cand)) return cand;
                }
                catch { }
            }
            return null;
        }

        private static string FindCsstruct(string startup) => FindFile(startup, @"csstruct\csstruct.dll",
            new[]
            {
                @"tools\csstruct\bin\Release\net10.0\csstruct.dll",
                @"tools\csstruct\bin\Debug\net10.0\csstruct.dll"
            });

        // Runs a process capturing stdout to a file (used for ilspycmd, which writes the .cs to stdout).
        private int RunProcessToFile(string fileName, string args, string workingDir, string stdoutFile)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = args,
                WorkingDirectory = workingDir,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8
            };
            using var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
            using var writer = new StreamWriter(stdoutFile, false, new UTF8Encoding(false));
            long lines = 0;
            p.OutputDataReceived += (_, e) =>
            {
                if (e.Data == null) return;
                writer.WriteLine(e.Data);
                if (++lines % 2000 == 0) Log($"      ...decompiled {lines} lines");
            };
            p.ErrorDataReceived += (_, e) => { if (e.Data != null) Log("  ! " + e.Data); };
            p.Start();
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            p.WaitForExit();
            writer.Flush();
            return p.ExitCode;
        }

        private void SummarizeReport(string report)
        {
            if (!File.Exists(report))
                return;
            try
            {
                var lines = File.ReadAllLines(report);
                var verified = lines.Count(l => l.Contains("VERIFIED"));
                var lowered = lines.Count(l => l.Contains("LOWERED"));
                var failed = lines.Count(l => l.Contains("ILVERIFY_FAIL"));
                var skipped = lines.Count(l => l.Contains("SKIP_LOWER"));
                Log("");
                Log($"[=] Report: {verified} verified, {lowered} lowered, {failed} ilverify-fail, {skipped} skip-lower");
                Log("      " + report);
            }
            catch { }
        }

        // Locates a file next to the app, then via dev-tree fallbacks walking up from the app dir.
        private static string FindFile(string startup, string name, string[] relFallbacks)
        {
            var direct = Path.Combine(startup, name);
            if (File.Exists(direct)) return direct;
            var d = new DirectoryInfo(startup);
            for (var i = 0; i < 6 && d != null; i++, d = d.Parent)
                foreach (var rel in relFallbacks)
                {
                    var cand = Path.Combine(d.FullName, rel);
                    if (File.Exists(cand)) return cand;
                }
            return null;
        }

        private static string FindAnalysisDir(string startup)
        {
            bool HasAll(string dir) => Directory.Exists(dir) && RequiredArtifacts.All(a => File.Exists(Path.Combine(dir, a)));
            var direct = Path.Combine(startup, "vm-analysis");
            if (HasAll(direct)) return direct;
            var d = new DirectoryInfo(startup);
            for (var i = 0; i < 6 && d != null; i++, d = d.Parent)
            {
                var cand = Path.Combine(d.FullName, "vm-analysis");
                if (HasAll(cand)) return cand;
            }
            return null;
        }

        // Locates the dotnet muxer: DOTNET_ROOT, then well-known install paths, then PATH.
        private static string FindDotnet()
        {
            var root = Environment.GetEnvironmentVariable("DOTNET_ROOT");
            if (!string.IsNullOrEmpty(root))
            {
                var cand = Path.Combine(root, "dotnet.exe");
                if (File.Exists(cand)) return cand;
            }

            foreach (var p in new[]
                     {
                         @"C:\Program Files\dotnet\dotnet.exe",
                         @"C:\dotnet\dotnet.exe",
                         @"C:\Program Files (x86)\dotnet\dotnet.exe"
                     })
                if (File.Exists(p)) return p;

            var path = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var seg in path.Split(';'))
            {
                if (string.IsNullOrWhiteSpace(seg)) continue;
                try
                {
                    var cand = Path.Combine(seg.Trim(), "dotnet.exe");
                    if (File.Exists(cand)) return cand;
                }
                catch { }
            }
            return null;
        }

        private static (string exe, string dll) FindVmAnalyzer(string startup)
        {
            var exe = FindFile(startup, @"vmanalyzer\vmanalyzer.exe",
                new[] { @"va-build\bin\Release\net10.0\vmanalyzer.exe", @"va-build\bin\Debug\net10.0\vmanalyzer.exe" });
            var dll = FindFile(startup, @"vmanalyzer\vmanalyzer.dll",
                new[] { @"va-build\bin\Release\net10.0\vmanalyzer.dll", @"va-build\bin\Debug\net10.0\vmanalyzer.dll" });
            return (exe, dll);
        }

        private int RunProcess(string fileName, string args, string workingDir,
            System.Collections.Generic.IDictionary<string, string> env)
        {
            var psi = new ProcessStartInfo
            {
                FileName = fileName,
                Arguments = args,
                WorkingDirectory = workingDir,
                CreateNoWindow = true,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8
            };
            if (env != null)
                foreach (var kv in env)
                    psi.EnvironmentVariables[kv.Key] = kv.Value;
            using var p = new Process { StartInfo = psi, EnableRaisingEvents = true };
            p.OutputDataReceived += (_, e) => { if (e.Data != null) Log("  " + e.Data); };
            p.ErrorDataReceived += (_, e) => { if (e.Data != null) Log("  ! " + e.Data); };
            p.Start();
            p.BeginOutputReadLine();
            p.BeginErrorReadLine();
            p.WaitForExit();
            return p.ExitCode;
        }

        private void SetBusy(bool busy)
        {
            if (InvokeRequired) { BeginInvoke((Action)(() => SetBusy(busy))); return; }
            _run.Enabled = !busy;
            _budget.Enabled = _eh.Enabled = _runDeobf.Enabled = _structure.Enabled = !busy;
            _run.Text = busy ? "Working..." : "Devirtualize";
        }

        private void Log(string text)
        {
            if (_log.InvokeRequired) { _log.BeginInvoke((Action)(() => Log(text))); return; }
            _log.AppendText(text + "\r\n");
        }
    }
}
