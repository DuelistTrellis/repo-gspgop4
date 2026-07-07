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
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;
using dnlib.DotNet;

namespace MeruDevTools.GUI.Dialogs
{
    // Runs the NecroBit JIT-capture pipeline (tools/necrobit-jit-dump + necrobit-bake) against the
    // target so .NET Reactor's own JIT wrapper decrypts each selected method body at compile time;
    // the cleartext bodies are then baked back into a new assembly. The method list lets the user
    // pick exactly which methods to force-JIT (token allowlist passed to jithook via --tokens).
    public sealed class JitDecryptDialog : Form
    {
        private sealed class MethodEntry
        {
            public int Token;
            public string Display;
            public string Search;
            public override string ToString() => Display;
        }

        private static readonly Color Bg = Color.FromArgb(23, 23, 23);
        private static readonly Color Panel = Color.FromArgb(30, 30, 30);
        private static readonly Color Fg = Color.Silver;
        private static readonly Color Accent = Color.FromArgb(200, 60, 60);

        private readonly string _target;
        private readonly List<MethodEntry> _all = new();
        private readonly HashSet<int> _checked = new();

        private TextBox _filter;
        private CheckedListBox _list;
        private TextBox _log;
        private Button _run, _selAll, _selNone;
        private CheckBox _runDeobf;
        private CheckBox _stripAnti;
        private NumericUpDown _budget;
        private Label _count;
        private bool _suppressCheckEvent;

        public string BakedOutputPath { get; private set; }
        public bool RunDeobfAfter => _runDeobf.Checked;

        public JitDecryptDialog(string targetPath)
        {
            _target = targetPath;
            BuildUi();
            LoadMethods();
        }

        private void BuildUi()
        {
            Text = "JIT NecroBit Decrypt";
            StartPosition = FormStartPosition.CenterParent;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            MinimizeBox = false;
            ClientSize = new Size(720, 580);
            BackColor = Bg;
            ForeColor = Fg;
            Font = new Font("Segoe UI", 8.5f);

            var warn = new Label
            {
                Text = "WARNING: capturing decrypted bodies RUNS the target executable so the JIT can " +
                       "decrypt NecroBit. Only do this in an isolated VM. Keep the target's dependency " +
                       "DLLs next to it.",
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

            var lblFilter = new Label { Text = "Filter:", Location = new Point(12, 80), Size = new Size(44, 20) };
            _filter = new TextBox
            {
                Location = new Point(56, 78),
                Size = new Size(396, 22),
                BackColor = Panel,
                ForeColor = Fg,
                BorderStyle = BorderStyle.FixedSingle
            };
            _filter.TextChanged += (_, _) => PopulateList();

            _list = new CheckedListBox
            {
                Location = new Point(12, 106),
                Size = new Size(440, 312),
                BackColor = Panel,
                ForeColor = Fg,
                BorderStyle = BorderStyle.FixedSingle,
                CheckOnClick = true,
                IntegralHeight = false
            };
            _list.ItemCheck += List_ItemCheck;

            _count = new Label { Location = new Point(12, 422), Size = new Size(440, 18) };

            _selAll = MkButton("Select All (shown)", 462, 106, b => SetShown(true));
            _selNone = MkButton("Select None (shown)", 462, 140, b => SetShown(false));

            var lblBudget = new Label { Text = "Budget (sec / run):", Location = new Point(462, 184), Size = new Size(160, 18) };
            _budget = new NumericUpDown
            {
                Location = new Point(462, 204),
                Size = new Size(100, 22),
                Minimum = 10,
                Maximum = 3600,
                Value = 120,
                BackColor = Panel,
                ForeColor = Fg
            };

            _stripAnti = new CheckBox
            {
                Text = "Neutralize anti-debugger before capture",
                Location = new Point(462, 238),
                Size = new Size(246, 22),
                Checked = true,
                ForeColor = Fg
            };

            _runDeobf = new CheckBox
            {
                Text = "Run full deobfuscation after bake",
                Location = new Point(462, 262),
                Size = new Size(246, 22),
                Checked = true,
                ForeColor = Fg
            };

            _run = MkButton("Capture && Bake", 462, 290, async b => await RunPipeline());
            _run.Size = new Size(246, 40);
            _run.BackColor = Accent;
            _run.ForeColor = Color.White;

            _log = new TextBox
            {
                Location = new Point(12, 446),
                Size = new Size(696, 122),
                BackColor = Panel,
                ForeColor = Fg,
                Multiline = true,
                ReadOnly = true,
                ScrollBars = ScrollBars.Vertical,
                BorderStyle = BorderStyle.FixedSingle
            };

            Controls.AddRange(new Control[]
            {
                warn, lblTarget, lblFilter, _filter, _list, _count, _selAll, _selNone,
                lblBudget, _budget, _stripAnti, _runDeobf, _run, _log
            });
        }

        private Button MkButton(string text, int x, int y, Action<Button> onClick)
        {
            var b = new Button
            {
                Text = text,
                Location = new Point(x, y),
                Size = new Size(246, 28),
                FlatStyle = FlatStyle.Flat,
                BackColor = Panel,
                ForeColor = Fg
            };
            b.FlatAppearance.BorderColor = Color.FromArgb(60, 60, 60);
            b.Click += (_, _) => onClick(b);
            return b;
        }

        private void LoadMethods()
        {
            try
            {
                using var module = ModuleDefMD.Load(_target);
                foreach (var type in module.GetTypes())
                foreach (var m in type.Methods)
                {
                    var token = (int)m.MDToken.Raw;
                    var full = m.FullName;
                    _all.Add(new MethodEntry
                    {
                        Token = token,
                        Display = $"0x{m.MDToken.Raw:X8}  {full}",
                        Search = full.ToLowerInvariant()
                    });
                    _checked.Add(token); // default: capture all methods
                }
            }
            catch (Exception ex)
            {
                Log("Failed to read methods: " + ex.Message);
            }

            PopulateList();
        }

        private IEnumerable<MethodEntry> Filtered()
        {
            var f = _filter.Text.Trim().ToLowerInvariant();
            return f.Length == 0 ? _all : _all.Where(e => e.Search.Contains(f));
        }

        private void PopulateList()
        {
            _suppressCheckEvent = true;
            _list.BeginUpdate();
            _list.Items.Clear();
            foreach (var e in Filtered())
                _list.Items.Add(e, _checked.Contains(e.Token));
            _list.EndUpdate();
            _suppressCheckEvent = false;
            UpdateCount();
        }

        private void List_ItemCheck(object sender, ItemCheckEventArgs e)
        {
            if (_suppressCheckEvent) return;
            var entry = (MethodEntry)_list.Items[e.Index];
            if (e.NewValue == CheckState.Checked) _checked.Add(entry.Token);
            else _checked.Remove(entry.Token);
            BeginInvoke((Action)UpdateCount);
        }

        private void UpdateCount() =>
            _count.Text = $"{_checked.Count} selected  |  {_list.Items.Count} shown  |  {_all.Count} total";

        private void SetShown(bool value)
        {
            _suppressCheckEvent = true;
            for (var i = 0; i < _list.Items.Count; i++)
            {
                var entry = (MethodEntry)_list.Items[i];
                _list.SetItemChecked(i, value);
                if (value) _checked.Add(entry.Token);
                else _checked.Remove(entry.Token);
            }
            _suppressCheckEvent = false;
            UpdateCount();
        }

        private async Task RunPipeline()
        {
            var tokens = _checked.ToList();
            if (tokens.Count == 0)
            {
                MsgBox.Show("Select at least one method to capture.", "JIT Decrypt",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Warning, this);
                return;
            }

            var startup = Application.StartupPath;
            var jithook = Path.Combine(startup, "jithook.exe");
            var nbbake = Path.Combine(startup, "nbbake.exe");
            if (!File.Exists(jithook) || !File.Exists(nbbake))
            {
                MsgBox.Show("jithook.exe / nbbake.exe not found next to the GUI.", "JIT Decrypt",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
                return;
            }

            if (MsgBox.Show(
                    $"This will execute the target ({Path.GetFileName(_target)}) to capture {tokens.Count} " +
                    "method body/bodies. Run only in an isolated VM. Continue?",
                    "Confirm", MsgBox.MsgButtons.YesNo, MsgBox.MsgIcon.Warning, this) != DialogResult.Yes)
                return;

            SetBusy(true);
            _log.Clear();

            var dir = Path.GetDirectoryName(Path.GetFullPath(_target)) ?? startup;
            var captured = Path.Combine(dir, "captured.bin");
            var tokFile = Path.Combine(dir, "jit_tokens.txt");
            var baked = Path.Combine(dir,
                Path.GetFileNameWithoutExtension(_target) + "_baked" + Path.GetExtension(_target));
            var budget = (int)_budget.Value;

            try
            {
                File.WriteAllLines(tokFile, tokens.Select(t => "0x" + t.ToString("X8")));
                foreach (var f in new[] { captured, captured + ".done", captured + ".bad" })
                    if (File.Exists(f)) File.Delete(f);

                var stripAnti = _stripAnti.Checked;
                Log($"[*] Capturing {tokens.Count} method(s); budget {budget}s/run; anti-debug neutralize={stripAnti}...");
                var ok = await Task.Run(() => CaptureLoop(jithook, captured, tokFile, budget, dir, stripAnti));
                if (!ok)
                {
                    Log("[!] Capture produced no output. Aborting.");
                    SetBusy(false);
                    return;
                }

                Log("[*] Baking captured bodies...");
                var bakeExit = await Task.Run(() =>
                    RunProcess(nbbake, $"\"{_target}\" \"{captured}\" \"{baked}\"", dir));
                if (bakeExit != 0 || !File.Exists(baked))
                {
                    Log("[!] Bake failed.");
                    SetBusy(false);
                    return;
                }

                BakedOutputPath = baked;
                Log("[*] Done. Baked assembly: " + baked);
                MsgBox.Show("JIT decryption complete. Baked assembly created:\r\n" + baked, "JIT Decrypt",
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

        // Reruns jithook after each anti-tamper-trap hang (exit code 7) until it completes or a run
        // cap is reached, mirroring tools/necrobit-jit-dump/run.sh.
        private bool CaptureLoop(string jithook, string captured, string tokFile, int budget, string dir, bool stripAnti)
        {
            const int maxRuns = 80;
            for (var i = 1; i <= maxRuns; i++)
            {
                Log($"===== capture run #{i} =====");
                var args = $"\"{_target}\" \"{captured}\" {budget} 6000 --tokens \"{tokFile}\""
                           + (stripAnti ? " --strip-anti" : "");
                var exit = RunProcess(jithook, args, dir);
                Log($"exit={exit}");
                if (exit != 7)
                    break;
            }

            return File.Exists(captured) && new FileInfo(captured).Length > 16;
        }

        private int RunProcess(string fileName, string args, string workingDir)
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
            _selAll.Enabled = _selNone.Enabled = !busy;
            _filter.Enabled = _budget.Enabled = _list.Enabled = !busy;
            _stripAnti.Enabled = _runDeobf.Enabled = !busy;
            _run.Text = busy ? "Working..." : "Capture && Bake";
        }

        private void Log(string text)
        {
            if (_log.InvokeRequired) { _log.BeginInvoke((Action)(() => Log(text))); return; }
            _log.AppendText(text + "\r\n");
        }
    }
}
