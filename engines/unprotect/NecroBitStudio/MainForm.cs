using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace NecroBitStudio
{
    public sealed class MainForm : Form
    {
        private readonly TextBox _target = new();
        private readonly TextBox _repo = new();
        private readonly TextBox _work = new();
        private readonly CheckBox _forceDecrypt = new() { Text = "Force-decrypt (drive all methodIds; don't rely on target startup)", Checked = true };
        private readonly CheckBox _structure = new() { Text = "Structure C# (csstruct: reduce goto)", Checked = true };
        private readonly CheckBox _rawLower = new() { Text = "Raw lowering (skip goto-minimizing cleanup)", Checked = false };
        private readonly CheckBox _buildFirst = new() { Text = "Build tools first", Checked = true };
        private readonly NumericUpDown _budget = new() { Minimum = 5, Maximum = 600, Value = 30, Width = 70 };
        private readonly Button _run = new() { Text = "Run", Width = 110, Height = 32 };
        private readonly Button _cancel = new() { Text = "Cancel", Width = 90, Height = 32, Enabled = false };
        private readonly Button _openOut = new() { Text = "Open output folder", Width = 150, Height = 28, Enabled = false };
        private readonly TextBox _log = new()
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Font = new Font("Consolas", 9f),
            BackColor = Color.FromArgb(24, 24, 24),
            ForeColor = Color.Gainsboro,
            Dock = DockStyle.Fill,
        };
        private readonly Label _status = new() { Text = "Ready.", AutoSize = false, Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft };

        private CancellationTokenSource _cts;
        private string _lastOutDir;

        public MainForm() : this(null) { }

        public MainForm(string initialTarget)
        {
            Text = "NecroBit Studio — .NET Reactor devirtualizer + C# structurer";
            MinimumSize = new Size(900, 620);
            Size = new Size(1060, 760);
            StartPosition = FormStartPosition.CenterScreen;
            BuildLayout();
            _repo.Text = Pipeline.FindRepoRoot() ?? "";
            if (!string.IsNullOrWhiteSpace(initialTarget))
                _target.Text = initialTarget;
            _run.Click += (_, __) => StartRun();
            _cancel.Click += (_, __) => _cts?.Cancel();
            _openOut.Click += (_, __) =>
            {
                if (!string.IsNullOrEmpty(_lastOutDir) && Directory.Exists(_lastOutDir))
                    Process.Start(new ProcessStartInfo("explorer.exe", $"\"{_lastOutDir}\"") { UseShellExecute = true });
            };
        }

        private void BuildLayout()
        {
            var root = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 3, Padding = new Padding(10) };
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            root.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            root.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            var form = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 3, AutoSize = true };
            form.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            form.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

            AddRow(form, "Protected .exe:", _target, () => BrowseFile(_target));
            AddRow(form, "Repo root:", _repo, () => BrowseFolder(_repo));
            AddRow(form, "Work dir (optional):", _work, () => BrowseFolder(_work));

            var opts = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.LeftToRight, WrapContents = true };
            _forceDecrypt.AutoSize = true; _structure.AutoSize = true; _rawLower.AutoSize = true; _buildFirst.AutoSize = true;
            var budgetLbl = new Label { Text = "Budget (s):", AutoSize = true, TextAlign = ContentAlignment.MiddleLeft, Margin = new Padding(12, 6, 2, 0) };
            opts.Controls.Add(_forceDecrypt);
            opts.Controls.Add(_structure);
            opts.Controls.Add(_rawLower);
            opts.Controls.Add(_buildFirst);
            opts.Controls.Add(budgetLbl);
            opts.Controls.Add(_budget);

            var actions = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, FlowDirection = FlowDirection.LeftToRight };
            actions.Controls.Add(_run);
            actions.Controls.Add(_cancel);
            actions.Controls.Add(_openOut);

            var top = new TableLayoutPanel { Dock = DockStyle.Top, ColumnCount = 1, AutoSize = true };
            top.Controls.Add(form);
            top.Controls.Add(opts);
            top.Controls.Add(actions);

            var logGroup = new GroupBox { Text = "Log", Dock = DockStyle.Fill };
            logGroup.Controls.Add(_log);

            var statusStrip = new Panel { Dock = DockStyle.Bottom, Height = 26, BorderStyle = BorderStyle.FixedSingle };
            statusStrip.Controls.Add(_status);

            root.Controls.Add(top, 0, 0);
            root.Controls.Add(logGroup, 0, 1);
            root.Controls.Add(statusStrip, 0, 2);
            Controls.Add(root);
        }

        private static void AddRow(TableLayoutPanel t, string label, TextBox box, Action browse)
        {
            var lbl = new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(3, 8, 6, 3) };
            box.Dock = DockStyle.Fill;
            box.Margin = new Padding(3, 5, 3, 3);
            var btn = new Button { Text = "Browse…", AutoSize = true, Margin = new Padding(3, 3, 3, 3) };
            btn.Click += (_, __) => browse();
            var r = t.RowCount++;
            t.Controls.Add(lbl, 0, r);
            t.Controls.Add(box, 1, r);
            t.Controls.Add(btn, 2, r);
        }

        private void BrowseFile(TextBox box)
        {
            using var dlg = new OpenFileDialog { Filter = "Executables (*.exe;*.dll)|*.exe;*.dll|All files (*.*)|*.*" };
            if (!string.IsNullOrEmpty(box.Text)) try { dlg.InitialDirectory = Path.GetDirectoryName(box.Text); } catch { }
            if (dlg.ShowDialog(this) == DialogResult.OK) box.Text = dlg.FileName;
        }

        private void BrowseFolder(TextBox box)
        {
            using var dlg = new FolderBrowserDialog();
            if (!string.IsNullOrEmpty(box.Text)) dlg.SelectedPath = box.Text;
            if (dlg.ShowDialog(this) == DialogResult.OK) box.Text = dlg.SelectedPath;
        }

        private void StartRun()
        {
            if (string.IsNullOrWhiteSpace(_target.Text) || !File.Exists(_target.Text))
            {
                MessageBox.Show(this, "Pick a valid protected .exe first.", "NecroBit Studio", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }
            _log.Clear();
            SetRunning(true);
            _lastOutDir = null;
            _cts = new CancellationTokenSource();
            var opts = new PipelineOptions
            {
                TargetExe = _target.Text.Trim(),
                RepoRoot = string.IsNullOrWhiteSpace(_repo.Text) ? null : _repo.Text.Trim(),
                WorkDir = string.IsNullOrWhiteSpace(_work.Text) ? null : _work.Text.Trim(),
                ForceDecrypt = _forceDecrypt.Checked,
                RawLower = _rawLower.Checked,
                Structure = _structure.Checked,
                BuildToolsFirst = _buildFirst.Checked,
                BudgetSec = (int)_budget.Value,
            };

            Task.Run(() =>
            {
                PipelineResult result = null;
                string error = null;
                try
                {
                    var pipe = new Pipeline(Log, _cts.Token);
                    result = pipe.Run(opts);
                }
                catch (OperationCanceledException) { error = "Cancelled."; }
                catch (Exception ex) { error = ex.Message; Log("ERROR: " + ex); }
                BeginInvoke(new Action(() => Finish(result, error)));
            });
        }

        private void Finish(PipelineResult r, string error)
        {
            SetRunning(false);
            if (error != null)
            {
                _status.Text = "Failed: " + error;
                return;
            }
            _lastOutDir = r.StructuredCs != null ? Path.GetDirectoryName(r.StructuredCs)
                        : r.DecompiledCs != null ? Path.GetDirectoryName(r.DecompiledCs)
                        : r.DevirtExe != null ? Path.GetDirectoryName(r.DevirtExe) : null;
            _openOut.Enabled = _lastOutDir != null;
            var after = r.GotoAfter < 0 ? r.GotoBefore : r.GotoAfter;
            _status.Text = $"Done.  devirt: {Path.GetFileName(r.DevirtExe)}   goto: {r.GotoBefore} -> {after}";
        }

        private void SetRunning(bool running)
        {
            _run.Enabled = !running;
            _cancel.Enabled = running;
            _target.Enabled = _repo.Enabled = _work.Enabled = !running;
            _forceDecrypt.Enabled = _structure.Enabled = _rawLower.Enabled = _buildFirst.Enabled = _budget.Enabled = !running;
            _status.Text = running ? "Running…" : _status.Text;
        }

        private void Log(string line)
        {
            if (line == null) return;
            if (_log.InvokeRequired) { _log.BeginInvoke(new Action<string>(Log), line); return; }
            _log.AppendText(line.TrimEnd('\r', '\n') + Environment.NewLine);
        }
    }
}
