/*
    meru-dev-tools
    A deobfuscator, unpacker and VM-devirtualizer.
*/

using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Windows.Forms;
using dnlib.DotNet;
using dnlib.PE;
using MeruDevTools.GUI.Dialogs;
using MeruDevTools.GUI.Properties;
using MeruDevTools.GUI.UserControls;

namespace MeruDevTools.GUI
{
    public partial class MainWindow : Form
    {
        public MainWindow()
        {
            InitializeComponent();
            lblVersion.Text = InformationalVersion;
            txtLogs.Region = Region.FromHrgn(CreateRoundRectRgn(0, 0, txtLogs.Width, txtLogs.Height, 25, 20));
            pnlBase.Region = Region.FromHrgn(CreateRoundRectRgn(0, 0, pnlBase.Width, pnlBase.Height, 25, 20));
            pnlTextBox.Region = Region.FromHrgn(CreateRoundRectRgn(0, 0, pnlTextBox.Width, pnlTextBox.Height, 25, 20));
            picBrowse.Region = Region.FromHrgn(CreateRoundRectRgn(0, 0, picBrowse.Width, picBrowse.Height, 25, 20));
            Region = Region.FromHrgn(CreateRoundRectRgn(0, 0, Width, Height, 25, 20));
            _logger = new Logger(txtLogs);
            txtLogs.MouseWheel += (_, e) =>
            {
                if (e.Delta < 0)
                    scrollbarLogs.Value++;
                else
                    scrollbarLogs.Value--;
                HideCaret(txtLogs.Handle);
            };
            txtLogs.KeyDown += (_, e) =>
            {
                switch (e.KeyData)
                {
                    case Keys.Down:
                        _isLogsScrollLocked = true;
                        scrollbarLogs.Value++;
                        break;
                    case Keys.Up:
                        _isLogsScrollLocked = true;
                        scrollbarLogs.Value--;
                        break;
                }

                HideCaret(txtLogs.Handle);
            };
            txtLogs.MouseMove += (_, e) =>
            {
                if (e.Button == MouseButtons.Left)
                    pnlBase.Focus();
                HideCaret(txtLogs.Handle);
            };
            txtLogs.SelectionChanged += (_, _) =>
            {
                txtLogs.SelectionLength = 0;
                HideCaret(txtLogs.Handle);
            };
            ctxLogs.Renderer = new ToolStripProfessionalRenderer(new MenuColorTable());
            ctxMenu.Renderer = new ToolStripProfessionalRenderer(new MenuColorTable());
            ctxRename.Renderer = new ToolStripProfessionalRenderer(new MenuColorTable());
            AddJitMenuItem();
            BuildOptionsUi();
            BuildHomeUi();
        }

        // Adds the "JIT NecroBit Decrypt" and "VM Devirtualize" entries to the hamburger menu in code so
        // the designer resource (and its preserialized-resource baggage) stays untouched.
        private void AddJitMenuItem()
        {
            ToolStripMenuItem Mk(string text, EventHandler handler)
            {
                var item = new ToolStripMenuItem
                {
                    Text = text,
                    DisplayStyle = ToolStripItemDisplayStyle.Text,
                    Font = new Font("Segoe UI Semibold", 7.8F, FontStyle.Bold),
                    ForeColor = Color.Silver,
                    Size = new Size(168, 24)
                };
                item.Click += handler;
                return item;
            }

            ctxMenu.Items.Insert(1, Mk("  JIT NecroBit Decrypt", JitDecrypt_Click));
            ctxMenu.Items.Insert(2, Mk("  VM Devirtualize", VmDevirt_Click));
            ctxMenu.Items.Insert(3, Mk("  NecroBit Studio", Studio_Click));
            ctxMenu.Items.Insert(4, Mk("  Update DIE Database", UpdateDieDatabase_Click));
            ctxMenu.Items.Insert(5, Mk("  Home", (_, _) => ShowHome()));
            ctxMenu.Size = new Size(ctxMenu.Size.Width, ctxMenu.Size.Height + 120);
        }

        private void VmDevirt_Click(object sender, EventArgs e)
        {
            var input = txtInput.Text;
            if (!CheckInputFile(input))
            {
                MsgBox.Show("Load a valid target file first (drag & drop or enter its path).",
                    "VM Devirtualize", MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Warning, this);
                return;
            }

            using var dlg = new VmDevirtDialog(input);
            var result = dlg.ShowDialog(this);
            if (result != DialogResult.OK || string.IsNullOrEmpty(dlg.DevirtOutputPath))
                return;

            txtInput.Text = dlg.DevirtOutputPath;
            _logger.WriteLine($"  VM devirt produced: {dlg.DevirtOutputPath}", Color.MediumSeaGreen);
            if (dlg.RunDeobfAfter)
                btnStart_Click(this, EventArgs.Empty);
        }

        // NecroBit Studio: launches the standalone orchestrator window (force-decrypt + devirt +
        // ilspycmd decompile + csstruct structurer), pre-filled with the currently loaded target.
        private void Studio_Click(object sender, EventArgs e)
        {
            var studio = LocateNecroBitStudio();
            if (studio == null)
            {
                MsgBox.Show("NecroBitStudio.exe not found next to the application " +
                    "(expected in a 'necrobitstudio' folder).", "NecroBit Studio",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
                return;
            }

            var input = txtInput.Text;
            var args = CheckInputFile(input) ? $"\"{input}\"" : "";
            try
            {
                Process.Start(new ProcessStartInfo(studio, args) { UseShellExecute = true });
                _logger.WriteLine($"  Launched NecroBit Studio: {studio}", Color.MediumSeaGreen);
            }
            catch (Exception ex)
            {
                MsgBox.Show($"Failed to launch NecroBit Studio:\n{ex.Message}", "NecroBit Studio",
                    MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
            }
        }

        // Finds the standalone NecroBit Studio orchestrator next to the GUI or via dev-tree fallbacks.
        private static string LocateNecroBitStudio()
        {
            var startup = Application.StartupPath;
            var rels = new[]
            {
                "NecroBitStudio.exe",
                @"necrobitstudio\NecroBitStudio.exe",
                @"bin\Release\necrobitstudio\NecroBitStudio.exe",
            };
            var d = new DirectoryInfo(startup);
            for (var i = 0; i < 7 && d != null; i++, d = d.Parent)
                foreach (var rel in rels)
                {
                    var cand = Path.Combine(d.FullName, rel);
                    if (File.Exists(cand)) return cand;
                }
            return null;
        }

        // Downloads the latest Detect It Easy signature database and replaces the bundled die\db that
        // the native DIE engine reads, with a backup and rollback if anything goes wrong.
        // Source: github.com/horsicq/Detect-It-Easy (the db subtree the DIE engine ships).
        private void UpdateDieDatabase_Click(object sender, EventArgs e)
        {
            var dbDir = LocateDieDbDir();
            if (dbDir == null)
            {
                MsgBox.Show("DIE engine folder (die\\db) not found next to the application.",
                    "Update DIE Database", MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Warning, this);
                return;
            }

            if (MsgBox.Show(
                    "Download the latest Detect It Easy signature database from GitHub and replace the current one?" +
                    "\r\n\r\nSource: github.com/horsicq/Detect-It-Easy (db)\r\nTarget: " + dbDir,
                    "Update DIE Database", MsgBox.MsgButtons.YesNo, MsgBox.MsgIcon.Question, this) != DialogResult.Yes)
                return;

            const string url = "https://github.com/horsicq/Detect-It-Easy/archive/refs/heads/master.zip";
            _logger.WriteLine("  DIE DB update: downloading " + url + " ...", Color.Gray);
            Cursor = Cursors.WaitCursor;

            Task.Run(() => DownloadAndReplaceDieDb(url, dbDir))
                .ContinueWith(t =>
                {
                    Cursor = Cursors.Default;
                    if (t.IsFaulted)
                    {
                        var msg = t.Exception?.GetBaseException()?.Message ?? "unknown error";
                        _logger.WriteLine("  DIE DB update failed: " + msg, Color.IndianRed);
                        MsgBox.Show("Update failed:\r\n" + msg, "Update DIE Database",
                            MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Error, this);
                    }
                    else
                    {
                        _logger.WriteLine($"  DIE DB updated: {t.Result} signature file(s).", Color.MediumSeaGreen);
                        MsgBox.Show($"DIE database updated successfully ({t.Result} signature file(s)).",
                            "Update DIE Database", MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Info, this);
                    }
                }, TaskScheduler.FromCurrentSynchronizationContext());
        }

        private static int DownloadAndReplaceDieDb(string url, string dbDir)
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            byte[] zipBytes;
            using (var http = new HttpClient { Timeout = TimeSpan.FromMinutes(5) })
            {
                http.DefaultRequestHeaders.Add("User-Agent", "MeruDevTools-DIE-Updater");
                zipBytes = http.GetByteArrayAsync(url).GetAwaiter().GetResult();
            }

            var parent = Path.GetDirectoryName(dbDir.TrimEnd(Path.DirectorySeparatorChar)) ?? ".";
            var staging = Path.Combine(parent, "db.new-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(staging);

            var count = 0;
            using (var ms = new MemoryStream(zipBytes))
            using (var zip = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Read))
            {
                foreach (var entry in zip.Entries)
                {
                    // Entry paths look like "Detect-It-Easy-master/db/Amiga/foo.sg"; keep only the db subtree.
                    var idx = entry.FullName.IndexOf("/db/", StringComparison.OrdinalIgnoreCase);
                    if (idx < 0) continue;
                    var rel = entry.FullName.Substring(idx + 4).Replace('/', Path.DirectorySeparatorChar);
                    if (string.IsNullOrEmpty(rel)) continue;
                    var dest = Path.Combine(staging, rel);
                    if (entry.FullName.EndsWith("/"))
                    {
                        Directory.CreateDirectory(dest);
                        continue;
                    }
                    Directory.CreateDirectory(Path.GetDirectoryName(dest));
                    System.IO.Compression.ZipFileExtensions.ExtractToFile(entry, dest, true);
                    count++;
                }
            }

            if (count == 0)
            {
                try { Directory.Delete(staging, true); } catch { /* best effort */ }
                throw new InvalidOperationException("downloaded archive contained no db/ entries.");
            }

            var backup = dbDir.TrimEnd(Path.DirectorySeparatorChar) + ".bak";
            if (Directory.Exists(backup)) { try { Directory.Delete(backup, true); } catch { /* best effort */ } }
            if (Directory.Exists(dbDir)) Directory.Move(dbDir, backup);
            try
            {
                Directory.Move(staging, dbDir);
            }
            catch
            {
                if (!Directory.Exists(dbDir) && Directory.Exists(backup)) Directory.Move(backup, dbDir);
                throw;
            }
            try { if (Directory.Exists(backup)) Directory.Delete(backup, true); } catch { /* best effort */ }
            return count;
        }

        // Finds the DIE signature database folder (die\db). If the die engine folder exists but has no db
        // yet, returns the path where db should be created so the first update can populate it.
        private static string LocateDieDbDir()
        {
            var startup = Application.StartupPath;
            var dbRels = new[] { @"die\db", @"bin\Release\die\db" };
            var d = new DirectoryInfo(startup);
            for (var i = 0; i < 7 && d != null; i++, d = d.Parent)
                foreach (var rel in dbRels)
                {
                    var cand = Path.Combine(d.FullName, rel);
                    if (Directory.Exists(cand)) return cand;
                }

            d = new DirectoryInfo(startup);
            for (var i = 0; i < 7 && d != null; i++, d = d.Parent)
                foreach (var rel in new[] { "die", @"bin\Release\die" })
                {
                    var dieDir = Path.Combine(d.FullName, rel);
                    if (Directory.Exists(dieDir)) return Path.Combine(dieDir, "db");
                }
            return null;
        }

        private void JitDecrypt_Click(object sender, EventArgs e)
        {
            var input = txtInput.Text;
            if (!CheckInputFile(input))
            {
                MsgBox.Show("Load a valid target file first (drag & drop or enter its path).",
                    "JIT Decrypt", MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Warning, this);
                return;
            }

            using var dlg = new JitDecryptDialog(input);
            var result = dlg.ShowDialog(this);
            if (result != DialogResult.OK || string.IsNullOrEmpty(dlg.BakedOutputPath))
                return;

            txtInput.Text = dlg.BakedOutputPath;
            _logger.WriteLine($"  JIT decrypt produced: {dlg.BakedOutputPath}", Color.MediumSeaGreen);
            if (dlg.RunDeobfAfter)
                btnStart_Click(this, EventArgs.Empty);
        }

        private async void btnStart_Click(object sender, EventArgs e)
        {
            if (btnStart.Tag != null && btnStart.Tag.ToString() == "Busy")
                return;
            if (!CheckInputFile(txtInput.Text))
            {
                btnStart.Tag = "Busy";
                txtInput.Text = File.Exists(txtInput.Text)
                    ? "Access to file path denied"
                    : "Could not find a part of the file path";
                txtInput.ForeColor = Color.Firebrick;
                await Task.Delay(2000);
                txtInput.ForeColor = Color.Silver;
                txtInput.Text = string.Empty;
                btnStart.Tag = null;
                return;
            }

            SetButtonStatus(true);
            await Task.Delay(500);
            _arguments.Clear();
            _arguments.Append($"\"{txtInput.Text}\"");
            _logger.Clear();
            foreach (var checkBox in OptionChecks)
                if (checkBox.Tag is string command && command.Length > 0)
                    _arguments.Append($" {command} {checkBox.Checked}");
            if (_universalMode)
                _arguments.Append(" --auto");
            _arguments.Append(" --no-pause True");
            _logger.Write("\r\n  Started deobfuscation: ");
            _logger.WriteLine($"{DateTime.Now:yyyy-MM-dd HH:mm:ss}", Color.SteelBlue);
            bool isX64;
            try
            {
                using var module = ModuleDefMD.Load(txtInput.Text);
                _logger.Write("  Assembly: ");
                _logger.WriteLine(module.Name, Color.SteelBlue);
                _logger.Write("  Architecture: ");
                isX64 = !module.Is32BitPreferred && !module.Is32BitRequired;
                _logger.WriteLine(isX64 ? "X64" : "X86", Color.SteelBlue);
            }
            catch
            {
                try
                {
                    using var image = new PEImage(txtInput.Text);
                    isX64 = image.ImageNTHeaders.FileHeader.Machine != Machine.I386;
                    _logger.Write("  Assembly: ");
                    _logger.WriteLine(Path.GetFileName(image.Filename), Color.SteelBlue);
                    _logger.Write("  Architecture: ");
                    _logger.WriteLine(isX64 ? "X64" : "X86", Color.SteelBlue);
                }
                catch (Exception ex)
                {
                    _logger.Write("  Error: ");
                    _logger.WriteLine(ex.Message.Replace("\r", "").Replace("\n", ". "), Color.Firebrick);
                    SetButtonStatus(false);
                    return;
                }
            }

            var startInfo = new ProcessStartInfo
            {
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                StandardOutputEncoding = Encoding.UTF8,
                Arguments = _arguments.ToString(),
                WindowStyle = ProcessWindowStyle.Hidden,
                UseShellExecute = false,
                FileName = !isX64
                    ? $"{Path.Combine(Environment.CurrentDirectory, "meru-dev_tools.CLI.exe")}"
                    : $"{Path.Combine(Environment.CurrentDirectory, "meru-dev_tools-x64.CLI.exe")}"
            };
            var isPidLogged = false;
            var process = new Process();
            process.OutputDataReceived += (_, evnt) =>
            {
                if (!isPidLogged)
                {
                    isPidLogged = true;
                    _logger.Write("  CLI Started, PID: ");
                    _logger.WriteLine(process.Id.ToString());
                    _logger.WriteLine("  =====================================\r\n");
                }

                if (evnt.Data == null)
                    return;
                var data = evnt.Data;
                var prefix = string.Empty;
                var prefixColor = Color.Empty;
                if (data.Contains("["))
                    prefix = data.Substring(data.IndexOf("[", StringComparison.Ordinal) + 1,
                        data.IndexOf("]", StringComparison.Ordinal) - 3);

                prefixColor = prefix switch
                {
                    "ERROR" => Color.Firebrick,
                    "WARN" => Color.DarkGoldenrod,
                    "INFO" => Color.MediumSeaGreen,
                    _ => prefixColor
                };

                if (!string.IsNullOrWhiteSpace(prefix) && prefixColor != Color.Empty)
                {
                    _logger.Write("  [");
                    _logger.Write(prefix, prefixColor);
                    _logger.Write("] ");
                    data = data.Substring(prefix.Length + 4);
                    while (data.Length > 0 && data[0] == ' ')
                        data = data.Substring(1);
                }

                _logger.WriteLine(data);
            };
            process.ErrorDataReceived += (_, evnt) =>
            {
                if (evnt.Data == null)
                    return;
                _logger.Write("  Error: ");
                _logger.WriteLine(evnt.Data.Replace("\r", "").Replace("\n", ". "), Color.Firebrick);
            };
            process.EnableRaisingEvents = true;
            process.StartInfo = startInfo;
            process.Start();
            process.BeginOutputReadLine();
            process.BeginErrorReadLine();
            while (!process.HasExited)
                await Task.Delay(1000);
            SetButtonStatus(false);
            pnlBase.Focus();
            SuspendLayout();
            MsgBox.Show("The deobfuscation process is complete, For more info checkout logs section.", "Completed",
                MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Info, this);
            Focus();
            ResumeLayout(false);
        }

        private new void Closing(object sender, FormClosingEventArgs e)
        {
            if (_isClosing)
                return;
            _isClosing = true;
            e.Cancel = true;
            CloseAnimated();
        }

        private void MainWindow_Shown(object sender, EventArgs e) => ShowAnimated();

        private void picExit_Click(object sender, EventArgs e) => Close();

        private void picExit_MouseEnter(object sender, EventArgs e) => picExit.Image = Resources.CloseOver;

        private void picExit_MouseLeave(object sender, EventArgs e) => picExit.Image = Resources.Close;

        private void picMinimize_Click(object sender, EventArgs e) => WindowState = FormWindowState.Minimized;

        private void picMinimize_MouseEnter(object sender, EventArgs e) => picMinimize.Image = Resources.MinimizeOver;

        private void picMinimize_MouseLeave(object sender, EventArgs e) => picMinimize.Image = Resources.Minimize;

        private async void txtInput_DragDrop(object sender, DragEventArgs e)
        {
            if ((string[])e.Data.GetData(DataFormats.FileDrop) is not { } files || files.Length == 0)
                return;
            if (CheckInputFile(files[0]))
                txtInput.Text = files[0];
            else
            {
                txtInput.Text = File.Exists(files[0])
                    ? "Access to file path denied"
                    : "Could not find a part of the file path";
                txtInput.ForeColor = Color.Firebrick;
                await Task.Delay(2000);
                txtInput.ForeColor = Color.Silver;
                txtInput.Text = string.Empty;
            }
        }

        private void txtInput_DragEnter(object sender, DragEventArgs e) => e.Effect = DragDropEffects.All;

        private void OnMouseDown(object sender, MouseEventArgs e)
        {
            _isMouseDown = true;
            _lastLocation = e.Location;
            Opacity = 0.90;
        }

        private void OnMouseMove(object sender, MouseEventArgs e)
        {
            if (!_isMouseDown)
                return;
            Location = new Point(
                Location.X - _lastLocation.X + e.X, Location.Y - _lastLocation.Y + e.Y);

            Update();
        }

        private void OnMouseUp(object sender, MouseEventArgs e)
        {
            _isMouseDown = false;
            Opacity = 1.0;
        }

        private void scrollbarLogs_ValueChanged(object sender, ScrollValueEventArgs e)
        {
            if (_isLogsScrollLocked)
            {
                _isLogsScrollLocked = false;
                return;
            }

            try
            {
                BeginControlUpdate(txtLogs);
                txtLogs.SelectionStart = txtLogs.Find(txtLogs.Lines[scrollbarLogs.Value]) - 1;
                txtLogs.SelectionLength = 0;
                txtLogs.ScrollToCaret();
            }
            catch { }

            EndControlUpdate(txtLogs);
        }

        private void txtLogs_TextChanged(object sender, EventArgs e)
        {
            scrollbarLogs.SuspendLayout();
            scrollbarLogs.Maximum = txtLogs.Lines.Length;
            scrollbarLogs.Value = txtLogs.Lines.Length;
            scrollbarLogs.Invalidate();
            scrollbarLogs.ResumeLayout();
        }

        protected virtual void OnFormWindowStateChanged(EventArgs e)
        {
            if (WindowState == FormWindowState.Maximized)
                WindowState = FormWindowState.Normal;
            CenterToScreen();
        }

        private void llblWebsite_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e) { }

        private void llblGitHub_LinkClicked(object sender, LinkLabelLinkClickedEventArgs e) { }

        private void picBrowse_Click(object sender, EventArgs e)
        {
            var openFileDialog = new OpenFileDialog
            {
                Filter = "Assembly (*.exe,*.dll)| *.exe;*.dll",
                Title = "Select Assembly",
                Multiselect = false,
                CheckFileExists = true,
                CheckPathExists = true,
                RestoreDirectory = true
            };
            if (openFileDialog.ShowDialog() == DialogResult.OK)
                txtInput.Text = openFileDialog.FileName;
        }

        private void copyLogsToolStripMenuItem_Click(object sender, EventArgs e) => Clipboard.SetText(txtLogs.Text);

        protected override void WndProc(ref Message m)
        {
            var org = WindowState;
            base.WndProc(ref m);
            if (WindowState != org)
                OnFormWindowStateChanged(EventArgs.Empty);
        }

        private void ShowAnimated()
        {
            var timer = new Timer
            {
                Interval = 10
            };
            timer.Tick += async delegate
            {
                if (Opacity < 1.0)
                    Opacity += 0.05;
                if (!(Opacity >= 1.0))
                    return;
                timer.Stop();
                Show();
                Opacity = 1.0;
                timer.Dispose();
                // Update check temporarily disabled.
                await Task.CompletedTask;
            };
            timer.Start();
        }

        private void CloseAnimated()
        {
            var timer = new Timer
            {
                Interval = 10
            };
            timer.Tick += delegate
            {
                if (Opacity > 0.0)
                    Opacity += -0.1;
                if (!(Opacity <= 0.0))
                    return;
                Opacity = 0.0;
                timer.Stop();
                timer.Dispose();
                Close();
            };
            timer.Start();
        }

        private static bool CheckInputFile(string filePath)
        {
            if (!File.Exists(filePath))
                return false;
            try
            {
                File.OpenRead(filePath).Close();
                using (File.Create(
                           Path.Combine(Path.GetDirectoryName(filePath) ?? throw new InvalidOperationException(),
                               Path.GetRandomFileName()),
                           1, FileOptions.DeleteOnClose)) { }

                return true;
            }
            catch { }

            return false;
        }

        private void SetButtonStatus(bool isBusy)
        {
            if (isBusy)
            {
                btnStart.BackColor = Color.FromArgb(32, 32, 32);
                btnStart.FlatAppearance.MouseOverBackColor = btnStart.BackColor;
                btnStart.FlatAppearance.MouseDownBackColor = btnStart.BackColor;
                btnStart.Image = Resources.Loading;
                btnStart.Cursor = Cursors.WaitCursor;
                btnStart.Text = string.Empty;
                btnStart.Tag = "Busy";
            }
            else
            {
                btnStart.BackColor = Color.FromArgb(27, 27, 27);
                btnStart.FlatAppearance.MouseOverBackColor = Color.FromArgb(32, 32, 32);
                btnStart.FlatAppearance.MouseDownBackColor = Color.FromArgb(18, 18, 18);
                btnStart.Image = null;
                btnStart.Cursor = Cursors.Hand;
                btnStart.Text = "Start Deobfuscation";
                btnStart.Tag = null;
            }
        }

        private static void BeginControlUpdate(IWin32Window control)
        {
            var msgSuspendUpdate = Message.Create(control.Handle, WmSetredraw, IntPtr.Zero,
                IntPtr.Zero);

            var window = NativeWindow.FromHandle(control.Handle);
            window.DefWndProc(ref msgSuspendUpdate);
        }

        private static void EndControlUpdate(Control control)
        {
            var wparam = new IntPtr(1);
            var msgResumeUpdate = Message.Create(control.Handle, WmSetredraw, wparam,
                IntPtr.Zero);

            var window = NativeWindow.FromHandle(control.Handle);
            window.DefWndProc(ref msgResumeUpdate);
            control.Invalidate();
            control.Refresh();
        }

        [DllImport("Gdi32.dll", EntryPoint = "CreateRoundRectRgn")]
        public static extern IntPtr CreateRoundRectRgn(
            int nLeftRect, int nTopRect, int nRightRect, int nBottomRect,
            int nWidthEllipse, int nHeightEllipse);

        [DllImport("user32.dll")] private static extern int HideCaret(IntPtr hwnd);

        private void CheckedChanged(object sender, EventArgs e)
        {
            if (chkPreserveAll != null && sender as NrsCheckBox == chkPreserveAll && chkPreserveAll.Checked)
                chkKeepTypes.Checked = true;
            else if (chkPreserveAll != null && chkKeepTypes != null && sender as NrsCheckBox == chkKeepTypes &&
                     !chkPreserveAll.Checked &&
                     chkKeepTypes.Checked)
                chkPreserveAll.Checked = false;

            if ((from x in OptionChecks
                    where x.Name != "chkSelectUnSelectAll"
                    select x).Any(control => !control.Checked))
            {
                _return = true;
                chkSelectUnSelectAll.Checked = false;
                _return = false;
                return;
            }

            _return = true;
            chkSelectUnSelectAll.Checked = true;
            _return = false;
        }

        private void chkSelectUnSelectAll_CheckedChanged(object sender, EventArgs e)
        {
            chkSelectUnSelectAll.Text = !chkSelectUnSelectAll.Checked ? "Select All" : "Unselect All";
            if (_return)
            {
                _return = false;
                return;
            }

            var @checked = chkSelectUnSelectAll.Checked;
            if (!@checked)
            {
                chkRename.Tag = "--dont-rename";
                chkRename.Checked = false;
                foreach (ToolStripMenuItem control in ctxRename.Items)
                    control.Text = control.Text.Replace("✓", "X");
            }
            else
            {
                chkRename.Tag = "--rename --rename ntmfpe";
                chkRename.Checked = true;
                foreach (ToolStripMenuItem control in ctxRename.Items)
                    control.Text = control.Text.Replace("X", "✓");
            }

            foreach (var control in (from x in OptionChecks
                         where x.Name != "chkSelectUnSelectAll"
                         select x).Where(control => control.Checked != @checked))
            {
                _return = true;
                control.Checked = @checked;
            }
        }

        private void picMenu_MouseEnter(object sender, EventArgs e) => picMenu.Image = Resources.MenuOver;

        private void picMenu_MouseLeave(object sender, EventArgs e) => picMenu.Image = Resources.Menu;

        private void picMenu_MouseClick(object sender, MouseEventArgs e) =>
            ctxMenu.Show(sender as Control ?? throw new InvalidOperationException(), new Point(e.X, e.Y));

        private void toolStripMenuItem4_Click(object sender, EventArgs e) => Close();

        private void toolStripMenuItem7_Click(object sender, EventArgs e) =>
            MsgBox.Show(
                $@"Product Name: meru-dev-tools
Version: {lblVersion.Text}
Description: A deobfuscator, unpacker and VM-devirtualizer for .NET Reactor protected assemblies.", "About meru-dev-tools", MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Info, this);

        private void toolStripMenuItem6_Click(object sender, EventArgs e) =>
            MsgBox.Show("Update checking is currently disabled.", "meru-dev-tools",
                MsgBox.MsgButtons.Ok, MsgBox.MsgIcon.Info, this);

        private void SetRenamingOptions(object sender, EventArgs e)
        {
            if (sender is not ToolStripMenuItem control)
                return;
            if (control.Tag is not string option || chkRename.Tag is not string tag)
                return;
            tag = tag.Replace("--rename ", string.Empty).Replace("--dont-rename", string.Empty);
            var text = control.Text;
            if (text.Contains("✓"))
            {
                control.Text = text.Replace("✓", "X");
                chkRename.Tag = "--rename " + tag.Replace(option, string.Empty);
            }
            else if (text.Contains("X") && !tag.Contains(option))
            {
                control.Text = text.Replace("X", "✓");
                chkRename.Tag = $"--rename {tag}{option}";
            }

            if (chkRename.Tag.ToString().Replace("--rename ", string.Empty).Length < 1)
            {
                if (!chkRename.Checked)
                    return;
                chkRename.Checked = false;
                chkRename.Tag = "--dont-rename";
            }
            else if (!chkRename.Checked)
                chkRename.Checked = true;
        }

        private void KeepCtxRenameOpen(object sender, MouseEventArgs e) => ctxRename.Tag = "open";

        private void ctxRename_Closing(object sender, ToolStripDropDownClosingEventArgs e)
        {
            if (ctxRename.Tag is not "open")
                return;
            ctxRename.Tag = "close";
            e.Cancel = true;
        }

        private void OpenCtxRename(object sender, MouseEventArgs e)
        {
            if (chkRename.Tag.ToString() == "--dont-rename" ||
                chkRename.Tag.ToString().Replace("--rename ", string.Empty).Length < 1)
            {
                if (chkRename.Checked)
                    chkRename.Checked = false;
            }
            else if (!chkRename.Checked)
                chkRename.Checked = true;

            ctxRename.Show(chkRename, new Point(e.X, e.Y));
        }

        private readonly StringBuilder _arguments = new();
        private readonly Logger _logger;
        private bool _isClosing;
        private bool _isLogsScrollLocked;
        private bool _isMouseDown;
        private Point _lastLocation;
        private bool _return;

        private const int WmSetredraw = 11;

        private static readonly string InformationalVersion = (Attribute.GetCustomAttribute(
                Assembly.GetEntryAssembly() ?? throw new InvalidOperationException(),
                typeof(AssemblyInformationalVersionAttribute)) as AssemblyInformationalVersionAttribute)
            ?.InformationalVersion;

        protected override CreateParams CreateParams
        {
            get
            {
                var cp = base.CreateParams;
                cp.ClassStyle |= 0x00020000;
                return cp;
            }
        }
    }
}