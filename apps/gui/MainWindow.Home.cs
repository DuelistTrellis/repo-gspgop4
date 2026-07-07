/*
    meru-dev-tools — home screen.
    A launcher overlay with five blocks the user enters: VM, Jit, NecroBit, NecroBit Studio,
    and Deobfuscator & Unpacker. Built entirely in code so the WinForms designer resource stays
    untouched (same approach as the hamburger-menu items).
*/

using System;
using System.Drawing;
using System.Windows.Forms;

namespace MeruDevTools.GUI
{
    public partial class MainWindow
    {
        private Panel _homeOverlay;
        private bool _universalMode;

        private static readonly Color HomeBack = Color.FromArgb(16, 16, 18);
        private static readonly Color BlockBack = Color.FromArgb(28, 28, 32);
        private static readonly Color BlockHover = Color.FromArgb(40, 44, 52);
        private static readonly Color Accent = Color.SteelBlue;

        private void BuildHomeUi()
        {
            _homeOverlay = new Panel
            {
                Bounds = pnlBase.Bounds,
                BackColor = HomeBack,
            };

            var title = new Label
            {
                Text = "MeruDevTools",
                Font = new Font("Segoe UI Semibold", 20F, FontStyle.Bold),
                ForeColor = Color.Gainsboro,
                AutoSize = true,
                UseMnemonic = false,
                Location = new Point(28, 22),
            };
            var subtitle = new Label
            {
                Text = "Universal .NET deobfuscator, unpacker & VM-devirtualizer — choose a module:",
                Font = new Font("Segoe UI", 9.5F),
                ForeColor = Color.Gray,
                AutoSize = true,
                UseMnemonic = false,
                Location = new Point(30, 64),
            };
            _homeOverlay.Controls.Add(title);
            _homeOverlay.Controls.Add(subtitle);

            var blocks = new (string Title, string Desc, Action OnClick)[]
            {
                ("Deobfuscator & Unpacker",
                    "Auto-detect the protector and clean it with the de4dotEx engine (~27 obfuscators) + unpacking.",
                    EnterDeobfuscator),
                ("NecroBit",
                    "Decrypt .NET Reactor NecroBit methods, strings, resources and embedded assemblies.",
                    EnterNecroBit),
                ("VM",
                    "Statically devirtualize VMProtect (.NET) with our devirtualizer (de4vmp fallback).",
                    EnterVm),
                ("Jit",
                    "Dump decrypted IL at JIT time (NecroBit) and rebuild the assembly.",
                    EnterJit),
                ("NecroBit Studio",
                    "Full orchestrated pipeline: JIT decrypt, then deobfuscate and restructure.",
                    EnterStudio),
            };

            const int cols = 3;
            const int bw = 220, bh = 120, gap = 18;
            var x0 = 30;
            var y0 = 100;
            for (var i = 0; i < blocks.Length; i++)
            {
                var col = i % cols;
                var row = i / cols;
                var block = MakeBlock(blocks[i].Title, blocks[i].Desc, blocks[i].OnClick);
                block.Location = new Point(x0 + col * (bw + gap), y0 + row * (bh + gap));
                block.Size = new Size(bw, bh);
                _homeOverlay.Controls.Add(block);
            }

            Controls.Add(_homeOverlay);
            _homeOverlay.BringToFront();
        }

        private Panel MakeBlock(string title, string desc, Action onClick)
        {
            var panel = new Panel
            {
                BackColor = BlockBack,
                Cursor = Cursors.Hand,
            };

            var lblTitle = new Label
            {
                Text = title,
                Font = new Font("Segoe UI Semibold", 12F, FontStyle.Bold),
                ForeColor = Accent,
                AutoSize = false,
                UseMnemonic = false,
                Dock = DockStyle.Top,
                Height = 38,
                Padding = new Padding(12, 10, 8, 0),
                TextAlign = ContentAlignment.MiddleLeft,
            };
            var lblDesc = new Label
            {
                Text = desc,
                Font = new Font("Segoe UI", 8.25F),
                ForeColor = Color.Silver,
                AutoSize = false,
                UseMnemonic = false,
                Dock = DockStyle.Fill,
                Padding = new Padding(12, 0, 10, 10),
            };

            panel.Controls.Add(lblDesc);
            panel.Controls.Add(lblTitle);

            void Enter(object s, EventArgs e)
            {
                panel.BackColor = BlockHover;
                lblTitle.BackColor = BlockHover;
                lblDesc.BackColor = BlockHover;
            }
            void Leave(object s, EventArgs e)
            {
                panel.BackColor = BlockBack;
                lblTitle.BackColor = BlockBack;
                lblDesc.BackColor = BlockBack;
            }
            void Click(object s, EventArgs e) => onClick();

            foreach (Control c in new Control[] { panel, lblTitle, lblDesc })
            {
                c.MouseEnter += Enter;
                c.MouseLeave += Leave;
                c.Click += Click;
            }

            return panel;
        }

        private void ShowHome()
        {
            if (_homeOverlay == null)
                return;
            _homeOverlay.Bounds = pnlBase.Bounds;
            _homeOverlay.Visible = true;
            _homeOverlay.BringToFront();
        }

        private void HideHome() => _homeOverlay.Visible = false;

        // ---- block handlers ----

        private void EnterDeobfuscator()
        {
            _universalMode = true;
            HideHome();
            _logger.WriteLine("  Module: Deobfuscator & Unpacker (universal auto-detect).", Color.SteelBlue);
            _logger.WriteLine("  Drop or enter a target, then press Start.");
        }

        private void EnterNecroBit()
        {
            _universalMode = false;
            HideHome();
            if (chkDecryptMethods != null)
                chkDecryptMethods.Checked = true;
            _logger.WriteLine("  Module: NecroBit (Reactor method/string/resource decryption).", Color.SteelBlue);
            _logger.WriteLine("  Drop or enter a target, then press Start.");
        }

        private void EnterVm()
        {
            HideHome();
            VmDevirt_Click(this, EventArgs.Empty);
        }

        private void EnterJit()
        {
            HideHome();
            JitDecrypt_Click(this, EventArgs.Empty);
        }

        private void EnterStudio()
        {
            HideHome();
            Studio_Click(this, EventArgs.Empty);
        }
    }
}
