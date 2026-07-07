/*
    meru-dev-tools
    A deobfuscator, unpacker and VM-devirtualizer.
*/

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using MeruDevTools.GUI.UserControls;

namespace MeruDevTools.GUI
{
    public partial class MainWindow
    {
        private static readonly Color OptBg = Color.FromArgb(24, 24, 24);
        private static readonly Color CardHeader = Color.FromArgb(38, 38, 38);
        private static readonly Color CardHeaderHover = Color.FromArgb(48, 48, 48);
        private static readonly Color CardBody = Color.FromArgb(30, 30, 30);
        private static readonly Color OptAccent = Color.FromArgb(200, 30, 35);
        private static readonly Color OptText = Color.Silver;

        private readonly List<NrsCheckBox> _allChecks = new();

        private IEnumerable<NrsCheckBox> OptionChecks => _allChecks;

        // Rebuilds the options area as: a row of a few "main" options up top, with everything
        // else tucked into collapsible category cards (accordion). Re-parents the existing
        // NrsCheckBox controls so all their wired-up logic (CLI tags, rename context menu,
        // select-all) keeps working unchanged.
        private void BuildOptionsUi()
        {
            pnlOptions.Height = 250;
            panelLogs.Height = Math.Max(110, panelLogs.Height - 68);

            tabelOptions.Controls.Clear();
            pnlOptions.Controls.Remove(tabelOptions);
            pnlOptions.BackColor = OptBg;
            pnlOptions.Padding = new Padding(0);

            var width = Math.Max(420, pnlOptions.ClientSize.Width - 24);

            var accordion = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill,
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoScroll = true,
                BackColor = OptBg,
                Padding = new Padding(2, 4, 2, 2)
            };
            var main = new Panel { Dock = DockStyle.Top, Height = 86, BackColor = OptBg };

            pnlOptions.Controls.Add(accordion);
            pnlOptions.Controls.Add(main);

            // ---- Main (always-visible) options ------------------------------------------------
            main.Controls.Add(new Label
            {
                Text = "MAIN",
                ForeColor = Color.Gray,
                Font = new Font("Segoe UI Semibold", 7.5f, FontStyle.Bold),
                Location = new Point(10, 6),
                AutoSize = true
            });

            var mainChecks = new[] { chkDecryptMethods, chkDeobCFlow, chkPatchAntiTD, chkDecryptStrings };
            var colW = (width - 24) / 2;
            for (var i = 0; i < mainChecks.Length; i++)
            {
                var cb = Style(mainChecks[i], colW - 8, main.BackColor);
                cb.Location = new Point(10 + i % 2 * colW, 28 + i / 2 * 28);
                main.Controls.Add(cb);
            }

            // Select All / Unselect All toggle (top-right).
            chkSelectUnSelectAll.AutoSize = false;
            chkSelectUnSelectAll.Dock = DockStyle.None;
            chkSelectUnSelectAll.Size = new Size(120, 22);
            chkSelectUnSelectAll.ForeColor = OptText;
            chkSelectUnSelectAll.BackColor = main.BackColor;
            chkSelectUnSelectAll.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            chkSelectUnSelectAll.Location = new Point(width - 128, 6);
            main.Controls.Add(chkSelectUnSelectAll);

            // ---- Collapsible category cards ---------------------------------------------------
            accordion.Controls.Add(MakeCard("Decryption", width,
                chkDecryptBools, chkDecryptResources, chkDecryptTokens, chkDecryptHiddenCalls));
            accordion.Controls.Add(MakeCard("Cleanup / CFG", width,
                chkRemoveRefProxies, chkRemJunks, chkRemCalls, chkKeepOldMaxStack, chkRemSn));
            accordion.Controls.Add(MakeCard("Dumps", width,
                chkDumpDNRAsm, chkDumpCosturaAsm));
            accordion.Controls.Add(MakeCard("Renaming", width,
                chkRename, chkRenameShort, chkKeepTypes, chkPreserveAll));
        }

        private Control MakeCard(string title, int width, params NrsCheckBox[] checks)
        {
            var card = new FlowLayoutPanel
            {
                FlowDirection = FlowDirection.TopDown,
                WrapContents = false,
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                Margin = new Padding(2, 0, 2, 8),
                BackColor = OptBg
            };

            var header = new Panel
            {
                Width = width,
                Height = 30,
                BackColor = CardHeader,
                Cursor = Cursors.Hand,
                Margin = new Padding(0)
            };
            var accent = new Panel { Dock = DockStyle.Left, Width = 3, BackColor = OptAccent };
            var glyph = new Label
            {
                Text = "+",
                ForeColor = OptAccent,
                Font = new Font("Segoe UI", 11f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleCenter,
                Dock = DockStyle.Left,
                Width = 28
            };
            var caption = new Label
            {
                Text = title,
                ForeColor = Color.Gainsboro,
                Font = new Font("Segoe UI Semibold", 9f, FontStyle.Bold),
                TextAlign = ContentAlignment.MiddleLeft,
                Dock = DockStyle.Fill
            };
            var count = new Label
            {
                Text = checks.Length.ToString(),
                ForeColor = Color.Gray,
                Font = new Font("Segoe UI", 8.5f),
                TextAlign = ContentAlignment.MiddleRight,
                Dock = DockStyle.Right,
                Width = 34
            };
            header.Controls.Add(caption);
            header.Controls.Add(count);
            header.Controls.Add(glyph);
            header.Controls.Add(accent);

            const int cols = 3;
            var colW = (width - 16) / cols;
            var rows = (checks.Length + cols - 1) / cols;
            var body = new Panel
            {
                Width = width,
                Height = 8 + rows * 26 + 4,
                BackColor = CardBody,
                Margin = new Padding(0),
                Visible = false
            };
            for (var i = 0; i < checks.Length; i++)
            {
                var cb = Style(checks[i], colW - 8, CardBody);
                cb.Location = new Point(8 + i % cols * colW, 8 + i / cols * 26);
                body.Controls.Add(cb);
            }

            void Toggle(object s, EventArgs e)
            {
                body.Visible = !body.Visible;
                glyph.Text = body.Visible ? "\u2212" : "+";
            }

            header.Click += Toggle;
            caption.Click += Toggle;
            glyph.Click += Toggle;
            count.Click += Toggle;
            header.MouseEnter += (_, _) => header.BackColor = CardHeaderHover;
            header.MouseLeave += (_, _) => header.BackColor = CardHeader;

            card.Controls.Add(header);
            card.Controls.Add(body);
            return card;
        }

        private NrsCheckBox Style(NrsCheckBox cb, int width, Color back)
        {
            cb.AutoSize = false;
            cb.Dock = DockStyle.None;
            cb.Anchor = AnchorStyles.Top | AnchorStyles.Left;
            cb.Size = new Size(width, 22);
            cb.Margin = new Padding(0);
            cb.ForeColor = OptText;
            cb.BackColor = back;
            if (cb != chkSelectUnSelectAll && !_allChecks.Contains(cb))
                _allChecks.Add(cb);
            return cb;
        }
    }
}
