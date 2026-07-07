using System;
using System.Windows.Forms;

namespace NecroBitStudio
{
    internal static class Program
    {
        [STAThread]
        private static void Main(string[] args)
        {
            ApplicationConfiguration.Initialize();
            var initialTarget = args != null && args.Length > 0 ? args[0] : null;
            Application.Run(new MainForm(initialTarget));
        }
    }
}
