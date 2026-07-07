using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading;

namespace NrsAgent
{
    // Minimal AppDomainManager that logs every first-chance and unhandled exception (with full
    // stack and inner exceptions) to a file. Injected into the real target process via the
    // APPDOMAIN_MANAGER_ASM/TYPE env vars to diagnose startup failures without touching the JIT.
    public sealed class ExLogManager : AppDomainManager
    {
        private static int _started;
        private static string _log;

        public override void InitializeNewDomain(AppDomainSetup appDomainInfo)
        {
            base.InitializeNewDomain(appDomainInfo);
            Hook();
        }

        public ExLogManager() => Hook();

        private static void Hook()
        {
            if (Interlocked.Exchange(ref _started, 1) == 1) return;
            _log = Environment.GetEnvironmentVariable("NRS_EXLOG")
                   ?? Path.Combine(Path.GetTempPath(), "exlog.txt");
            AppDomain.CurrentDomain.FirstChanceException += OnFirstChance;
            AppDomain.CurrentDomain.UnhandledException += OnUnhandled;
            Write("=== ExLogManager attached pid=" + System.Diagnostics.Process.GetCurrentProcess().Id);
        }

        private static void OnFirstChance(object sender, FirstChanceExceptionEventArgs e)
        {
            try { Write("[FirstChance] " + Describe(e.Exception)); }
            catch { }
        }

        private static void OnUnhandled(object sender, UnhandledExceptionEventArgs e)
        {
            try { Write("[Unhandled terminating=" + e.IsTerminating + "] " + Describe(e.ExceptionObject as Exception)); }
            catch { }
        }

        private static string Describe(Exception ex)
        {
            if (ex == null) return "<null>";
            var s = ex.GetType().FullName + ": " + ex.Message;
            // A managed stack trace string only names methods; for pinpointing a NullRef inside a
            // baked, CFG-obfuscated body we need the failing IL offset + metadata token of each frame.
            try
            {
                var st = new StackTrace(ex, true);
                var sb = new StringBuilder();
                for (var i = 0; i < st.FrameCount; i++)
                {
                    var f = st.GetFrame(i);
                    var m = f.GetMethod();
                    var tok = 0;
                    try { tok = m.MetadataToken; } catch { }
                    sb.Append($"\n  at {m?.DeclaringType?.FullName}::{m?.Name} tok=0x{tok:X8} ilOffset=0x{f.GetILOffset():X} nativeOffset=0x{f.GetNativeOffset():X}");
                }
                s += sb.ToString();
            }
            catch { if (!string.IsNullOrEmpty(ex.StackTrace)) s += "\n" + ex.StackTrace; }
            if (ex.InnerException != null) s += "\n--- inner ---\n" + Describe(ex.InnerException);
            return s;
        }

        private static void Write(string msg)
        {
            try { File.AppendAllText(_log, DateTime.Now.ToString("HH:mm:ss.fff") + "  " + msg + "\n\n"); }
            catch { }
        }
    }
}
