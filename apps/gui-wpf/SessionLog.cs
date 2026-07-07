using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;

namespace MeruDevTools.Gui.Wpf;

/// <summary>
/// Session logger that starts writing the instant the compiled executable is
/// launched (before any window is shown). Every run appends a timestamped file
/// so a build can be diagnosed just by launching it and sending back the log.
///
/// Log location (first writable wins):
///   1. %MERU_LOG_DIR%                         (explicit override)
///   2. &lt;dir-of-exe&gt;\logs
///   3. %LOCALAPPDATA%\MeruDevTools\logs       (fallback when exe dir is read-only)
///   4. %TEMP%\MeruDevTools-logs               (last resort)
/// </summary>
public static class SessionLog
{
    private static readonly object Gate = new();
    private static string? _path;
    private static bool _initialized;

    /// <summary>Absolute path of the active log file, or null if logging is disabled.</summary>
    public static string? Path => _path;

    /// <summary>
    /// Directory where session logs are written. Uses the active log file's
    /// directory when available, otherwise resolves the same location the
    /// session logger would use. Never throws.
    /// </summary>
    public static string LogDirectory
    {
        get
        {
            if (_path is not null)
            {
                var dir = System.IO.Path.GetDirectoryName(_path);
                if (!string.IsNullOrEmpty(dir))
                {
                    return dir!;
                }
            }
            try
            {
                return ResolveLogDir();
            }
            catch
            {
                return System.IO.Path.Combine(System.IO.Path.GetTempPath(), "MeruDevTools-logs");
            }
        }
    }

    /// <summary>
    /// Open the log and write the launch banner. Safe to call more than once;
    /// only the first call has an effect. Never throws.
    /// </summary>
    public static void Initialize()
    {
        lock (Gate)
        {
            if (_initialized)
            {
                return;
            }
            _initialized = true;

            try
            {
                string dir = ResolveLogDir();
                Directory.CreateDirectory(dir);
                string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
                _path = System.IO.Path.Combine(dir, $"meru-gui-{stamp}.log");

                var asm = Assembly.GetEntryAssembly();
                string ver = asm?.GetName().Version?.ToString() ?? "unknown";
                string exe = Environment.ProcessPath ?? asm?.Location ?? "unknown";

                var sb = new StringBuilder();
                sb.AppendLine("===== MeruDevTools GUI session log =====");
                sb.AppendLine($"launched   : {DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} (local)");
                sb.AppendLine($"exe        : {exe}");
                sb.AppendLine($"version    : {ver}");
                sb.AppendLine($"pid        : {Environment.ProcessId}");
                sb.AppendLine($"user       : {Environment.UserName}@{Environment.MachineName}");
                sb.AppendLine($"os         : {Environment.OSVersion} ({(Environment.Is64BitProcess ? "x64" : "x86")})");
                sb.AppendLine($"clr        : {Environment.Version}");
                sb.AppendLine($"cwd        : {Environment.CurrentDirectory}");
                sb.AppendLine($"cmdline    : {Environment.CommandLine}");
                sb.AppendLine($"log file   : {_path}");
                sb.AppendLine("----------------------------------------");

                File.WriteAllText(_path, sb.ToString());
            }
            catch
            {
                // Logging must never break the app.
                _path = null;
            }
        }
    }

    /// <summary>Append a timestamped, categorised line to the session log.</summary>
    public static void Write(string category, string message)
    {
        if (!_initialized)
        {
            Initialize();
        }
        if (_path is null)
        {
            return;
        }
        string line = $"[{DateTime.Now:HH:mm:ss.fff}] {category,-8}: {message}{Environment.NewLine}";
        lock (Gate)
        {
            try
            {
                File.AppendAllText(_path, line);
            }
            catch
            {
                // ignore — never break the app for a log write
            }
        }
        Debug.WriteLine(line.TrimEnd());
    }

    public static void Info(string message) => Write("info", message);
    public static void Action(string message) => Write("action", message);
    public static void Error(string message) => Write("ERROR", message);

    private static string ResolveLogDir()
    {
        string? overrideDir = Environment.GetEnvironmentVariable("MERU_LOG_DIR");
        if (!string.IsNullOrWhiteSpace(overrideDir))
        {
            return overrideDir!;
        }

        string exe = Environment.ProcessPath ?? Assembly.GetEntryAssembly()?.Location ?? "";
        string? exeDir = string.IsNullOrEmpty(exe) ? null : System.IO.Path.GetDirectoryName(exe);
        if (!string.IsNullOrEmpty(exeDir) && IsWritable(exeDir))
        {
            return System.IO.Path.Combine(exeDir!, "logs");
        }

        string local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (!string.IsNullOrEmpty(local))
        {
            return System.IO.Path.Combine(local, "MeruDevTools", "logs");
        }

        return System.IO.Path.Combine(System.IO.Path.GetTempPath(), "MeruDevTools-logs");
    }

    private static bool IsWritable(string dir)
    {
        try
        {
            string probe = System.IO.Path.Combine(dir, $".meru-write-{Guid.NewGuid():N}.tmp");
            File.WriteAllText(probe, "");
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
