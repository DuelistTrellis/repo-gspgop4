using de4vmp.Core;

namespace de4vmp.Core.Cli;

// Minimal, dependency-free entrypoint so the unified engine / GUI can invoke the vendored
// de4vmp (VMProtect .NET) static devirtualizer as a process, mirroring how the net10 vmanalyzer
// and csstruct helpers are launched. The original de4vmp CLI (Spectre.Console / Figgle banner) is
// intentionally dropped; the devirtualizer writes its "<name>_devirtualized.<ext>" output itself.
internal static class Program
{
    private sealed class ConsoleLogger : ILogger
    {
        public void Debug(object sender, string message) => Console.WriteLine($"[debug] {message}");
        public void Warning(object sender, string message) => Console.WriteLine($"[warn ] {message}");
        public void Information(object sender, string message) => Console.WriteLine($"[info ] {message}");
    }

    private static int Main(string[] args)
    {
        if (args.Length != 1)
        {
            Console.Error.WriteLine("usage: de4vmp.Core <path-to-vmprotect-protected-.net-assembly>");
            return 2;
        }

        var logger = new ConsoleLogger();
        try
        {
            var context = new DevirtualizationContext(args);
            new Devirtualizer(logger).Devirtualize(context);
            return 0;
        }
        catch (DevirtualizationException ex)
        {
            Console.Error.WriteLine($"devirtualization failed: {ex.Message}");
            return 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"unexpected error: {ex}");
            return 1;
        }
    }
}
