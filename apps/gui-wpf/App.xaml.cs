using System.Windows;
using System.Windows.Threading;

namespace MeruDevTools.Gui.Wpf;

public partial class App : Application
{
    public App()
    {
        // Begin the session log the instant the process starts — before any
        // window is shown — so a launched build always leaves a trace.
        SessionLog.Initialize();
        SessionLog.Info("App constructed; wiring global exception handler.");

        // Never let a background failure from the native host tear down the shell.
        DispatcherUnhandledException += OnUnhandledException;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        SessionLog.Info($"OnStartup: {e.Args.Length} arg(s); showing main window.");
        base.OnStartup(e);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        SessionLog.Info($"OnExit: exit code {e.ApplicationExitCode}.");
        base.OnExit(e);
    }

    private static void OnUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        SessionLog.Error($"Unhandled: {e.Exception}");
        MessageBox.Show(e.Exception.Message, "MeruDevTools", MessageBoxButton.OK, MessageBoxImage.Error);
        e.Handled = true;
    }
}
