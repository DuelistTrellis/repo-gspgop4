using System;
using System.Runtime.InteropServices;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using MeruDevTools.Host;

namespace MeruDevTools.Gui.Avalonia;

public partial class MainWindow : Window
{
    public MainWindow()
    {
        InitializeComponent();
        Opened += OnOpened;
    }

    private void OnOpened(object? sender, EventArgs e)
    {
        var os = RuntimeInformation.IsOSPlatform(OSPlatform.Linux) ? "Linux/Kali" : "Windows";
        PlatformLabel.Text = $"cross-platform (Avalonia) — {os}";
        StatusText.Text = $"MeruDevTools — {os} — Ring control active";
    }

    // ---- Ring -2 (SMM) ----
    private void OnRm2Ping(object? sender, RoutedEventArgs e) => AppendRm2("[PING] Sending SMI# 0xBD...");
    private void OnRm2Install(object? sender, RoutedEventArgs e)
    {
        AppendRm2("[INSTALL] Installing ring -2 handler...");
        AppendRm2("[INSTALL] Strategy: DXE Driver (ESP) or CommBuffer exploit (runtime)");
    }
    private void OnRm2ReadMem(object? sender, RoutedEventArgs e) => AppendRm2($"[READ_PHYS] Reading from PA {Rm2AddrBox.Text}...");
    private void OnRm2WriteMem(object? sender, RoutedEventArgs e) => AppendRm2("[WRITE_PHYS] Write — use with caution!");
    private void OnRm2ReadMsr(object? sender, RoutedEventArgs e) => AppendRm2($"[READ_MSR] Reading MSR {Rm2AddrBox.Text}...");
    private void OnRm2WriteMsr(object? sender, RoutedEventArgs e) => AppendRm2("[WRITE_MSR] Write MSR — use with caution!");
    private void OnRm2StealthBp(object? sender, RoutedEventArgs e) => AppendRm2($"[STEALTH_BP] Setting invisible HW breakpoint at {Rm2AddrBox.Text}...");
    private void OnRm2DumpRegion(object? sender, RoutedEventArgs e) => AppendRm2($"[DUMP] Dumping {Rm2SizeBox.Text} bytes from {Rm2AddrBox.Text}...");
    private void OnRm2VerifyVmm(object? sender, RoutedEventArgs e) => AppendRm2("[VERIFY_VMM] Checking VMM integrity from ring -2...");
    private void OnRm2Periodic(object? sender, RoutedEventArgs e) => AppendRm2("[PERIODIC] Enabling periodic SMI timer (1ms)...");
    private void AppendRm2(string msg) => Rm2Log.Text += $"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n";

    // ---- Ring -1 (VMM) ----
    private void OnRm1LoadVmm(object? sender, RoutedEventArgs e) => AppendRm1("[LOAD] Loading MeruVMM...");
    private void OnRm1UnloadVmm(object? sender, RoutedEventArgs e) => AppendRm1("[UNLOAD] Unloading VMM...");
    private void OnRm1PtStart(object? sender, RoutedEventArgs e) => AppendRm1("[PT] Starting Intel PT trace...");
    private void OnRm1PtStop(object? sender, RoutedEventArgs e) => AppendRm1("[PT] Stopping Intel PT...");
    private void OnRm1BtsStart(object? sender, RoutedEventArgs e) => AppendRm1("[BTS] Starting Branch Trace Store...");
    private void OnRm1BtsStop(object? sender, RoutedEventArgs e) => AppendRm1("[BTS] Stopping BTS...");
    private void OnRm1Snapshot(object? sender, RoutedEventArgs e) => AppendRm1("[SNAPSHOT] Taking memory snapshot...");
    private void OnRm1Restore(object? sender, RoutedEventArgs e) => AppendRm1("[RESTORE] Restoring from snapshot...");
    private void OnRm1EptTrap(object? sender, RoutedEventArgs e) => AppendRm1("[EPT] Setting W^X trap on target pages...");
    private void OnRm1Altp2m(object? sender, RoutedEventArgs e) => AppendRm1("[ALTP2M] Creating alternate EPT view...");
    private void OnRm1JitHook(object? sender, RoutedEventArgs e) => AppendRm1("[JIT] Hooking CLR JIT compiler via EPT...");
    private void OnRm1MethodDump(object? sender, RoutedEventArgs e) => AppendRm1("[DUMP] Dumping JIT-compiled method bodies...");
    private void OnRm1CaptureIl(object? sender, RoutedEventArgs e) => AppendRm1("[CAPTURE] Waiting for decrypted IL (EPT W^X trap)...");
    private void OnRm1RebuildAsm(object? sender, RoutedEventArgs e) => AppendRm1("[REBUILD] Rebuilding .NET assembly from captured bodies...");
    private void OnRm1FullStrip(object? sender, RoutedEventArgs e)
    {
        AppendRm1("[FULL_STRIP] Automated pipeline: Load → Hook JIT → W^X traps → Escalate to ring -2 → Rebuild");
    }
    private void AppendRm1(string msg) => Rm1Log.Text += $"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n";

    // ---- Ring 0 (Driver) ----
    private void OnR0Load(object? sender, RoutedEventArgs e) => AppendR0("[LOAD] Loading kernel driver (insmod meru_kmon.ko)...");
    private void OnR0Status(object? sender, RoutedEventArgs e)
    {
        var isLinux = RuntimeInformation.IsOSPlatform(OSPlatform.Linux);
        var dev = isLinux ? "/dev/meru_kmon" : @"\\.\MeruKmon";
        AppendR0($"[STATUS] Checking device: {dev}");
        R0Platform.Text = $"Platform: {(isLinux ? "Linux (Kali)" : "Windows")}";
    }
    private void OnR0QueryCaps(object? sender, RoutedEventArgs e) => AppendR0("[CAPS] Querying VMM capabilities...");
    private void OnR0TriggerSmi(object? sender, RoutedEventArgs e) => AppendR0("[SMI] Triggering Software SMI (OUT 0xB2, 0xBD)...");
    private void OnR0AllocComm(object? sender, RoutedEventArgs e) => AppendR0("[ALLOC] Allocating physically-contiguous CommBuffer (4KB)...");
    private void OnR0ProcessList(object? sender, RoutedEventArgs e) => AppendR0("[PROC] Listing processes...");
    private void OnR0ReadKernel(object? sender, RoutedEventArgs e) => AppendR0("[READ] Reading kernel memory...");
    private void OnR0IoctlMon(object? sender, RoutedEventArgs e) => AppendR0("[IOCTL_MON] Starting IOCTL monitoring...");
    private void AppendR0(string msg) => R0Log.Text += $"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n";

    // ---- Ring 3 (.NET) ----
    private async void OnR3Browse(object? sender, RoutedEventArgs e)
    {
        var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Select .NET assembly",
            FileTypeFilter = new[]
            {
                new FilePickerFileType("Managed assemblies") { Patterns = new[] { "*.exe", "*.dll" } },
                new FilePickerFileType("All files") { Patterns = new[] { "*.*" } }
            }
        });
        if (files.Count > 0)
            R3TargetBox.Text = files[0].Path.LocalPath;
    }
    private void OnR3Analyze(object? sender, RoutedEventArgs e)
    {
        var target = R3TargetBox.Text;
        if (string.IsNullOrEmpty(target))
        {
            R3ProtInfo.Text = "Select a .NET assembly first.";
            return;
        }
        AppendR3($"[ANALYZE] Analyzing {System.IO.Path.GetFileName(target)}...");
        R3ProtInfo.Text = "Analyzing... detecting protectors (Reactor, ConfuserEx, Themida .NET, custom)";
    }
    private void OnR3StaticStrip(object? sender, RoutedEventArgs e) => AppendR3("[STATIC] Static deprotection (ring 3 only)...");
    private void OnR3EmuStrip(object? sender, RoutedEventArgs e) => AppendR3("[EMU] Emulator-based stripping...");
    private void OnR3VmmStrip(object? sender, RoutedEventArgs e) => AppendR3("[VMM] Escalating to ring -1 for VMM strip...");
    private void OnR3SmmStrip(object? sender, RoutedEventArgs e) => AppendR3("[SMM] Escalating to ring -2 for stealth monitoring...");
    private void OnR3FullAuto(object? sender, RoutedEventArgs e)
    {
        AppendR3("[AUTO] Full Auto: static → emulator → VMM (ring -1) → SMM (ring -2)");
        R3StripStatus.Text = "Pipeline: RUNNING — auto-escalation on detection";
    }
    private void AppendR3(string msg) => R3Log.Text += $"[{DateTime.Now:HH:mm:ss.fff}] {msg}\n";

    // ---- Visualization ----
    private void OnVisMemMap(object? sender, RoutedEventArgs e) { }
    private void OnVisCfg(object? sender, RoutedEventArgs e) { }
    private void OnVisLayers(object? sender, RoutedEventArgs e) { }
    private void OnVisTimeline(object? sender, RoutedEventArgs e) { }
}
