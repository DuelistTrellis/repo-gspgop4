using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using HarmonyLib;

// vmtrace — dynamic tracer for the .NET Reactor 7.5 virtual machine.
//
// Stage 1 (this tool): recover the interpreter's opcode -> handler table. The VM keeps an
// instance field of type Dictionary<opcode, handlerDelegate> that is populated in its constructor.
// We Harmony-patch the dispatcher entry point, and on the first dispatch (the table is already
// built by then) reflect the field and dump every (opcode -> handler method) pair. Combined with a
// static read of each handler body this yields the VM's instruction semantics, which the lifter needs.
internal static class Program
{
    [DllImport("kernel32.dll")]
    private static extern uint SetErrorMode(uint mode);

    [StructLayout(LayoutKind.Sequential)]
    private struct MemoryBasicInformation
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    [DllImport("kernel32.dll")]
    private static extern int VirtualQuery(IntPtr address, out MemoryBasicInformation buffer, int length);

    // First-chance exception diagnostics. A vectored handler runs before any SEH/CLR frame, so it sees
    // the .NET Reactor 7.5 anti-tamper access violation at the exact instruction that raises it — which
    // is what we need to identify (and ultimately neutralize) the native integrity check that otherwise
    // tears the capture down. The handler is purely observational (returns CONTINUE_SEARCH) so it never
    // changes the target's control flow; it just records the first few distinct faults to a diag file.
    [UnmanagedFunctionPointer(CallingConvention.StdCall)]
    private delegate int VectoredHandlerDel(IntPtr exceptionPointers);

    [DllImport("kernel32.dll")]
    private static extern IntPtr AddVectoredExceptionHandler(uint first, VectoredHandlerDel handler);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetModuleFileName(IntPtr hModule, System.Text.StringBuilder lpFilename, uint nSize);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool GetModuleHandleEx(uint flags, IntPtr address, out IntPtr module);

    private const int ExceptionContinueSearch = 0;
    private const uint ExceptionAccessViolation = 0xC0000005;
    private static VectoredHandlerDel _veh; // pinned so the GC never reclaims the native-callable delegate
    private static string _diagPath;
    private static readonly HashSet<long> _seenFaults = new HashSet<long>();
    private static int _faultLog;

    private static FieldInfo _tableField;
    private static Type _vmType;
    private static string _outPath;
    private static string _imagePath;
    private static volatile bool _dumped;
    private static bool _inspect;
    private static bool _probe;
    private static bool _trace;
    private static bool _forceDecrypt;
    private static string _midsInPath;
    private static string _allowListPath;
    private static Harmony _harmony;
    private static MethodInfo _dispatcher;

    // --trace state: the runtime ground-truth eval-stack depth at every executed VM instruction. The static
    // lifter computes per-block stack depth from fixed per-handler pop/push counts, which is wrong at the
    // variable-arity reflection call sites; capturing the real depth lets the recompiler thread the eval
    // stack across basic-block boundaries (destack) with correct slot counts instead of guessing.
    private static FieldInfo _fEval;   // 29D732C9 : Stack<cell>  (eval stack)
    private static FieldInfo _fIp;     // 56274CF4 : Int64        (bytecode read pointer)
    private static FieldInfo _fRel;    // 1DD4260F : Int32        (candidate relative PC)
    private static long _imageBase;
    [ThreadStatic] private static Stack<int> _midCtx;          // current methodId nesting (per thread)
    [ThreadStatic] private static Stack<int> _baseCtx;         // eval-stack depth at each frame's entry
    [ThreadStatic] private static bool _inHook;                // reentrancy guard for our own prefixes
    // methodId -> (ipKey -> depthBefore). ipKey is the raw IP (post-opcode) read at the handler prefix.
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<int, System.Collections.Concurrent.ConcurrentDictionary<long, int>> _trace0
        = new System.Collections.Concurrent.ConcurrentDictionary<int, System.Collections.Concurrent.ConcurrentDictionary<long, int>>();
    private static string _midsPath;
    private static long _fireCount;

    private static int Main(string[] args)
    {
        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: vmtrace <target> <out-opcode-table.tsv> [budgetSec]");
            return 2;
        }

        // Don't let an unhandled native fault (the VM reads bytecode from now-stripped native memory)
        // pop a WER modal — we only need the table, which is built before that read.
        SetErrorMode(0x0001 | 0x0002 | 0x8000);

        InstallAssemblyResolver(Path.GetDirectoryName(Path.GetFullPath(args[0])));

        _inspect = args.Contains("--inspect");
        _probe = args.Contains("--probe");
        _trace = args.Contains("--trace");
        _forceDecrypt = args.Contains("--force-decrypt");
        var fdIdx = Array.IndexOf(args, "--force-decrypt");
        if (fdIdx >= 0 && fdIdx + 1 < args.Length && !args[fdIdx + 1].StartsWith("--"))
            _midsInPath = Path.GetFullPath(args[fdIdx + 1]);
        var alIdx = Array.IndexOf(args, "--allow");
        if (alIdx >= 0 && alIdx + 1 < args.Length) _allowListPath = Path.GetFullPath(args[alIdx + 1]);
        var target = Path.GetFullPath(args[0]);
        _outPath = Path.GetFullPath(args[1]);
        _imagePath = _outPath + ".image.bin";
        _diagPath = _outPath + ".faults.txt";
        var budgetSec = args.Length >= 3 && int.TryParse(args[2], out var b) ? b : 20;

        InstallFaultDiagnostics();

        var asm = Assembly.LoadFrom(target);

        // --costura <dir>: extract the Costura.Fody-embedded dependencies (MetroFramework, HexBox, ...) from
        // the live assembly's manifest resources and write them to <dir>. These deps are needed as ilverify
        // references — without them devirt's verification gate fails methods that touch embedded types with a
        // spurious "Failed to load assembly" rather than a real CIL error. Done here (post-LoadFrom) so the
        // protected/packed assembly's resources are already mapped in memory.
        var costIdx = Array.IndexOf(args, "--costura");
        if (costIdx >= 0 && costIdx + 1 < args.Length)
        {
            DumpCostura(asm, Path.GetFullPath(args[costIdx + 1]));
            return 0;
        }

        if (!FindVm(asm, out _vmType, out var dispatcher, out _tableField))
        {
            Console.Error.WriteLine("[vmtrace] VM type not found");
            return 3;
        }

        Console.WriteLine($"[vmtrace] VM type={_vmType.FullName} dispatcher={dispatcher.Name} tableField={_tableField.Name}");

        // Probing doesn't need the app to reach a virtualized method: construct the VM directly (its ctor
        // builds the opcode table) and probe the handlers in isolation. Far more reliable than waiting on
        // a flaky runtime dispatch.
        if (_probe && TryDirectProbe())
            return 0;

        _harmony = new Harmony("necrobit.vmtrace");
        _dispatcher = dispatcher;

        // --force-decrypt: don't rely on the protected app surviving its own startup. .NET Reactor decrypts
        // each virtualized method's bytecode lazily, on the *first* dispatch of that methodId, and the decrypt
        // happens at the dispatcher's entry — before the lowered logic runs — so a method that subsequently
        // faults (bad args, native integrity AV) still leaves its plaintext bytecode resident in the mapped
        // image. We construct the VM directly and drive every known methodId through the dispatcher, swallow
        // per-method failures, then dump the (now fully-decrypted) image. This makes the dump independent of
        // how far the app's natural execution gets (the user's run aborts in a TypeInitializationException
        // after ~9 methods; this forces all of them).
        if (_forceDecrypt)
        {
            ForceDecrypt(asm);
            return _dumped ? 0 : 4;
        }

        // --trace: capture ground-truth per-instruction eval-stack depth (see _trace0). Patch the dispatcher
        // to track the current methodId nesting, and every distinct opcode handler to sample (ip, depth).
        if (_trace)
        {
            _midsPath = _outPath + ".trace.tsv";
            RunTrace(asm, dispatcher, budgetSec);
            return _dumped ? 0 : 4;
        }

        var prefix = new HarmonyMethod(typeof(Program).GetMethod(nameof(DispatcherPrefix),
            BindingFlags.Static | BindingFlags.NonPublic));
        _harmony.Patch(dispatcher, prefix);
        Console.WriteLine("[vmtrace] dispatcher patched; running entry point...");

        RunEntryPoint(asm, budgetSec);

        if (!_dumped)
            Console.Error.WriteLine("[vmtrace] dispatcher never executed — table not captured (need a run path that hits a virtualized method)");
        return _dumped ? 0 : 4;
    }

    // Runtime eval-stack-depth tracer. The dispatcher Dispatch(object[] args, int methodId) is the per-method
    // VM entry; its prefix/postfix maintain a thread-local methodId stack (handles VM->VM calls/recursion).
    // Each distinct opcode handler gets a shared prefix that, while a method context is active, records the
    // current bytecode IP and eval-stack Count — the depth *before* that instruction executes. After the run
    // we also dump the opcode table and live image so a single invocation yields everything devirt needs.
    private static void RunTrace(Assembly asm, MethodInfo dispatcher, int budgetSec)
    {
        _fEval = _vmType.GetField("29D732C9", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        _fIp = _vmType.GetField("56274CF4", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        _fRel = _vmType.GetField("1DD4260F", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        if (_fEval == null || _fIp == null)
        {
            Console.Error.WriteLine("[vmtrace] trace: eval/ip field not found (29D732C9/56274CF4)");
            return;
        }
        _imageBase = Marshal.GetHINSTANCE(_vmType.Module).ToInt64();

        var disPre = new HarmonyMethod(typeof(Program).GetMethod(nameof(TraceDispatchPre), BindingFlags.Static | BindingFlags.NonPublic));
        var disPost = new HarmonyMethod(typeof(Program).GetMethod(nameof(TraceDispatchPost), BindingFlags.Static | BindingFlags.NonPublic));
        _harmony.Patch(dispatcher, disPre, disPost);

        var hPre = new HarmonyMethod(typeof(Program).GetMethod(nameof(TraceHandlerPre), BindingFlags.Static | BindingFlags.NonPublic));
        var patched = new HashSet<MethodBase>();
        var table = (IDictionary)_tableField.GetValue(GetOrBuildVm(asm));
        foreach (DictionaryEntry e in table)
        {
            var mi = (e.Value as Delegate)?.Method;
            if (mi == null || mi == dispatcher || !patched.Add(mi)) continue;
            try { _harmony.Patch(mi, hPre); }
            catch (Exception ex) { Console.WriteLine($"[vmtrace] trace: cannot patch {mi.Name}: {ex.Message}"); }
        }
        Console.WriteLine($"[vmtrace] trace: dispatcher + {patched.Count} handlers patched; imageBase=0x{_imageBase:X}; running...");

        RunEntryPoint(asm, budgetSec);

        WriteTrace();
    }

    // Construct the VM via its ctor (its ctor builds the opcode table) so the handler set can be enumerated
    // before the app reaches a virtualized method. Falls back to null on failure (then handler patching is
    // skipped and only the dispatcher-level depth is unavailable).
    private static object GetOrBuildVm(Assembly asm)
    {
        foreach (var ctor in _vmType.GetConstructors(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                     .OrderBy(c => c.GetParameters().Length))
        {
            try
            {
                var ps = ctor.GetParameters();
                var args = ps.Select(p => p.ParameterType.IsValueType ? Activator.CreateInstance(p.ParameterType) : null).ToArray();
                var vm = ctor.Invoke(args);
                if (_tableField.GetValue(vm) is IDictionary d && d.Count > 0) return vm;
            }
            catch { }
        }
        throw new InvalidOperationException("could not construct VM to enumerate handlers");
    }

    private static void TraceDispatchPre(object __instance, object[] __args)
    {
        if (_midCtx == null) { _midCtx = new Stack<int>(); _baseCtx = new Stack<int>(); }
        // Dispatch(object[] args, int methodId): the second arg is the methodId (image offset).
        var mid = __args != null && __args.Length >= 2 && __args[1] is int m ? m : -1;
        _midCtx.Push(mid);
        // The eval stack is one Stack<cell> shared by every (possibly nested) VM call on this instance, so the
        // raw Count at a handler includes the caller's residual frame. Snapshot the depth at this frame's entry
        // and report frame-relative depth (depth - base) so each method's stack starts at 0.
        int baseDepth = 0;
        try { baseDepth = (_fEval.GetValue(__instance) as ICollection)?.Count ?? 0; } catch { }
        _baseCtx.Push(baseDepth);
    }

    private static void TraceDispatchPost()
    {
        if (_midCtx != null && _midCtx.Count > 0) _midCtx.Pop();
        if (_baseCtx != null && _baseCtx.Count > 0) _baseCtx.Pop();
    }

    private static void TraceHandlerPre(object __instance)
    {
        if (_inHook || __instance == null) return;
        var ctx = _midCtx;
        if (ctx == null || ctx.Count == 0) return;
        _inHook = true;
        try
        {
            var mid = ctx.Peek();
            if (mid < 0) return;
            var stk = _fEval.GetValue(__instance) as ICollection;
            var raw = stk?.Count ?? -1;
            var basd = _baseCtx != null && _baseCtx.Count > 0 ? _baseCtx.Peek() : 0;
            var depth = raw < 0 ? -1 : raw - basd; // frame-relative eval-stack depth
            var ip = Convert.ToInt64(_fIp.GetValue(__instance));
            var rel = _fRel != null ? Convert.ToInt64(_fRel.GetValue(__instance)) : -1;
            // Diagnostic: which field tracks the live cursor? Key by both ip-base and rel; whichever varies is
            // the program counter. depthBefore is the ground truth we ultimately need per block head.
            var key = rel & 0xFFFFFFFFL;
            var perMethod = _trace0.GetOrAdd(mid, _ => new System.Collections.Concurrent.ConcurrentDictionary<long, int>());
            // Encode min depth in low 16 bits, max depth in high 16 bits: if min != max for an offset the
            // eval-stack depth there is path-dependent (unstructured), which would make destack unsound.
            var enc = (depth & 0xFFFF) | (depth << 16);
            perMethod.AddOrUpdate(key, enc, (_, old) =>
            {
                var mn = Math.Min(old & 0xFFFF, depth);
                var mx = Math.Max(old >> 16, depth);
                return (mn & 0xFFFF) | (mx << 16);
            });
            System.Threading.Interlocked.Increment(ref _fireCount);
        }
        catch { }
        finally { _inHook = false; }
    }

    private static void WriteTrace()
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# imageBase\t0x{_imageBase:X}\tfires\t{_fireCount}");
        sb.AppendLine("# methodId\trel\tminDepth\tmaxDepth");
        long samples = 0, conflicts = 0;
        foreach (var mid in _trace0.Keys.OrderBy(x => x))
        {
            foreach (var kv in _trace0[mid].OrderBy(x => x.Key))
            {
                var rel = (int)(kv.Key & 0xFFFFFFFFL);
                var mn = kv.Value & 0xFFFF;
                var mx = kv.Value >> 16;
                if (mn != mx) conflicts++;
                sb.AppendLine($"{mid}\t{rel}\t{mn}\t{mx}");
                samples++;
            }
        }
        File.WriteAllText(_midsPath, sb.ToString());
        Console.WriteLine($"[vmtrace] trace: {_trace0.Count} methods, {samples} offsets ({conflicts} path-dependent), {_fireCount} fires -> {_midsPath}");
        if (_trace0.Count > 0) _dumped = true;
    }

    // Serialize the live opcode dispatch table (opcode -> handler delegate) exactly as devirt expects it.
    private static void WriteOpcodeTable(IDictionary dict)
    {
        var sb = new StringBuilder();
        sb.AppendLine("# opcode\tkeyHex\thandlerType::handlerMethod\thandlerToken");
        var rows = new List<(uint key, string handler, int tok)>();
        foreach (DictionaryEntry e in dict)
        {
            var del = e.Value as Delegate;
            var mi = del?.Method;
            rows.Add((Convert.ToUInt32(e.Key), $"{mi?.DeclaringType?.Name}::{mi?.Name}", mi?.MetadataToken ?? 0));
        }
        foreach (var r in rows.OrderBy(x => x.key))
            sb.AppendLine($"{r.key}\t0x{r.key:X8}\t{r.handler}\t0x{r.tok:X8}");
        File.WriteAllText(_outPath, sb.ToString());
    }

    // Read the methodId column (decimal, first field) from a vm-analysis methodids.tsv. This list is a
    // committed analysis artifact (the static name/offset map of all virtualized methods); it is the same
    // file the devirt step consumes, so force-decrypt and devirt always agree on the method set.
    private static List<int> ReadMethodIds(string path)
    {
        var ids = new List<int>();
        var seen = new HashSet<int>();
        foreach (var raw in File.ReadAllLines(path))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line[0] == '#') continue;
            var first = line.Split('\t')[0].Trim();
            if (!int.TryParse(first, out var id)) continue; // skips the "methodId" header
            if (seen.Add(id)) ids.Add(id);
        }
        return ids;
    }

    // Locate the methodids.tsv to drive. Prefer an explicit --force-decrypt <file>; otherwise probe the
    // usual locations (next to the opcode-table output, the target folder, or the repo's vm-analysis dir).
    private static string ResolveMethodIdsPath(string target)
    {
        if (!string.IsNullOrEmpty(_midsInPath) && File.Exists(_midsInPath)) return _midsInPath;
        var candidates = new List<string>();
        var outDir = Path.GetDirectoryName(Path.GetFullPath(_outPath));
        var tgtDir = Path.GetDirectoryName(Path.GetFullPath(target));
        if (outDir != null) candidates.Add(Path.Combine(outDir, "methodids.tsv"));
        if (tgtDir != null) candidates.Add(Path.Combine(tgtDir, "methodids.tsv"));
        var here = Path.GetDirectoryName(typeof(Program).Assembly.Location);
        for (var d = here; d != null; d = Path.GetDirectoryName(d))
            candidates.Add(Path.Combine(d, "vm-analysis", "methodids.tsv"));
        return candidates.FirstOrDefault(File.Exists);
    }

    // Drive every known methodId through the dispatcher to force lazy bytecode decryption, then dump the
    // fully-decrypted live image. Independent of the target's natural execution path (see the call site in
    // Main): the decrypt fires at the dispatcher entry, so each method's plaintext lands in the mapped image
    // even when invoking it then faults. Per-method failures are expected and swallowed.
    private static void ForceDecrypt(Assembly asm)
    {
        _dispatcher = _dispatcher ?? FindVmDispatcher();

        var midsPath = ResolveMethodIdsPath(asm.Location);
        if (midsPath == null)
        {
            Console.Error.WriteLine("[vmtrace-fd] no methodids.tsv found; pass it as --force-decrypt <file> " +
                                    "(it is the same vm-analysis/methodids.tsv the devirt step consumes)");
            return;
        }

        List<int> methodIds;
        try { methodIds = ReadMethodIds(midsPath); }
        catch (Exception ex) { Console.Error.WriteLine($"[vmtrace-fd] cannot read {midsPath}: {ex.Message}"); return; }
        if (methodIds.Count == 0) { Console.Error.WriteLine($"[vmtrace-fd] no methodIds parsed from {midsPath}"); return; }
        Console.WriteLine($"[vmtrace-fd] driving {methodIds.Count} methodIds from {midsPath}");

        object vm = null;

        // Driving a real virtualized method with garbage arguments can make it hang (it may enter an infinite
        // loop or a blocking wait). Decryption, though, happens at the dispatcher entry — before the method's
        // logic runs — so once a dispatch has been live for a moment its plaintext is already resident in the
        // shared module image and the still-running call can be abandoned. Each methodId is therefore driven on
        // its own short-lived background thread joined with a timeout; on timeout we abandon that thread and
        // rebuild a fresh VM for the next method (the abandoned instance is poisoned, but the image — addressed
        // by the module base, shared across instances — already holds the decrypted body). An overall budget
        // bounds the total time. Reflection wraps callee exceptions in TargetInvocationException.
        var perMethodMs = int.TryParse(Environment.GetEnvironmentVariable("VMTRACE_FD_TIMEOUT_MS"), out var t) && t > 0 ? t : 2000;
        var overallSec = int.TryParse(Environment.GetEnvironmentVariable("VMTRACE_FD_BUDGET_SEC"), out var bs) && bs > 0 ? bs : 600;
        Console.WriteLine($"[vmtrace-fd] perMethodTimeout={perMethodMs}ms overallBudget={overallSec}s");

        int ok = 0, threw = 0, timedOut = 0;
        var swAll = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < methodIds.Count; i++)
        {
            if (swAll.Elapsed.TotalSeconds >= overallSec)
            {
                Console.WriteLine($"[vmtrace-fd] overall budget {overallSec}s reached at {i}/{methodIds.Count}; stopping early");
                break;
            }
            if (vm == null)
            {
                try { vm = GetOrBuildVm(asm); }
                catch (Exception ex) { Console.Error.WriteLine($"[vmtrace-fd] could not (re)construct VM: {ex.Message}"); break; }
            }

            var mid = methodIds[i];
            var capturedVm = vm;
            Exception err = null;
            var th = new Thread(() =>
            {
                try { _dispatcher.Invoke(capturedVm, new object[] { new object[32], mid }); }
                catch (Exception ex) { err = ex; }
            }) { IsBackground = true, Priority = ThreadPriority.BelowNormal };
            th.SetApartmentState(ApartmentState.STA);
            th.Start();

            if (th.Join(perMethodMs))
            {
                if (err == null) ok++; else threw++;
            }
            else
            {
                timedOut++;
                vm = null; // poison & rebuild: the body is already decrypted; let this thread run to GC/exit
            }

            if ((i + 1) % 64 == 0 || i + 1 == methodIds.Count)
                Console.WriteLine($"[vmtrace-fd] {i + 1}/{methodIds.Count} (ran={ok} faulted={threw} timedOut={timedOut})");
        }
        Console.WriteLine($"[vmtrace-fd] forced decrypt complete: ran={ok} faulted={threw} timedOut={timedOut} in {swAll.Elapsed.TotalSeconds:F1}s");
        if (vm == null)
        {
            try { vm = GetOrBuildVm(asm); }
            catch (Exception ex) { Console.Error.WriteLine($"[vmtrace-fd] could not construct VM for dump: {ex.Message}"); return; }
        }

        try { WriteOpcodeTable((IDictionary)_tableField.GetValue(vm)); }
        catch (Exception ex) { Console.WriteLine("[vmtrace-fd] opcode table write failed: " + ex.Message); }
        DumpImage(vm);
        _dumped = true;
    }

    // Re-resolve the dispatcher MethodInfo from the (already located) VM type. Only used as a fallback.
    private static MethodInfo FindVmDispatcher()
    {
        foreach (var m in _vmType.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
        {
            var ps = m.GetParameters();
            if (!m.IsStatic && ps.Length == 2 && ps[0].ParameterType == typeof(object[]) &&
                ps[1].ParameterType == typeof(int) && m.ReturnType == typeof(object))
                return m;
        }
        throw new InvalidOperationException("dispatcher method not found on VM type");
    }

    private static void DispatcherPrefix(object __instance)
    {
        if (_dumped || __instance == null) return;
        try
        {
            if (!(_tableField.GetValue(__instance) is IDictionary dict)) return;
            if (_inspect) { _dumped = true; InspectVm(__instance, dict); return; }
            if (_probe) { _dumped = true; ProbeHandlers(__instance, dict); return; }
            WriteOpcodeTable(dict);
            DumpImage(__instance);
            _dumped = true;
            Console.WriteLine($"[vmtrace] opcode table dumped: {dict.Count} entries -> {_outPath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("[vmtrace] dump failed: " + ex.Message);
        }
    }

    // Extracts Costura.Fody-embedded assemblies. Costura stores each dependency as a manifest resource named
    // "costura.<name>.dll[.compressed]" (deflate-compressed when ".compressed"). Two resolution paths are
    // tried: (1) read the named resources directly off the main assembly; (2) fall back to whatever the app
    // already pulled into the AppDomain (in-memory, Location=="") if direct resources are unavailable. The
    // emitted DLLs become ilverify reference inputs (VM_EXTRA_REFS) for the devirt verification gate.
    private static void DumpCostura(Assembly asm, string outDir)
    {
        Directory.CreateDirectory(outDir);
        int n = 0;
        var names = asm.GetManifestResourceNames();
        Console.WriteLine($"[vmtrace] {names.Length} manifest resources");
        foreach (var rn in names)
        {
            var low = rn.ToLowerInvariant();
            if (!low.StartsWith("costura.")) continue;
            var compressed = low.EndsWith(".compressed");
            var baseName = rn.Substring("costura.".Length);
            if (compressed) baseName = baseName.Substring(0, baseName.Length - ".compressed".Length);
            try
            {
                using (var rs = asm.GetManifestResourceStream(rn))
                {
                    if (rs == null) continue;
                    var outFile = Path.Combine(outDir, baseName);
                    using (var fs = File.Create(outFile))
                    {
                        if (compressed)
                            using (var ds = new System.IO.Compression.DeflateStream(rs, System.IO.Compression.CompressionMode.Decompress))
                                ds.CopyTo(fs);
                        else rs.CopyTo(fs);
                    }
                    n++;
                    Console.WriteLine($"[vmtrace] costura -> {outFile}");
                }
            }
            catch (Exception ex) { Console.WriteLine($"[vmtrace] costura {rn} failed: {ex.Message}"); }
        }

        // Fallback / supplement: persist any already-loaded in-memory assemblies (Costura loads deps via
        // Assembly.Load(byte[]) so their Location is empty). Re-extract them through their own manifest if
        // they were not captured above.
        if (n == 0)
            Console.WriteLine("[vmtrace] no costura.* resources found; the assembly may name them differently (see list above)");
        Console.WriteLine($"[vmtrace] extracted {n} embedded assemblies -> {outDir}");
    }

    // Dumps the live VM instance layout: every instance field with its runtime value/type, plus the
    // element ("cell") type used by the eval stack and locals list. Needed to design the handler probe.
    private static void InspectVm(object vm, IDictionary table)
    {
        var sb = new StringBuilder();
        sb.AppendLine("=== VM instance fields ===");
        Type cellType = null, evalStackType = null;
        foreach (var f in _vmType.GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public))
        {
            object val = null; string valStr;
            try { val = f.GetValue(vm); valStr = Describe(val); } catch (Exception e) { valStr = "<" + e.GetType().Name + ">"; }
            sb.AppendLine($"{f.Name}\t{f.FieldType.FullName}\t{valStr}");
            var ft = f.FieldType;
            if (ft.IsGenericType && ft.GetGenericTypeDefinition() == typeof(Stack<>))
            { evalStackType = ft; if (cellType == null) cellType = ft.GetGenericArguments()[0]; }
        }

        foreach (var nt in _vmType.GetNestedTypes(BindingFlags.Public | BindingFlags.NonPublic))
        {
            sb.AppendLine($"\n=== nested type {nt.Name} (base={nt.BaseType?.Name}) ===");
            sb.AppendLine("-- ctors --");
            foreach (var c in nt.GetConstructors(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                sb.AppendLine("  .ctor(" + string.Join(", ", c.GetParameters().Select(p => p.ParameterType.Name)) + ")");
            sb.AppendLine("-- fields --");
            foreach (var cf in nt.GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic))
                sb.AppendLine($"  {cf.Name} : {cf.FieldType.FullName}");
            sb.AppendLine("-- methods --");
            foreach (var cm in nt.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
                sb.AppendLine($"  {cm.ReturnType.Name} {cm.Name}(" + string.Join(", ", cm.GetParameters().Select(p => p.ParameterType.Name)) + ")");
        }

        // Helper methods on the VM with a single object/object-ish signature (push/pop/extract candidates).
        sb.AppendLine("\n=== VM instance helper methods (arity<=1) ===");
        foreach (var m in _vmType.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly))
        {
            var ps = m.GetParameters();
            if (ps.Length > 1) continue;
            sb.AppendLine($"  {m.ReturnType.Name} {m.Name}(" + string.Join(", ", ps.Select(p => p.ParameterType.Name)) + ")");
        }

        File.WriteAllText(_outPath, sb.ToString());
        Console.WriteLine($"[vmtrace] VM inspection dumped -> {_outPath} (cellType={cellType?.Name}, evalStack={evalStackType?.Name})");
    }

    // Dynamic semantics probe for the pure-arithmetic/comparison opcodes (the ones that can't be read
    // statically because each handler body is itself obfuscated). For each allow-listed handler we set up
    // the eval stack with known operands, invoke the handler, read the produced cell, and match the result
    // against every candidate IL op over several operand vectors. The op that matches all vectors wins.
    private static bool TryDirectProbe()
    {
        foreach (var ctor in _vmType.GetConstructors(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                     .OrderBy(c => c.GetParameters().Length))
        {
            try
            {
                var ps = ctor.GetParameters();
                var args = ps.Select(p => p.ParameterType.IsValueType ? Activator.CreateInstance(p.ParameterType) : null).ToArray();
                var vm = ctor.Invoke(args);
                if (!(_tableField.GetValue(vm) is IDictionary dict) || dict.Count == 0) continue;
                Console.WriteLine($"[vmtrace] direct-constructed VM (ctor arity {ps.Length}), table={dict.Count}");
                ProbeHandlers(vm, dict);
                return true;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[vmtrace] ctor arity {ctor.GetParameters().Length} failed: {(ex.InnerException ?? ex).GetType().Name}");
            }
        }
        Console.WriteLine("[vmtrace] direct construction failed; falling back to runtime dispatch");
        return false;
    }

    private static void ProbeHandlers(object vm, IDictionary table)
    {
        // Remove our hook so any re-entrant dispatcher call during probing runs normally (no recursion).
        try { _harmony?.Unpatch(_dispatcher, HarmonyPatchType.All, _harmony.Id); } catch { }

        var evalField = _vmType.GetFields(BindingFlags.Instance | BindingFlags.NonPublic)
            .First(f => f.FieldType.IsGenericType && f.FieldType.GetGenericTypeDefinition() == typeof(Stack<>)
                        && f.FieldType.GetGenericArguments()[0].Name == "17E6050D" || f.Name == "29D732C9");
        var push = _vmType.GetMethods(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            .First(m => m.ReturnType == typeof(void) && m.GetParameters().Length == 1 &&
                        m.GetParameters()[0].ParameterType.Name == "727E6ED3");
        var pop = _vmType.GetMethods(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)
            .First(m => m.ReturnType.Name == "727E6ED3" && m.GetParameters().Length == 0 && m.Name == "1E13755B");
        var cellBase = push.GetParameters()[0].ParameterType;
        Type CellFor(Type prim) => _vmType.GetNestedTypes(BindingFlags.NonPublic | BindingFlags.Public)
            .First(t => cellBase.IsAssignableFrom(t) &&
                        t.GetConstructors(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                         .Any(c => c.GetParameters().Length == 1 && c.GetParameters()[0].ParameterType == prim));
        var intCellType = CellFor(typeof(int));
        var longCellType = CellFor(typeof(long));
        var dblCellType = CellFor(typeof(double));
        var getVal = cellBase.GetMethod("02DBA12B", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);

        HashSet<string> allow = null;
        if (_allowListPath != null && File.Exists(_allowListPath))
            allow = new HashSet<string>(File.ReadAllLines(_allowListPath).Select(l => l.Trim()).Where(l => l.Length > 0));

        if (evalField.GetValue(vm) == null)
            evalField.SetValue(vm, Activator.CreateInstance(evalField.FieldType));
        var stack = (IEnumerable)evalField.GetValue(vm);

        // opcode -> handler delegate
        var op2del = new Dictionary<int, Delegate>();
        foreach (DictionaryEntry e in table) op2del[Convert.ToInt32(e.Key)] = e.Value as Delegate;

        // Each config picks an operand cell type + arity. A handler is classified by whichever config
        // produces a result that matches a candidate op across all operand vectors. Typed variants of the
        // same op (i4/i8/r4/r8 add, ...) all map to the same CIL op, which is what the lifter needs.
        object IC(long v) => Activator.CreateInstance(intCellType, (int)v);
        object LC(long v) => Activator.CreateInstance(longCellType, v);
        object DC(double v) => Activator.CreateInstance(dblCellType, v);
        var iv = new (long a, long b)[] { (20, 6), (-8, 3), (12, 10), (7, 7) };
        var dv = new (double a, double b)[] { (20, 6), (-8, 3), (12, 10), (7, 7) };

        var sb = new StringBuilder();
        sb.AppendLine("opcode\thandler\tclassified\tconfig\tnote");

        foreach (var kv in op2del.OrderBy(x => x.Key))
        {
            var del = kv.Value;
            var name = del?.Method?.Name;
            if (name == null) continue;
            if (allow != null && !allow.Contains(name)) continue;

            string classified = "?", usedConfig = "", lastNote = "";

            // (configName, operand cells per vector, candidate map per vector, isDouble)
            bool TryBinary(string cfg, Func<long, object> mk)
            {
                HashSet<string> surv = null; string note = "";
                foreach (var (a, b) in iv)
                {
                    if (!RunHandler(vm, stack, push, pop, getVal, del, new[] { mk(a), mk(b) }, out var res, out note)) { surv = new HashSet<string>(); break; }
                    if (!TryLong(res, out var r)) { note = "nonNumeric:" + (res?.GetType().Name ?? "null"); surv = new HashSet<string>(); break; }
                    var m = CandidateOps(a, b).Where(c => c.Value == r).Select(c => c.Key);
                    surv = surv == null ? new HashSet<string>(m) : new HashSet<string>(surv.Intersect(m));
                    if (surv.Count == 0) break;
                }
                lastNote = note;
                if (surv != null && surv.Count > 0) { classified = string.Join("|", surv.OrderBy(x => x)); usedConfig = cfg; return true; }
                return false;
            }
            bool TryBinaryD(string cfg)
            {
                HashSet<string> surv = null; string note = "";
                foreach (var (a, b) in dv)
                {
                    if (!RunHandler(vm, stack, push, pop, getVal, del, new[] { DC(a), DC(b) }, out var res, out note)) { surv = new HashSet<string>(); break; }
                    if (!TryDouble(res, out var r)) { note = "nonNumeric:" + (res?.GetType().Name ?? "null"); surv = new HashSet<string>(); break; }
                    var m = CandidateOpsD(a, b).Where(c => Math.Abs(c.Value - r) < 1e-9).Select(c => c.Key);
                    surv = surv == null ? new HashSet<string>(m) : new HashSet<string>(surv.Intersect(m));
                    if (surv.Count == 0) break;
                }
                lastNote = note;
                if (surv != null && surv.Count > 0) { classified = string.Join("|", surv.OrderBy(x => x)); usedConfig = cfg; return true; }
                return false;
            }
            bool TryUnary(string cfg, Func<long, object> mk)
            {
                HashSet<string> surv = null; string note = "";
                foreach (var a in new long[] { 20, -8, 12, 7 })
                {
                    if (!RunHandler(vm, stack, push, pop, getVal, del, new[] { mk(a) }, out var res, out note)) { surv = new HashSet<string>(); break; }
                    if (!TryLong(res, out var r)) { note = "nonNumeric:" + (res?.GetType().Name ?? "null"); surv = new HashSet<string>(); break; }
                    var m = UnaryOps(a).Where(c => c.Value == r).Select(c => c.Key);
                    surv = surv == null ? new HashSet<string>(m) : new HashSet<string>(surv.Intersect(m));
                    if (surv.Count == 0) break;
                }
                lastNote = note;
                if (surv != null && surv.Count > 0) { classified = string.Join("|", surv.OrderBy(x => x)); usedConfig = cfg; return true; }
                return false;
            }

            var _ = TryBinary("i4", IC) || TryBinary("i8", LC) || TryBinaryD("r8") || TryUnary("un_i4", IC) || TryUnary("un_i8", LC);

            ClearStack(stack);
            sb.AppendLine($"{kv.Key}\t{name}\t{classified}\t{usedConfig}\t{(classified == "?" ? lastNote : "")}");
        }

        File.WriteAllText(_outPath, sb.ToString());
        Console.WriteLine($"[vmtrace] handler probe dumped -> {_outPath}");

        StateProbe(vm, stack, push, getVal, intCellType, op2del);
        BranchProbe(vm, stack, push, intCellType, op2del);
    }

    // Operand-wired probe for the control-flow handlers. A branch reads an inline int32 target from the
    // bytecode stream (the live read pointer is the Int64 field 56274CF4) and, if taken, overwrites that
    // pointer with the branch destination; if not taken it merely advances past the operand. We point the
    // read pointer at a small native buffer holding a recognizable target, invoke the handler under several
    // stack conditions, and observe the resulting pointer: an advance-by-{2,4,8} means "not taken", any
    // other value means "taken". Comparing taken-ness across conditions identifies br/brtrue/brfalse and the
    // compare-branch family, and the stack-pop count gives the branch arity.
    private static void BranchProbe(object vm, IEnumerable stack, MethodInfo push, Type intCellType,
        Dictionary<int, Delegate> op2del)
    {
        var ipField = _vmType.GetField("56274CF4", BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public);
        if (ipField == null) { Console.WriteLine("[vmtrace] IP field 56274CF4 not found; skip branch probe"); return; }
        int Count() => ((ICollection)stack).Count;

        var buf = Marshal.AllocHGlobal(64);
        try
        {
            // Distinct target so a taken branch lands far from the buffer regardless of base/relative math.
            for (var k = 0; k < 64; k += 4) Marshal.WriteInt32(buf, k, 0x40000000);
            var bufL = buf.ToInt64();

            // (label, operands pushed bottom..top)
            var configs = new (string name, long[] ops)[]
            {
                ("none", new long[0]),
                ("z", new long[] { 0 }),
                ("nz", new long[] { 7 }),
                ("eq", new long[] { 5, 5 }),
                ("gt", new long[] { 9, 4 }),
                ("lt", new long[] { 4, 9 }),
            };

            string Taken(long[] ops, Delegate del, out int popped)
            {
                popped = 0;
                ClearStack(stack);
                foreach (var v in ops) push.Invoke(vm, new[] { Activator.CreateInstance(intCellType, (int)v) });
                var before = Count();
                ipField.SetValue(vm, bufL);
                try { del.DynamicInvoke(); }
                catch (Exception ex) { popped = before - Count(); return "threw:" + (ex.InnerException ?? ex).GetType().Name; }
                popped = before - Count();
                var ipAfter = Convert.ToInt64(ipField.GetValue(vm));
                var delta = ipAfter - bufL;
                if (delta == 2 || delta == 4 || delta == 8) return "no(" + delta + ")";
                return "TAKEN(d=" + delta + ")";
            }

            var sb = new StringBuilder();
            sb.AppendLine("opcode\thandler\t" + string.Join("\t", configs.Select(c => c.name)) + "\tpopped\tverdict");
            var seen = new HashSet<string>();
            foreach (var kv in op2del.OrderBy(x => x.Key))
            {
                var del = kv.Value; var name = del?.Method?.Name;
                if (name == null || !seen.Add(name)) continue;
                var cells = new List<string>(); var pops = new List<int>();
                foreach (var c in configs) { cells.Add(Taken(c.ops, del, out var p)); pops.Add(p); }

                bool Tk(int i) => cells[i].StartsWith("TAKEN");
                string verdict;
                if (Tk(0)) verdict = "br(uncond)";
                else if (Tk(1) && !Tk(2)) verdict = "brfalse";
                else if (!Tk(1) && Tk(2)) verdict = "brtrue";
                else if (Tk(3) && !Tk(4) && !Tk(5)) verdict = "beq";
                else if (!Tk(3) && (Tk(4) || Tk(5))) verdict = Tk(4) && !Tk(5) ? "bgt" : (!Tk(4) && Tk(5) ? "blt" : "bne/cmp");
                else if (Tk(3) || Tk(4) || Tk(5)) verdict = "cmp-branch";
                else verdict = "non-branch";
                sb.AppendLine($"{kv.Key}\t{name}\t{string.Join("\t", cells)}\t{string.Join("/", pops)}\t{verdict}");
            }
            var p2 = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_outPath)) ?? ".", "handler_branch.tsv");
            File.WriteAllText(p2, sb.ToString());
            Console.WriteLine($"[vmtrace] branch probe dumped -> {p2}");
        }
        finally { Marshal.FreeHGlobal(buf); }
    }

    // State-effect probe for the structural opcodes that the arithmetic probe can't classify (dup/pop/
    // ldnull/nop): push a known stack shape, invoke the handler, and observe the change in stack depth and
    // the identity of the top cells. Operand-reading handlers (ldc/ldloc/br/...) throw here because no
    // bytecode stream/IP is wired up in isolation; that "reads-operand" signal is itself informative and is
    // combined with the static reader/BCL/field fingerprint to assign the final mnemonic.
    private static void StateProbe(object vm, IEnumerable stack, MethodInfo push, MethodInfo getVal,
        Type intCellType, Dictionary<int, Delegate> op2del)
    {
        int Count() => ((ICollection)stack).Count;
        long? Top(int skip)
        {
            var i = 0;
            foreach (var cell in stack)
            {
                if (i++ < skip) continue;
                try { return Convert.ToInt64(getVal.Invoke(cell, null)); } catch { return null; }
            }
            return null;
        }
        var sb = new StringBuilder();
        sb.AppendLine("opcode\thandler\tdeltaCount\teffect\tnote");
        var seen = new HashSet<string>();
        foreach (var kv in op2del.OrderBy(x => x.Key))
        {
            var del = kv.Value; var name = del?.Method?.Name;
            if (name == null || !seen.Add(name)) continue;

            ClearStack(stack);
            // Known shape: bottom..top = [111, 222, 333]
            push.Invoke(vm, new[] { Activator.CreateInstance(intCellType, 111) });
            push.Invoke(vm, new[] { Activator.CreateInstance(intCellType, 222) });
            push.Invoke(vm, new[] { Activator.CreateInstance(intCellType, 333) });
            var before = Count();
            string effect, note = "";
            try
            {
                del.DynamicInvoke();
                var after = Count();
                var delta = after - before;
                if (delta == 1)
                {
                    var t0 = Top(0); var t1 = Top(1);
                    if (t0 == null) effect = "push-ref/null(ldnull/ldsfld?)";
                    else if (t0 == t1 && t0 == 333) effect = "dup";
                    else effect = $"push-const(top={t0})";
                }
                else if (delta == 0) effect = "nop/inplace";
                else if (delta == -1) effect = "pop";
                else effect = $"consumed{-delta}";
                note = $"after[top..]={Top(0)},{Top(1)}";
            }
            catch (Exception ex) { effect = "reads-operand/throws"; note = (ex.InnerException ?? ex).GetType().Name; }
            sb.AppendLine($"{kv.Key}\t{name}\t{(effect.StartsWith("reads") ? "" : (Count() - before).ToString())}\t{effect}\t{note}");
        }
        var statePath = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(_outPath)) ?? ".", "handler_state.tsv");
        File.WriteAllText(statePath, sb.ToString());
        Console.WriteLine($"[vmtrace] handler state-effect probe dumped -> {statePath}");
    }

    private static bool RunHandler(object vm, IEnumerable stack, MethodInfo push, MethodInfo pop, MethodInfo getVal,
        Delegate del, object[] cells, out object result, out string note)
    {
        result = null; note = "";
        try
        {
            ClearStack(stack);
            foreach (var c in cells) push.Invoke(vm, new[] { c });
            del.DynamicInvoke();
            var resCell = pop.Invoke(vm, null);
            result = getVal.Invoke(resCell, null);
            return true;
        }
        catch (Exception ex) { note = "threw:" + (ex.InnerException ?? ex).GetType().Name; return false; }
    }

    private static bool TryLong(object v, out long r)
    {
        r = 0; try { r = Convert.ToInt64(v); return true; } catch { return false; }
    }
    private static bool TryDouble(object v, out double r)
    {
        r = 0; try { r = Convert.ToDouble(v); return true; } catch { return false; }
    }

    private static Dictionary<string, long> UnaryOps(long a) => new Dictionary<string, long>
    {
        ["neg"] = unchecked(-a),
        ["not"] = ~a,
    };

    private static Dictionary<string, double> CandidateOpsD(double a, double b)
    {
        var d = new Dictionary<string, double>
        {
            ["add"] = a + b,
            ["sub"] = a - b,
            ["sub_rev"] = b - a,
            ["mul"] = a * b,
            ["ceq"] = a == b ? 1 : 0,
            ["cgt"] = a > b ? 1 : 0,
            ["clt"] = a < b ? 1 : 0,
        };
        if (b != 0) { d["div"] = a / b; d["rem"] = a % b; }
        if (a != 0) d["div_rev"] = b / a;
        return d;
    }

    private static void ClearStack(IEnumerable stack)
    {
        var clear = stack.GetType().GetMethod("Clear");
        clear.Invoke(stack, null);
    }

    // Result of "a OP b" for each candidate binary IL op (and unary ops applied to the top operand b).
    private static Dictionary<string, long> CandidateOps(long a, long b)
    {
        var d = new Dictionary<string, long>
        {
            ["add"] = unchecked(a + b),
            ["sub"] = unchecked(a - b),
            ["sub_rev"] = unchecked(b - a),
            ["mul"] = unchecked(a * b),
            ["and"] = a & b,
            ["or"] = a | b,
            ["xor"] = a ^ b,
            ["ceq"] = a == b ? 1 : 0,
            ["cgt"] = a > b ? 1 : 0,
            ["clt"] = a < b ? 1 : 0,
            ["cgt_un"] = (ulong)a > (ulong)b ? 1 : 0,
            ["clt_un"] = (ulong)a < (ulong)b ? 1 : 0,
            ["neg_top"] = unchecked(-b),
            ["not_top"] = ~b,
        };
        if (b != 0) { d["div"] = a / b; d["rem"] = a % b; d["div_un"] = (long)((ulong)a / (ulong)b); d["rem_un"] = (long)((ulong)a % (ulong)b); }
        if (a != 0) { d["div_rev"] = b / a; }
        var sh = (int)(b & 63);
        d["shl"] = unchecked(a << sh);
        d["shr"] = a >> sh;
        d["shr_un"] = (long)((ulong)a >> sh);
        return d;
    }

    private static string Describe(object v)
    {
        if (v == null) return "null";
        var t = v.GetType();
        if (v is IDictionary d) return $"Dictionary[{d.Count}]";
        if (v is ICollection c) return $"{t.Name}[{c.Count}]";
        if (t.IsPrimitive || v is string) return $"{t.Name}={v}";
        return t.Name;
    }

    // The VM addresses its bytecode as (moduleBase + methodId). moduleBase is held in a readonly long
    // field set from Marshal.GetHINSTANCE(module). We copy the whole mapped PE image out to disk so
    // every virtualized method's bytecode (resident in the image) can be disassembled offline from its
    // methodId offset.
    private static void DumpImage(object vmInstance)
    {
        try
        {
            var hinst = Marshal.GetHINSTANCE(_vmType.Module).ToInt64();
            FieldInfo baseField = null;
            foreach (var f in _vmType.GetFields(BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public))
            {
                if (f.FieldType != typeof(long) && f.FieldType != typeof(ulong) && f.FieldType != typeof(IntPtr))
                    continue;
                var v = f.GetValue(vmInstance);
                var asLong = v is IntPtr p ? p.ToInt64() : Convert.ToInt64(v);
                if (asLong == hinst) { baseField = f; break; }
            }

            var basePtr = new IntPtr(hinst);
            var size = ReadSizeOfImage(basePtr);
            Console.WriteLine($"[vmtrace] image base=0x{hinst:X} sizeOfImage=0x{size:X} baseField={(baseField?.Name ?? "<hinstance>")}");
            if (size <= 0 || size > 256 * 1024 * 1024) { Console.WriteLine("[vmtrace] bad image size, skipping image dump"); return; }

            // The mapped image is not one contiguous readable block — sections are page-aligned with
            // gaps/guard pages between them. Copy each committed-readable region into its correct offset
            // and leave gaps zeroed so methodId offsets stay valid.
            var buf = new byte[size];
            long copied = 0;
            var cur = hinst;
            var end = hinst + size;
            while (cur < end)
            {
                if (VirtualQuery(new IntPtr(cur), out var mbi, Marshal.SizeOf<MemoryBasicInformation>()) == 0) break;
                var regBase = mbi.BaseAddress.ToInt64();
                var regSize = mbi.RegionSize.ToInt64();
                if (regSize <= 0) break;
                const uint memCommit = 0x1000;
                const uint readable = 0x02 | 0x04 | 0x08 | 0x20 | 0x40 | 0x80; // RO/RW/WC/XR/XRW/XWC
                const uint pageGuard = 0x100;
                if (mbi.State == memCommit && (mbi.Protect & readable) != 0 && (mbi.Protect & pageGuard) == 0)
                {
                    var from = Math.Max(regBase, hinst);
                    var to = Math.Min(regBase + regSize, end);
                    var len = (int)(to - from);
                    if (len > 0)
                    {
                        Marshal.Copy(new IntPtr(from), buf, (int)(from - hinst), len);
                        copied += len;
                    }
                }

                cur = regBase + regSize;
            }

            File.WriteAllBytes(_imagePath, buf);
            Console.WriteLine($"[vmtrace] image dumped: {size} bytes ({copied} readable) -> {_imagePath}");
        }
        catch (Exception ex)
        {
            Console.WriteLine("[vmtrace] image dump failed: " + ex.Message);
        }
    }

    private static int ReadSizeOfImage(IntPtr basePtr)
    {
        // PE: e_lfanew @ 0x3C; SizeOfImage @ optionalHeader+56, optionalHeader @ peSig(4)+coff(20).
        var eLfanew = Marshal.ReadInt32(basePtr, 0x3C);
        var optHeader = eLfanew + 4 + 20;
        return Marshal.ReadInt32(basePtr, optHeader + 56);
    }

    // Installs the vectored exception handler that records the first distinct native faults. .NET
    // Reactor 7.5's runtime integrity check deliberately raises an access violation to abort a
    // tampered/hooked run; logging its faulting instruction + owning module is the first step to
    // neutralizing it. Handler stays observational (CONTINUE_SEARCH) so normal first-chance SEH that
    // Reactor itself relies on is untouched.
    private static void InstallFaultDiagnostics()
    {
        try
        {
            _veh = VectoredHandler;
            AddVectoredExceptionHandler(1, _veh);
        }
        catch (Exception ex)
        {
            Console.WriteLine("[vmtrace] could not install fault diagnostics: " + ex.Message);
        }
    }

    private static int VectoredHandler(IntPtr exceptionPointers)
    {
        try
        {
            if (exceptionPointers == IntPtr.Zero || _faultLog >= 32) return ExceptionContinueSearch;
            // EXCEPTION_POINTERS { PEXCEPTION_RECORD ExceptionRecord; PCONTEXT ContextRecord; }
            var record = Marshal.ReadIntPtr(exceptionPointers, 0);
            if (record == IntPtr.Zero) return ExceptionContinueSearch;
            // EXCEPTION_RECORD { DWORD Code; DWORD Flags; PEXCEPTION_RECORD Inner; PVOID Address;
            //                    DWORD NumberParameters; ULONG_PTR ExceptionInformation[15]; }  (x86 layout)
            var code = (uint)Marshal.ReadInt32(record, 0);
            // Only the genuinely-fatal status codes matter (skip benign first-chance C#/CLR exceptions
            // such as 0xE0434352 which the runtime raises and handles all the time).
            if (code != ExceptionAccessViolation && code != 0xC0000094 /*int div-by-zero*/ &&
                code != 0x80000003 /*breakpoint*/ && code != 0xC000001D /*illegal instr*/)
                return ExceptionContinueSearch;
            var addr = Marshal.ReadIntPtr(record, 8 + IntPtr.Size);          // faulting instruction
            var accessed = Marshal.ReadIntPtr(record, 12 + 3 * IntPtr.Size); // ExceptionInformation[1]
            var key = addr.ToInt64();
            lock (_seenFaults)
            {
                if (!_seenFaults.Add(key)) return ExceptionContinueSearch;
                _faultLog++;
            }

            var module = "<unknown>";
            long rva = 0;
            try
            {
                const uint fromAddress = 0x00000004; // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                const uint unchanged = 0x00000002;   // GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
                if (GetModuleHandleEx(fromAddress | unchanged, addr, out var hMod) && hMod != IntPtr.Zero)
                {
                    var sb = new StringBuilder(260);
                    if (GetModuleFileName(hMod, sb, (uint)sb.Capacity) > 0) module = sb.ToString();
                    rva = addr.ToInt64() - hMod.ToInt64();
                }
            }
            catch { }

            var line = $"fault code=0x{code:X8} addr=0x{key:X} accessed=0x{accessed.ToInt64():X} module={module} rva=0x{rva:X}";
            Console.WriteLine("[vmtrace] " + line);
            try { File.AppendAllText(_diagPath, line + Environment.NewLine); } catch { }
        }
        catch { }
        return ExceptionContinueSearch;
    }

    // Resolves the app's Costura/Reactor-embedded dependencies (MetroFramework, Be.Windows.Forms.HexBox,
    // ...) from the target's own folder and any sibling *_DynamicDump folder produced by the slayer's
    // dynamic dump. Without this the entry point cannot run far enough to dispatch a virtualized method
    // (the run path immediately throws FileNotFoundException on the first embedded type it touches).
    private static void InstallAssemblyResolver(string baseDir)
    {
        if (string.IsNullOrEmpty(baseDir)) return;
        var probeDirs = new List<string> { baseDir };
        try
        {
            foreach (var d in Directory.GetDirectories(baseDir, "*_DynamicDump"))
                probeDirs.Add(d);
        }
        catch { }

        AppDomain.CurrentDomain.AssemblyResolve += (_, e) =>
        {
            var name = new AssemblyName(e.Name).Name;
            foreach (var dir in probeDirs)
            {
                foreach (var ext in new[] { ".dll", ".exe" })
                {
                    var p = Path.Combine(dir, name + ext);
                    if (!File.Exists(p)) continue;
                    try { return Assembly.LoadFrom(p); } catch { }
                }
            }
            return null;
        };
    }

    private static bool FindVm(Assembly asm, out Type vmType, out MethodInfo dispatcher, out FieldInfo tableField)
    {
        vmType = null; dispatcher = null; tableField = null;
        // Costura/Reactor pack the app's dependencies (MetroFramework, Be.Windows.Forms.HexBox, ...) as
        // embedded resources that only resolve once the app's runtime assembly resolver is installed —
        // which has not happened yet at this point. Reflecting a field/parameter whose type lives in one
        // of those assemblies therefore throws FileNotFoundException/TypeLoadException. The VM type itself
        // only references mscorlib (Dictionary<int,Delegate>, object[], int), so we can safely skip any
        // member we cannot fully inspect instead of aborting the whole search on the first bad dependency.
        foreach (var type in SafeGetTypes(asm))
        {
            FieldInfo tf = null;
            FieldInfo[] fields;
            try { fields = type.GetFields(BindingFlags.Instance | BindingFlags.Static | BindingFlags.Public | BindingFlags.NonPublic); }
            catch { continue; }
            foreach (var f in fields)
            {
                Type ft;
                try { ft = f.FieldType; } catch { continue; }
                try
                {
                    if (ft.IsGenericType && ft.GetGenericTypeDefinition() == typeof(Dictionary<,>) &&
                        typeof(Delegate).IsAssignableFrom(ft.GetGenericArguments()[1]))
                    {
                        tf = f;
                        break;
                    }
                }
                catch { }
            }
            if (tf == null) continue;

            MethodInfo[] methods;
            try { methods = type.GetMethods(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.DeclaredOnly); }
            catch { continue; }
            foreach (var m in methods)
            {
                try
                {
                    var ps = m.GetParameters();
                    if (m.IsStatic || ps.Length != 2) continue;
                    if (ps[0].ParameterType != typeof(object[]) || ps[1].ParameterType != typeof(int)) continue;
                    if (m.ReturnType != typeof(object)) continue;
                    vmType = type; dispatcher = m; tableField = tf;
                    return true;
                }
                catch { }
            }
        }

        return false;
    }

    private static IEnumerable<Type> SafeGetTypes(Assembly asm)
    {
        try { return asm.GetTypes(); }
        catch (ReflectionTypeLoadException ex) { return ex.Types.Where(t => t != null); }
    }

    private static void RunEntryPoint(Assembly asm, int budgetSec)
    {
        var ep = asm.EntryPoint;
        if (ep == null) { Console.Error.WriteLine("[vmtrace] no entry point"); return; }

        var done = false;
        var t = new Thread(() =>
        {
            try
            {
                var ps = ep.GetParameters();
                ep.Invoke(null, ps.Length == 0 ? null : new object[] { new string[0] });
            }
            catch (Exception ex)
            {
                Console.WriteLine("[vmtrace] entry point threw: " + (ex.InnerException ?? ex).GetType().Name);
            }
            finally { done = true; }
        });
        t.IsBackground = true;
        t.SetApartmentState(ApartmentState.STA);
        t.Start();

        var sw = System.Diagnostics.Stopwatch.StartNew();
        while (!done && !_dumped && sw.Elapsed.TotalSeconds < budgetSec)
            Thread.Sleep(100);
    }
}
