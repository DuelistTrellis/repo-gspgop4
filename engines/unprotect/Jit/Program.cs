using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security;
using System.Threading;

namespace JitHook
{
    // Dynamic NecroBit dumper: installs a clrjit compileMethod hook so .NET Reactor's own
    // JIT wrapper decrypts each method body for us, then force-JITs every method and records
    // the decrypted IL (+ locals sig / maxStack / EH count) keyed by metadata token.
    //
    // A method whose JIT never returns (anti-tamper trap) is handled by relaunching: the watchdog
    // detects the stall, records the offending token to bad.txt, persists progress, and exits with
    // code 7 so the launcher restarts a fresh process that skips that token. State is keyed by token
    // and merged across runs.
    internal static class Program
    {
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int CompileMethodDel(IntPtr thisPtr, IntPtr corJitInfo, IntPtr methodInfo,
            uint flags, IntPtr nativeEntry, IntPtr nativeSizeOfCode);

        [DllImport("clrjit.dll", CallingConvention = CallingConvention.StdCall)]
        private static extern IntPtr getJit();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualProtect(IntPtr addr, IntPtr size, uint newProtect, out uint oldProtect);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetModuleHandle(string name);

        [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
        private static extern IntPtr GetProcAddress(IntPtr module, string name);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("kernel32.dll")]
        private static extern bool FlushInstructionCache(IntPtr process, IntPtr addr, IntPtr size);

        [DllImport("kernel32.dll")]
        private static extern uint SetErrorMode(uint mode);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int TopLevelExceptionFilterDel(IntPtr exceptionInfo);

        [DllImport("kernel32.dll")]
        private static extern IntPtr SetUnhandledExceptionFilter(TopLevelExceptionFilterDel filter);

        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate int VectoredHandlerDel(IntPtr exceptionPointers);

        [DllImport("kernel32.dll")]
        private static extern IntPtr AddVectoredExceptionHandler(uint first, VectoredHandlerDel handler);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern uint GetModuleFileName(IntPtr hModule, System.Text.StringBuilder lpFilename, uint nSize);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool GetModuleHandleEx(uint flags, IntPtr address, out IntPtr module);

        private const uint PageExecuteReadWrite = 0x40;

        // SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
        private const uint CrashUiSuppressMode = 0x0001 | 0x0002 | 0x8000;
        private const int ExceptionExecuteHandler = 1;
        private const int ExceptionContinueSearch = 0;
        private const uint ExceptionAccessViolation = 0xC0000005;
        // Kept in a static field so the GC never collects the native-callable delegate.
        private static TopLevelExceptionFilterDel _crashFilter;
        private static VectoredHandlerDel _veh;
        private static string _faultPath;
        private static readonly HashSet<long> _seenFaults = new HashSet<long>();
        private static int _faultLog;

        private static CompileMethodDel _original;
        private static CompileMethodDel _hook;
        private static IntPtr _vtable;

        [ThreadStatic] private static bool _inHook;

        private static readonly Dictionary<int, Captured> Result = new Dictionary<int, Captured>();
        private static readonly Dictionary<IntPtr, int> TokenByFtn = new Dictionary<IntPtr, int>();
        private static readonly List<MethodBase> Methods = new List<MethodBase>();
        private static readonly HashSet<int> Done = new HashSet<int>();
        private static readonly HashSet<int> Bad = new HashSet<int>();
        // Optional allowlist of metadata tokens to force-JIT (method selection). When non-empty
        // only these methods are prepared; everything else is left alone. Null/empty = all methods.
        private static HashSet<int> Allow;
        private static readonly object CaptureLock = new object();
        private static volatile bool _capturing;
        private static volatile bool _workerDone;
        private static volatile bool _appDone;
        private static volatile int _currentToken;
        private static long _heartbeat;

        private static string _outPath, _donePath, _badPath;
        private static int _localsPSigOff, _localsCbSigOff;

        private sealed class Captured
        {
            public byte[] Il;
            public uint MaxStack;
            public uint EHCount;
            public byte[] LocalSig;
            // Complete ECMA-335 method body [tiny/fat header .. IL .. EH sections] copied straight
            // out of the buffer Reactor decrypted in memory. The fat header still carries the
            // original localVarSigTok, which stays valid in the unmodified module, so a rebuilder
            // can parse this with dnlib against the same module and recover locals + EH exactly.
            public byte[] RawBody;
        }

        private static int Main(string[] args)
        {
            if (args.Length < 2)
            {
                Console.Error.WriteLine("usage: jithook <target> <out.bin> [budgetSec] [hangMs] [--tokens <file>] [--strip-anti] [--run]");
                return 2;
            }

            var target = Path.GetFullPath(args[0]);
            _outPath = Path.GetFullPath(args[1]);
            _donePath = _outPath + ".done";
            _badPath = _outPath + ".bad";
            _faultPath = _outPath + ".faults.txt";
            InstallAssemblyResolver(Path.GetDirectoryName(target));
            // .NET Reactor 7.5's runtime anti-tamper aborts a JIT-hooked --run by raising a native
            // access violation. Left to default handling the OS pops a Windows Error Reporting modal
            // that freezes the whole process, so the capture never persists and the relaunch loop
            // stalls on a dialog. Suppress every crash UI up front: an unhandled fault now terminates
            // the process immediately (after flushing the bodies captured so far) instead of hanging,
            // and the watchdog/relaunch loop converges as designed. This only affects genuinely
            // unhandled faults — first-chance access violations that Reactor's own SEH handles as part
            // of normal decryption are untouched, so it never regresses a capture that already works.
            SuppressCrashUi();

            var positional = args.Where(a => !a.StartsWith("--")).ToArray();
            var budgetSec = positional.Length >= 3 && int.TryParse(positional[2], out var b) ? b : 240;
            var hangMs = positional.Length >= 4 && int.TryParse(positional[3], out var h) ? h : 6000;
            var tokIdx = Array.IndexOf(args, "--tokens");
            if (tokIdx >= 0 && tokIdx + 1 < args.Length)
            {
                Allow = LoadTokenList(args[tokIdx + 1]);
                Console.WriteLine($"[*] method selection: {Allow.Count} token(s) allowed");
            }

            // The target is run completely unmodified, so .NET Reactor's anti-tamper checksum
            // passes on its own and the NecroBit native runtime (which JIT-decrypts the IL) stays
            // intact. Here we only defuse the debugger-presence probes the protection uses to abort
            // before our force-JIT can decrypt everything.
            if (Array.IndexOf(args, "--strip-anti") >= 0)
                NeutralizeAntiDebug();

            ComputeOffsets();
            LoadState();
            Console.WriteLine($"[*] resume: captured={Result.Count} done={Done.Count} bad={Bad.Count}");

            InstallHook();
            Console.WriteLine("[*] JIT hook installed.");

            var asm = Assembly.LoadFrom(target);
            Console.WriteLine("[*] Loaded: " + asm.FullName);

            BuildMaps(asm);
            Console.WriteLine("[*] Methods mapped: " + TokenByFtn.Count);

            _capturing = true;
            _heartbeat = Stopwatch.GetTimestamp();
            var worker = new Thread(Drive) { IsBackground = true };
            worker.Start();

            // Many NecroBit methods (notably WinForms ctors / InitializeComponent) only get decrypted
            // when the runtime JITs them as part of real execution; a bare RuntimeHelpers.PrepareMethod
            // does not always trigger the native decryptor for them. When --run is given we also invoke
            // the target's entry point on an STA thread so the application's natural startup path flows
            // through the JIT hook and those bodies are captured too. The target runs unmodified, so this
            // is the same "the capture RUNS the executable" behaviour the GUI already warns about.
            var runApp = Array.IndexOf(args, "--run") >= 0;
            if (runApp)
                RunEntryPoint(asm);

            var sw = Stopwatch.StartNew();
            var lastSave = 0L;
            while (!_workerDone || (runApp && !_appDone))
            {
                Thread.Sleep(500);
                var stalledMs = (Stopwatch.GetTimestamp() - Interlocked.Read(ref _heartbeat)) * 1000.0 / Stopwatch.Frequency;
                if (_currentToken != 0 && stalledMs > hangMs)
                {
                    Console.WriteLine($"[!] hang on token 0x{_currentToken:X8} -> recording bad + relaunch");
                    AppendLine(_badPath, _currentToken);
                    WriteCaptured();
                    Console.Out.Flush();
                    Environment.Exit(7);
                }
                if (sw.Elapsed.TotalSeconds > budgetSec)
                {
                    Console.WriteLine("[*] budget hit");
                    break;
                }
                if (sw.ElapsedMilliseconds - lastSave > 5000)
                {
                    WriteCaptured();
                    lastSave = sw.ElapsedMilliseconds;
                    Console.WriteLine($"[*] progress: idx={_idx}/{Methods.Count} captured={ResultCount()} t={(int)sw.Elapsed.TotalSeconds}s");
                }
            }

            _capturing = false;
            Thread.Sleep(150);
            WriteCaptured();
            Console.WriteLine("[*] DONE captured=" + ResultCount() + (_workerDone ? " (complete)" : " (budget)"));
            Console.Out.Flush();
            Environment.Exit(_workerDone ? 0 : 0);
            return 0;
        }

        // Neutralizes .NET Reactor's native anti-debugger without rewriting the target file (which
        // would break anti-tamper and the NecroBit native decryptor). We only patch the canonical
        // IsDebuggerPresent export to return FALSE. The patch body `xor eax,eax ; ret` is encoded
        // identically on x86 and x64 (33 C0 C3) and only overwrites the function prologue, so it is
        // safe regardless of bitness/Windows build. The riskier multi-arg exports (e.g.
        // CheckRemoteDebuggerPresent) are intentionally left alone because hand-written stdcall
        // stubs are architecture-specific and caused access violations on some hosts.
        private static void NeutralizeAntiDebug()
        {
            try
            {
                var k32 = GetModuleHandle("kernel32.dll");
                if (k32 == IntPtr.Zero)
                {
                    Console.WriteLine("[!] anti-debug: kernel32 not found");
                    return;
                }

                // IsDebuggerPresent() -> return FALSE :  xor eax,eax ; ret
                var ok = PatchExport(k32, "IsDebuggerPresent", new byte[] { 0x33, 0xC0, 0xC3 });
                Console.WriteLine($"[*] anti-debugger neutralized (IsDebuggerPresent={ok})");
            }
            catch (Exception ex)
            {
                Console.WriteLine("[!] anti-debug neutralize failed: " + ex.Message);
            }
        }

        // Stops Windows Error Reporting / the CLR from popping a modal crash dialog (which would
        // freeze the process and the relaunch loop). SetErrorMode hides the hard-fault message box;
        // the unhandled-exception filter flushes the captured bodies and returns EXECUTE_HANDLER so
        // the process exits at once with no WerFault round-trip; the managed handler covers faults
        // that surface on the CLR side. None of these intercept handled/first-chance exceptions.
        private static void SuppressCrashUi()
        {
            try { SetErrorMode(CrashUiSuppressMode); } catch { }
            try
            {
                _crashFilter = OnTopLevelException;
                SetUnhandledExceptionFilter(_crashFilter);
            }
            catch { }
            // A vectored handler sees the fault before any SEH/CLR frame, so it pinpoints the .NET
            // Reactor 7.5 anti-tamper access violation that aborts a --run capture. It only records the
            // first distinct fatal faults (CONTINUE_SEARCH afterwards), so Reactor's own first-chance
            // SEH — which the NecroBit decryptor relies on — is left completely untouched.
            try
            {
                _veh = VectoredHandler;
                AddVectoredExceptionHandler(1, _veh);
            }
            catch { }
            try
            {
                AppDomain.CurrentDomain.UnhandledException += (_, __) =>
                {
                    try { WriteCaptured(); Console.Out.Flush(); } catch { }
                };
            }
            catch { }
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static int OnTopLevelException(IntPtr exceptionInfo)
        {
            try { WriteCaptured(); Console.Out.Flush(); } catch { }
            return ExceptionExecuteHandler;
        }

        // Records the first distinct fatal native faults (instruction address + owning module/RVA) to
        // <out>.faults.txt. Observational only: returns CONTINUE_SEARCH so the runtime's normal
        // first-chance handling is preserved. This is the data needed to identify the specific .NET
        // Reactor 7.5 integrity-check site that raises the access violation under a --run capture.
        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static int VectoredHandler(IntPtr exceptionPointers)
        {
            try
            {
                if (exceptionPointers == IntPtr.Zero || _faultLog >= 32) return ExceptionContinueSearch;
                var record = Marshal.ReadIntPtr(exceptionPointers, 0);
                if (record == IntPtr.Zero) return ExceptionContinueSearch;
                var code = (uint)Marshal.ReadInt32(record, 0);
                if (code != ExceptionAccessViolation && code != 0xC0000094 &&
                    code != 0xC000001D && code != 0xC0000096)
                    return ExceptionContinueSearch;
                // EXCEPTION_RECORD: Code(4) Flags(4) Inner(ptr) Address(ptr) NumberParameters(4)
                //                   ExceptionInformation[ptr-sized]...   (x86 layout; tools are win-x86)
                var addr = Marshal.ReadIntPtr(record, 8 + IntPtr.Size);            // faulting instruction
                var accessed = Marshal.ReadIntPtr(record, 12 + 3 * IntPtr.Size);   // ExceptionInformation[1]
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
                    const uint fromAddress = 0x00000004;
                    const uint unchanged = 0x00000002;
                    if (GetModuleHandleEx(fromAddress | unchanged, addr, out var hMod) && hMod != IntPtr.Zero)
                    {
                        var sb = new System.Text.StringBuilder(260);
                        if (GetModuleFileName(hMod, sb, (uint)sb.Capacity) > 0) module = sb.ToString();
                        rva = addr.ToInt64() - hMod.ToInt64();
                    }
                }
                catch { }

                var line = $"fault code=0x{code:X8} addr=0x{key:X} accessed=0x{accessed.ToInt64():X} module={module} rva=0x{rva:X} token=0x{_currentToken:X8}";
                Console.WriteLine("[!] " + line);
                if (_faultPath != null) { try { File.AppendAllText(_faultPath, line + Environment.NewLine); } catch { } }
            }
            catch { }
            return ExceptionContinueSearch;
        }

        // Resolves the app's Costura/Reactor-embedded dependencies from the target's own folder and any
        // sibling *_DynamicDump folder. Without this the entry-point run aborts on the first embedded
        // type it touches (FileNotFoundException), so most of the application — and the NecroBit bodies
        // that only decrypt on real execution — is never reached.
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
                foreach (var ext in new[] { ".dll", ".exe" })
                {
                    var p = Path.Combine(dir, name + ext);
                    if (!File.Exists(p)) continue;
                    try { return Assembly.LoadFrom(p); } catch { }
                }
                return null;
            };
        }

        private static bool PatchExport(IntPtr module, string name, byte[] patch)
        {
            var addr = GetProcAddress(module, name);
            if (addr == IntPtr.Zero) return false;
            if (!VirtualProtect(addr, (IntPtr)patch.Length, PageExecuteReadWrite, out var old)) return false;
            Marshal.Copy(patch, 0, addr, patch.Length);
            VirtualProtect(addr, (IntPtr)patch.Length, old, out _);
            FlushInstructionCache(GetCurrentProcess(), addr, (IntPtr)patch.Length);
            return true;
        }

        private static volatile int _idx;

        private static void Drive()
        {
            for (var i = 0; i < Methods.Count && _capturing; i++)
            {
                _idx = i;
                var m = Methods[i];
                int tok;
                try { tok = m.MetadataToken; } catch { continue; }
                if (Allow != null && Allow.Count > 0 && !Allow.Contains(tok)) continue;
                lock (CaptureLock)
                    if (Done.Contains(tok) || Bad.Contains(tok) || Result.ContainsKey(tok)) continue;

                _currentToken = tok;
                _heartbeat = Stopwatch.GetTimestamp();
                TryPrepare(m);
                _currentToken = 0;
                lock (CaptureLock) Done.Add(tok);
                AppendLine(_donePath, tok);
            }
            _workerDone = true;
        }

        // Invokes the target's managed entry point on a background STA thread so the application's real
        // startup path is JIT-compiled (and therefore NecroBit-decrypted and captured by the hook).
        // Application.Run blocks for the lifetime of the UI, so _appDone usually only flips if the app
        // exits on its own; otherwise the outer budget timer ends the capture and tears the process down.
        private static void RunEntryPoint(Assembly asm)
        {
            var ep = asm.EntryPoint;
            if (ep == null)
            {
                Console.WriteLine("[!] --run: assembly has no entry point");
                _appDone = true;
                return;
            }

            var t = new Thread(() =>
            {
                try
                {
                    Console.WriteLine("[*] running entry point: " + ep.DeclaringType?.FullName + "::" + ep.Name);
                    var ps = ep.GetParameters();
                    ep.Invoke(null, ps.Length == 0 ? null : new object[] { new string[0] });
                }
                catch (Exception ex)
                {
                    Console.WriteLine("[*] entry point returned/threw: " + (ex.InnerException ?? ex).GetType().Name);
                }
                finally { _appDone = true; }
            });
            try { t.SetApartmentState(ApartmentState.STA); } catch { }
            t.IsBackground = true;
            t.Start();
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static void TryPrepare(MethodBase m)
        {
            try { RuntimeHelpers.PrepareMethod(m.MethodHandle); }
            catch { }
        }

        private static void ComputeOffsets()
        {
            var ptr = IntPtr.Size;
            var methodInfoToArgs = 3 * ptr + 5 * 4;
            var sigInfo = 4 + ptr + ptr + 4 + (4 + ptr + 4 + ptr) + ptr + ptr + 4 + ptr + 4;
            var localsBase = methodInfoToArgs + sigInfo;
            var pSigInSig = 4 + ptr + ptr + 4 + (4 + ptr + 4 + ptr) + ptr;
            _localsPSigOff = localsBase + pSigInSig;
            _localsCbSigOff = _localsPSigOff + ptr;
        }

        private static void InstallHook()
        {
            var pJit = getJit();
            _vtable = Marshal.ReadIntPtr(pJit);
            var pCompile = Marshal.ReadIntPtr(_vtable);
            _original = (CompileMethodDel)Marshal.GetDelegateForFunctionPointer(pCompile, typeof(CompileMethodDel));
            _hook = HookedCompileMethod;
            var pHook = Marshal.GetFunctionPointerForDelegate(_hook);

            RuntimeHelpers.PrepareMethod(typeof(Program).GetMethod(nameof(HookedCompileMethod),
                BindingFlags.NonPublic | BindingFlags.Static).MethodHandle);
            RuntimeHelpers.PrepareDelegate(_hook);
            RuntimeHelpers.PrepareDelegate(_original);

            VirtualProtect(_vtable, (IntPtr)IntPtr.Size, PageExecuteReadWrite, out _);
            Marshal.WriteIntPtr(_vtable, pHook);
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static int HookedCompileMethod(IntPtr thisPtr, IntPtr corJitInfo, IntPtr methodInfo,
            uint flags, IntPtr nativeEntry, IntPtr nativeSizeOfCode)
        {
            if (_inHook)
                return _original(thisPtr, corJitInfo, methodInfo, flags, nativeEntry, nativeSizeOfCode);

            _inHook = true;
            try
            {
                if (_capturing && methodInfo != IntPtr.Zero)
                    Capture(methodInfo);
            }
            catch { }
            finally { _inHook = false; }

            return _original(thisPtr, corJitInfo, methodInfo, flags, nativeEntry, nativeSizeOfCode);
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static void Capture(IntPtr methodInfo)
        {
            var ftn = Marshal.ReadIntPtr(methodInfo, 0);
            int token;
            lock (CaptureLock)
            {
                if (!TokenByFtn.TryGetValue(ftn, out token)) return;
                if (Result.ContainsKey(token)) return;
            }

            // Respect the method selection: only record the bodies the user picked. Other methods
            // still flow through the JIT (and decrypt) as a side effect of preparing the selected
            // ones, but we don't persist them.
            if (Allow != null && Allow.Count > 0 && !Allow.Contains(token)) return;

            var ilCode = Marshal.ReadIntPtr(methodInfo, 2 * IntPtr.Size);
            var ilSize = (uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 4);
            var maxStack = (uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 8);
            var ehCount = (uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 12);
            if (ilCode == IntPtr.Zero || ilSize == 0 || ilSize >= 0x100000) return;

            var il = new byte[ilSize];
            Marshal.Copy(ilCode, il, 0, (int)ilSize);

            var rawBody = TryReadFullBody(ilCode, ilSize);

            byte[] localSig = null;
            try
            {
                var pSig = Marshal.ReadIntPtr(methodInfo, _localsPSigOff);
                var cbSig = Marshal.ReadInt32(methodInfo, _localsCbSigOff);
                if (pSig != IntPtr.Zero && cbSig > 0 && cbSig < 0x10000 && Marshal.ReadByte(pSig) == 0x07)
                {
                    localSig = new byte[cbSig];
                    Marshal.Copy(pSig, localSig, 0, cbSig);
                }
            }
            catch { }

            lock (CaptureLock)
                Result[token] = new Captured { Il = il, MaxStack = maxStack, EHCount = ehCount, LocalSig = localSig, RawBody = rawBody };
        }

        // Reads the complete on-disk-format method body out of the in-memory buffer that the JIT
        // was handed (ilCode points just past the header). Returns null if the surrounding bytes
        // don't look like a valid header for this IL, in which case the rebuilder falls back to
        // reconstructing from IL + localSig.
        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static byte[] TryReadFullBody(IntPtr ilCode, uint ilSize)
        {
            try
            {
                var ilAddr = ilCode.ToInt64();

                // Fat header: 12 bytes immediately before the IL.
                var fat = new byte[12];
                Marshal.Copy((IntPtr)(ilAddr - 12), fat, 0, 12);
                var flags = (ushort)(fat[0] | (fat[1] << 8));
                if ((flags & 0x3) == 0x3 && (flags >> 12) == 3 &&
                    BitConverter.ToUInt32(fat, 4) == ilSize)
                {
                    var total = 12 + (int)ilSize;
                    if ((flags & 0x8) != 0)
                    {
                        var pad = (4 - ((int)ilSize & 3)) & 3;
                        var ehLen = MeasureExtraSections((IntPtr)(ilAddr + ilSize + pad));
                        if (ehLen < 0) return null;
                        total += pad + ehLen;
                    }

                    if (total <= 0 || total > 0x200000) return null;
                    var body = new byte[total];
                    Marshal.Copy((IntPtr)(ilAddr - 12), body, 0, total);
                    return body;
                }

                // Tiny header: 1 byte immediately before the IL, no locals/EH.
                var b = Marshal.ReadByte((IntPtr)(ilAddr - 1));
                if ((b & 0x3) == 0x2 && (uint)(b >> 2) == ilSize)
                {
                    var body = new byte[1 + (int)ilSize];
                    Marshal.Copy((IntPtr)(ilAddr - 1), body, 0, body.Length);
                    return body;
                }
            }
            catch { }

            return null;
        }

        // Total byte length of the extra (exception-handler) sections starting at p, including the
        // 4-byte section headers and inter-section 4-byte alignment. -1 on anything unexpected.
        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static int MeasureExtraSections(IntPtr p)
        {
            var addr = p.ToInt64();
            var total = 0;
            byte kind;
            do
            {
                var hdr = new byte[4];
                Marshal.Copy((IntPtr)(addr + total), hdr, 0, 4);
                kind = hdr[0];
                if ((kind & 0x1) == 0) return -1; // not an EH table
                int dataSize;
                if ((kind & 0x40) != 0)
                    dataSize = hdr[1] | (hdr[2] << 8) | (hdr[3] << 16);
                else
                    dataSize = hdr[1];
                if (dataSize < 4 || dataSize > 0x100000) return -1;
                total += dataSize;
                total = (total + 3) & ~3;
                if (total > 0x100000) return -1;
            } while ((kind & 0x80) != 0);

            return total;
        }

        private static void BuildMaps(Assembly asm)
        {
            foreach (var module in asm.GetModules())
            {
                Type[] types;
                try { types = module.GetTypes(); }
                catch (ReflectionTypeLoadException rtle) { types = rtle.Types; }
                const BindingFlags bf = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static |
                                        BindingFlags.Instance | BindingFlags.DeclaredOnly;
                foreach (var type in types)
                {
                    if (type == null) continue;
                    foreach (var m in type.GetMethods(bf)) TryMap(m);
                    foreach (var c in type.GetConstructors(bf)) TryMap(c);
                }

                // The global <Module> type is not returned by GetTypes(), but .NET Reactor emits its
                // native NecroBit bootstrap helpers there as encrypted global functions. Map them via
                // the module-level method API so they get force-JIT'd and captured too.
                try { foreach (var gm in module.GetMethods(bf)) TryMap(gm); }
                catch { }
            }
        }

        private static void TryMap(MethodBase m)
        {
            try
            {
                if (m.IsAbstract || (m.GetMethodImplementationFlags() & MethodImplAttributes.InternalCall) != 0)
                    return;
                if ((m.Attributes & MethodAttributes.PinvokeImpl) != 0) return;
                if (m.ContainsGenericParameters) return;
                if (m.DeclaringType != null && m.DeclaringType.ContainsGenericParameters) return;
                TokenByFtn[m.MethodHandle.Value] = m.MetadataToken;
                Methods.Add(m);
            }
            catch { }
        }

        private static int ResultCount()
        {
            lock (CaptureLock) return Result.Count;
        }

        private static void LoadState()
        {
            if (File.Exists(_outPath))
            {
                try
                {
                    using var fs = new FileStream(_outPath, FileMode.Open, FileAccess.Read);
                    using var br = new BinaryReader(fs);
                    if (br.ReadInt32() == 0x324B4F48)
                    {
                        var version = br.ReadInt32();
                        var n = br.ReadInt32();
                        for (var i = 0; i < n; i++)
                        {
                            var tok = br.ReadInt32();
                            var ms = br.ReadUInt32();
                            var eh = br.ReadUInt32();
                            var il = br.ReadBytes(br.ReadInt32());
                            var ls = br.ReadBytes(br.ReadInt32());
                            byte[] raw = null;
                            if (version >= 3)
                            {
                                var rb = br.ReadBytes(br.ReadInt32());
                                raw = rb.Length == 0 ? null : rb;
                            }
                            Result[tok] = new Captured
                            {
                                Il = il, MaxStack = ms, EHCount = eh,
                                LocalSig = ls.Length == 0 ? null : ls, RawBody = raw
                            };
                        }
                    }
                }
                catch { }
            }
            LoadSet(_donePath, Done);
            LoadSet(_badPath, Bad);
        }

        // Parses a token allowlist file: one token per line, hex (0x06000001) or decimal, blank
        // lines and lines starting with # ignored.
        private static HashSet<int> LoadTokenList(string path)
        {
            var set = new HashSet<int>();
            if (!File.Exists(path)) return set;
            foreach (var raw in File.ReadAllLines(path))
            {
                var line = raw.Trim();
                if (line.Length == 0 || line[0] == '#') continue;
                var hex = line.StartsWith("0x") || line.StartsWith("0X");
                if (hex && int.TryParse(line.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out var hv))
                    set.Add(hv);
                else if (!hex && int.TryParse(line, out var dv))
                    set.Add(dv);
            }
            return set;
        }

        private static void LoadSet(string path, HashSet<int> set)
        {
            if (!File.Exists(path)) return;
            foreach (var line in File.ReadAllLines(path))
                if (int.TryParse(line.Trim(), out var v)) set.Add(v);
        }

        private static void AppendLine(string path, int token)
        {
            try { File.AppendAllText(path, token.ToString() + "\n"); } catch { }
        }

        private static void WriteCaptured()
        {
            List<KeyValuePair<int, Captured>> snapshot;
            lock (CaptureLock) snapshot = new List<KeyValuePair<int, Captured>>(Result);
            var tmp = _outPath + ".tmp";
            using (var fs = new FileStream(tmp, FileMode.Create, FileAccess.Write))
            using (var bw = new BinaryWriter(fs))
            {
                bw.Write(0x324B4F48);
                bw.Write(3);
                bw.Write(snapshot.Count);
                foreach (var kv in snapshot)
                {
                    bw.Write(kv.Key);
                    bw.Write(kv.Value.MaxStack);
                    bw.Write(kv.Value.EHCount);
                    bw.Write(kv.Value.Il.Length);
                    bw.Write(kv.Value.Il);
                    var ls = kv.Value.LocalSig ?? Array.Empty<byte>();
                    bw.Write(ls.Length);
                    bw.Write(ls);
                    var raw = kv.Value.RawBody ?? Array.Empty<byte>();
                    bw.Write(raw.Length);
                    bw.Write(raw);
                }
            }
            if (File.Exists(_outPath)) File.Delete(_outPath);
            File.Move(tmp, _outPath);
        }
    }
}
