using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Runtime.InteropServices;
using System.Security;
using System.Threading;

namespace NrsAgent
{
    // Injected into the REAL target process via the .NET Framework AppDomainManager hook
    // (APPDOMAIN_MANAGER_ASM / APPDOMAIN_MANAGER_TYPE). It runs before the target's Main, inside the
    // genuine process where NecroBit's native module arms itself and installs its own clrjit
    // compileMethod hook. Because we install our hook first (at domain init), NecroBit wedges on top
    // of us, so when a method is JIT-compiled NecroBit decrypts the body and hands the *plaintext*
    // CORINFO_METHOD_INFO straight to our (downstream) hook. We force-JIT every method and record the
    // decrypted IL (+ locals sig / maxStack / EH) keyed by metadata token, in the same captured.bin
    // format the necrobit-bake tool consumes.
    //
    // Methods whose JIT never returns (anti-tamper trap) are handled by relaunching: a watchdog
    // detects the stall, records the offending token, persists progress, and Environment.Exit(7)s so
    // an external launcher restarts the target; state is keyed by token and merged across runs.
    public sealed class AgentManager : AppDomainManager
    {
        // __stdcall void(IntPtr) — invoked from the native trampoline with the CORINFO_METHOD_INFO*
        // that the real clrjit compileMethod was called with (already decrypted by NecroBit).
        [UnmanagedFunctionPointer(CallingConvention.StdCall)]
        private delegate void DetourCaptureDel(IntPtr methodInfo);

        [DllImport("clrjit.dll", CallingConvention = CallingConvention.StdCall)]
        private static extern IntPtr getJit();

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool VirtualProtect(IntPtr addr, IntPtr size, uint newProtect, out uint oldProtect);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr VirtualAlloc(IntPtr addr, uint size, uint allocType, uint protect);

        private const uint PageExecuteReadWrite = 0x40;
        private const uint MemCommitReserve = 0x3000;

        private static int _started;
        private static DetourCaptureDel _detourDel;
        private static IntPtr _vtable;
        private static IntPtr _initialCompile;

        private static readonly Dictionary<int, Captured> Result = new Dictionary<int, Captured>();
        private static readonly Dictionary<IntPtr, int> TokenByFtn = new Dictionary<IntPtr, int>();
        private static readonly List<MethodBase> Methods = new List<MethodBase>();
        private static readonly HashSet<int> Done = new HashSet<int>();
        private static readonly HashSet<int> Bad = new HashSet<int>();
        private static readonly object CaptureLock = new object();
        private static volatile bool _capturing;
        private static volatile bool _workerDone;
        private static volatile int _currentToken;
        private static volatile int _idx;
        private static long _heartbeat;

        // PrepareMethod compiles the requested method synchronously on the calling thread, so a
        // thread-static "expected token" lets Capture recover the right token when the ftn->token
        // map misses (some MethodDesc pointers reported to the JIT differ from RuntimeMethodHandle.Value).
        [ThreadStatic] private static int _tlExpectedToken;
        [ThreadStatic] private static int _tlMissCount;
        [ThreadStatic] private static Captured _tlPending;
        private static int _ftnMissRecovered;
        private static int _ftnMiss;
        private static int _diagToken;

        private static string _outPath, _donePath, _badPath, _logPath, _attemptPath;
        private static int _budgetSec, _hangMs;
        private static int _localsPSigOff, _localsCbSigOff, _localsTokenOff;

        private sealed class Captured
        {
            public byte[] Il;
            public uint MaxStack;
            public uint EHCount;
            public uint LocalVarSigTok;
            public byte[] LocalSig;
            public byte[] RawBody;
        }

        public override void InitializeNewDomain(AppDomainSetup appDomainInfo)
        {
            base.InitializeNewDomain(appDomainInfo);
            Start();
        }

        public AgentManager() => Start();

        private static void Start()
        {
            if (Interlocked.Exchange(ref _started, 1) == 1) return;
            try
            {
                _outPath = Environment.GetEnvironmentVariable("NRS_AGENT_OUT")
                           ?? Path.Combine(Path.GetTempPath(), "captured.bin");
                _donePath = _outPath + ".done";
                _badPath = _outPath + ".bad";
                _logPath = Environment.GetEnvironmentVariable("NRS_AGENT_LOG")
                           ?? (_outPath + ".log");
                _budgetSec = ParseEnv("NRS_AGENT_BUDGET", 240);
                _hangMs = ParseEnv("NRS_AGENT_HANG", 6000);
                _diagToken = ParseEnv("NRS_DIAG_TOKEN", 0);

                _attemptPath = _outPath + ".attempt";
                ComputeOffsets();
                LoadState();
                Log($"agent loaded pid={Process.GetCurrentProcess().Id} resume captured={Result.Count} done={Done.Count} bad={Bad.Count}");

                // Snapshot the live compileMethod slot but DON'T hook yet: NecroBit's native module
                // installs its own compileMethod hook a little later during the module bootstrap. We
                // wait for that to happen and then wedge on top of it (so our _original is NecroBit's
                // hook), which both avoids perturbing the vtable before anti-tamper arms and lets us
                // read the body NecroBit decrypted.
                var pJit = getJit();
                _vtable = Marshal.ReadIntPtr(pJit);
                _initialCompile = Marshal.ReadIntPtr(_vtable);
                Log($"initial compileMethod=0x{_initialCompile.ToInt64():X}");

                var t = new Thread(Run) { IsBackground = true, Name = "nrs-agent" };
                t.Start();
            }
            catch (Exception ex)
            {
                Log("Start failed: " + ex);
            }
        }

        private static int ParseEnv(string name, int dflt) =>
            int.TryParse(Environment.GetEnvironmentVariable(name), out var v) ? v : dflt;

        private static void Run()
        {
            try
            {
                var asm = WaitForTarget();
                if (asm == null) { Log("target assembly not found"); return; }
                Log("target: " + asm.FullName);

                BuildMaps(asm);
                Log("methods mapped: " + TokenByFtn.Count);

                // The genuine process JITs early UI methods (LoginForm.InitializeComponent and friends)
                // during its own startup, often before NecroBit's vtable swap is even observable. Our
                // inline detour sits on the real clrjit entry (not MBTools metadata), so installing it
                // immediately — before that natural compile — lets us capture those bodies as ftn HITs
                // instead of missing them. NRS_EARLY_HOOK=1 enables this; otherwise we keep the old
                // wait-for-NecroBit behaviour.
                var earlyHook = ParseEnv("NRS_EARLY_HOOK", 0) != 0;
                if (earlyHook)
                {
                    _capturing = true;
                    InstallInlineHook();
                    Log("inline hook installed EARLY on real clrjit compileMethod");
                }
                else
                {
                    WaitForNecroHook();
                    _capturing = true;
                    InstallInlineHook();
                    Log("inline hook installed on real clrjit compileMethod");
                }

                // Passive mode: do NOT force-JIT anything and do NOT exit early. NecroBit only hands the
                // real (large) body of UI methods like LoginForm.InitializeComponent (token 0x0600005A)
                // to the JIT when the genuine process constructs the form on its own UI thread; the
                // force-JIT worker exits the process long before Main reaches `new LoginForm()`. Here we
                // just let the real Main run and capture those natural compiles for the whole budget.
                var passive = ParseEnv("NRS_PASSIVE", 0) != 0;
                if (passive)
                {
                    Log("PASSIVE mode: no force-JIT; letting genuine Main run to capture natural compiles");
                    var psw = Stopwatch.StartNew();
                    var pLastSave = 0L;
                    while (psw.Elapsed.TotalSeconds <= _budgetSec)
                    {
                        Thread.Sleep(400);
                        if (psw.ElapsedMilliseconds - pLastSave > 3000)
                        {
                            WriteCaptured();
                            pLastSave = psw.ElapsedMilliseconds;
                            Log($"passive progress captured={ResultCount()} t={(int)psw.Elapsed.TotalSeconds}s ftnMiss={_ftnMiss}");
                        }
                    }
                    _capturing = false;
                    Thread.Sleep(150);
                    WriteCaptured();
                    Log($"DONE passive captured={ResultCount()} ftnRecovered={_ftnMissRecovered} ftnMiss={_ftnMiss}");
                    Environment.Exit(0);
                }

                _heartbeat = Stopwatch.GetTimestamp();
                var worker = new Thread(Drive) { IsBackground = true };
                worker.Start();

                var sw = Stopwatch.StartNew();
                var lastSave = 0L;
                while (!_workerDone)
                {
                    Thread.Sleep(400);
                    var stalledMs = (Stopwatch.GetTimestamp() - Interlocked.Read(ref _heartbeat)) * 1000.0 / Stopwatch.Frequency;
                    if (_currentToken != 0 && stalledMs > _hangMs)
                    {
                        Log($"hang on token 0x{_currentToken:X8} -> record bad + relaunch (captured={ResultCount()})");
                        AppendLine(_badPath, _currentToken);
                        WriteCaptured();
                        Environment.Exit(7);
                    }

                    if (sw.Elapsed.TotalSeconds > _budgetSec) { Log("budget hit"); break; }
                    if (sw.ElapsedMilliseconds - lastSave > 4000)
                    {
                        WriteCaptured();
                        lastSave = sw.ElapsedMilliseconds;
                        Log($"progress idx={_idx}/{Methods.Count} captured={ResultCount()} t={(int)sw.Elapsed.TotalSeconds}s");
                    }
                }

                _capturing = false;
                Thread.Sleep(150);
                WriteCaptured();
                if (_workerDone)
                {
                    File.WriteAllText(_outPath + ".complete", DateTime.Now.ToString("o"));
                    Log($"DONE complete captured={ResultCount()} ftnRecovered={_ftnMissRecovered} ftnMiss={_ftnMiss}");
                }
                else
                {
                    Log("DONE budget captured=" + ResultCount());
                }

                Environment.Exit(0);
            }
            catch (Exception ex)
            {
                Log("Run failed: " + ex);
            }
        }

        // Poll the compileMethod slot until NecroBit replaces it with its own hook (different from the
        // pristine clrjit pointer we recorded at startup). Falls through after a timeout so we still
        // attempt capture even if the layout differs from what we expect.
        private static void WaitForNecroHook()
        {
            for (var i = 0; i < 300; i++)
            {
                var now = Marshal.ReadIntPtr(_vtable);
                if (now != _initialCompile)
                {
                    Log($"NecroBit hook detected at 0x{now.ToInt64():X} after {i * 50}ms");
                    Thread.Sleep(200);
                    return;
                }

                Thread.Sleep(50);
            }

            Log("NecroBit hook not detected within timeout; hooking pristine slot");
        }

        private static Assembly WaitForTarget()
        {
            for (var i = 0; i < 200; i++)
            {
                var ep = Assembly.GetEntryAssembly();
                if (ep != null) return ep;
                foreach (var a in AppDomain.CurrentDomain.GetAssemblies())
                {
                    try
                    {
                        if (!a.IsDynamic && !a.GlobalAssemblyCache && a.EntryPoint != null)
                            return a;
                    }
                    catch { }
                }

                Thread.Sleep(100);
            }

            return Assembly.GetEntryAssembly();
        }

        private static void Drive()
        {
            for (var i = 0; i < Methods.Count && _capturing; i++)
            {
                _idx = i;
                var m = Methods[i];
                int tok;
                try { tok = m.MetadataToken; } catch { continue; }
                lock (CaptureLock)
                    if (Done.Contains(tok) || Bad.Contains(tok) || Result.ContainsKey(tok)) continue;

                _currentToken = tok;
                _heartbeat = Stopwatch.GetTimestamp();
                // Record the token we're about to JIT so that if it hard-crashes the process (an
                // access violation inside the JIT that we can't catch), the next run sees the stale
                // attempt marker and blacklists it instead of crashing on it forever.
                WriteAttempt(tok);
                TryPrepare(m);
                ClearAttempt();
                _currentToken = 0;
                lock (CaptureLock) Done.Add(tok);
                AppendLine(_donePath, tok);
            }

            _workerDone = true;
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static void TryPrepare(MethodBase m)
        {
            int tok;
            try { tok = m.MetadataToken; } catch { tok = 0; }
            _tlExpectedToken = tok;
            _tlMissCount = 0;
            _tlPending = null;
            try
            {
                if (tok == _diagToken && _diagToken != 0)
                    Log($"DIAG prepare token=0x{tok:X8} name={m.Name} ftn=0x{m.MethodHandle.Value.ToInt64():X} mapped={(TokenByFtn.ContainsKey(m.MethodHandle.Value) ? "Y" : "N")}");
                RuntimeHelpers.PrepareMethod(m.MethodHandle);

                // Commit the first deferred ftn-miss body to `tok` (it's the method PrepareMethod
                // requested). bake's ArgsConsistent check is the safety net against a wrong assignment.
                if (tok != 0 && _tlPending != null)
                    lock (CaptureLock)
                        if (!Result.ContainsKey(tok)) { Result[tok] = _tlPending; _ftnMissRecovered++; }

                if (tok == _diagToken && _diagToken != 0)
                    Log($"DIAG prepared ok token=0x{tok:X8} miss={_tlMissCount} captured={(Result.ContainsKey(tok) ? "Y" : "N")}");
            }
            catch (Exception ex)
            {
                if (tok == _diagToken && _diagToken != 0) Log($"DIAG prepare threw token=0x{tok:X8}: {ex.GetType().Name} {ex.Message}");
            }
            finally { _tlExpectedToken = 0; _tlMissCount = 0; _tlPending = null; }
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
            // SIG_INFO tail order: pSig(ptr) cbSig(4) scope(ptr) token(4)
            _localsTokenOff = _localsPSigOff + 2 * ptr + 4;
        }

        // Inline-detour the *real* clrjit compileMethod. NecroBit resolves and calls this function
        // directly (not through the JIT vtable), handing it the decrypted CORINFO_METHOD_INFO, so a
        // detour planted in the function body itself sits strictly downstream of NecroBit and sees
        // every method's plaintext IL — including the NecroBit-encrypted ones the vtable position
        // could only ever see as decoys.
        //
        // The first three prologue instructions (push ebp; mov ebp,esp; and esp,-8 = 6 bytes) are
        // position-independent, so we steal them, redirect with a 5-byte rel32 jmp (+1 nop pad), and
        // rebuild them in the trampoline before continuing into the function body at +6.
        private static void InstallInlineHook()
        {
            var target = _initialCompile;

            _detourDel = mi =>
            {
                try { if (_capturing && mi != IntPtr.Zero) Capture(mi); }
                catch { }
            };
            RuntimeHelpers.PrepareMethod(typeof(AgentManager).GetMethod(nameof(Capture),
                BindingFlags.NonPublic | BindingFlags.Static).MethodHandle);
            RuntimeHelpers.PrepareDelegate(_detourDel);
            var capFn = Marshal.GetFunctionPointerForDelegate(_detourDel);

            var block = VirtualAlloc(IntPtr.Zero, 0x1000, MemCommitReserve, PageExecuteReadWrite);
            if (block == IntPtr.Zero) { Log("VirtualAlloc failed"); return; }

            var guard = block;                 // 4-byte reentrancy flag, native
            var code = (IntPtr)(block.ToInt64() + 16);
            Marshal.WriteInt32(guard, 0);

            var cont = (IntPtr)(target.ToInt64() + 6);
            var bytes = new List<byte>();
            void Emit(params byte[] bs) => bytes.AddRange(bs);
            void EmitI(IntPtr v) => bytes.AddRange(BitConverter.GetBytes((int)v.ToInt64()));

            Emit(0x60);                          // pushad
            Emit(0x9C);                          // pushfd
            Emit(0xB8); EmitI((IntPtr)1);        // mov eax, 1
            Emit(0x87, 0x05); EmitI(guard);      // xchg [guard], eax  (eax = old flag)
            Emit(0x85, 0xC0);                    // test eax, eax
            Emit(0x75, 0x15);                    // jnz +21 -> skip (already inside)
            Emit(0xFF, 0x74, 0x24, 0x30);        // push dword [esp+0x30]  (methodInfo)
            Emit(0xB8); EmitI(capFn);            // mov eax, capFn
            Emit(0xFF, 0xD0);                    // call eax  (stdcall: callee pops arg)
            Emit(0xC7, 0x05); EmitI(guard); Emit(0x00, 0x00, 0x00, 0x00); // mov [guard], 0
            // skip:
            Emit(0x9D);                          // popfd
            Emit(0x61);                          // popad
            Emit(0x55);                          // push ebp           ] stolen prologue
            Emit(0x8B, 0xEC);                    // mov ebp, esp       ]
            Emit(0x83, 0xE4, 0xF8);              // and esp, -8        ]
            Emit(0xB8); EmitI(cont);             // mov eax, target+6
            Emit(0xFF, 0xE0);                    // jmp eax

            var codeBytes = bytes.ToArray();
            Marshal.Copy(codeBytes, 0, code, codeBytes.Length);

            // Patch target: E9 rel32 (jmp detour) + 0x90 pad, over the 6 stolen bytes.
            var rel = (int)(code.ToInt64() - (target.ToInt64() + 5));
            VirtualProtect(target, (IntPtr)8, PageExecuteReadWrite, out var old);
            var patch = new byte[6];
            patch[0] = 0xE9;
            BitConverter.GetBytes(rel).CopyTo(patch, 1);
            patch[5] = 0x90;
            Marshal.Copy(patch, 0, target, 6);
            VirtualProtect(target, (IntPtr)8, old, out _);

            Log($"detour: target=0x{target.ToInt64():X} stub=0x{code.ToInt64():X} cap=0x{capFn.ToInt64():X}");
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static void Capture(IntPtr methodInfo)
        {
            var ftn = Marshal.ReadIntPtr(methodInfo, 0);
            var dbg = _tlExpectedToken == _diagToken && _diagToken != 0;
            int token;
            lock (CaptureLock)
            {
                if (!TokenByFtn.TryGetValue(ftn, out token))
                {
                    // ftn-map miss. The CORINFO_METHOD_HANDLE the JIT receives sometimes differs from
                    // RuntimeMethodHandle.Value (observed for NecroBit-decrypted methods), so the map
                    // built from reflection won't always contain it. We can still recover the token
                    // from PrepareMethod's thread-static "expected" value, but ONLY safely: a single
                    // PrepareMethod can drive more than one compileMethod on the thread, so we defer
                    // the capture and let TryPrepare commit it only when exactly one ftn-miss occurred
                    // (see TryPrepare). Committing eagerly here mis-assigns IL across tokens.
                    var exp = _tlExpectedToken;
                    if (exp == 0) { _ftnMiss++; return; }
                    if (dbg) Log($"DIAG cap MISS ftn=0x{ftn.ToInt64():X} ilSize={(uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 4)} missIdx={_tlMissCount + 1}");
                    _tlMissCount++;
                    // The JIT compiles the method PrepareMethod requested first; any further compiles on
                    // this thread are nested stubs entered during it. So the FIRST ftn-miss body belongs
                    // to `exp`. Keep only that one; bake's ArgsConsistent check rejects it if wrong.
                    if (_tlMissCount == 1) _tlPending = BuildCaptured(methodInfo);
                    return;
                }

                if (dbg) Log($"DIAG cap HIT ftn=0x{ftn.ToInt64():X} token=0x{token:X8} ilSize={(uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 4)}");
                if (Result.ContainsKey(token)) return;
            }

            var cap = BuildCaptured(methodInfo);
            if (cap == null) return;
            lock (CaptureLock) Result[token] = cap;
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static Captured BuildCaptured(IntPtr methodInfo)
        {
            var ilCode = Marshal.ReadIntPtr(methodInfo, 2 * IntPtr.Size);
            var ilSize = (uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 4);
            var maxStack = (uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 8);
            var ehCount = (uint)Marshal.ReadInt32(methodInfo, 2 * IntPtr.Size + 12);
            if (ilCode == IntPtr.Zero || ilSize == 0 || ilSize >= 0x100000) return null;

            var il = new byte[ilSize];
            Marshal.Copy(ilCode, il, 0, (int)ilSize);

            var rawBody = TryReadFullBody(ilCode, ilSize);

            byte[] localSig = null;
            uint localVarSigTok = 0;
            try
            {
                var pSig = Marshal.ReadIntPtr(methodInfo, _localsPSigOff);
                var cbSig = Marshal.ReadInt32(methodInfo, _localsCbSigOff);
                if (pSig != IntPtr.Zero && cbSig > 0 && cbSig < 0x10000 && Marshal.ReadByte(pSig) == 0x07)
                {
                    localSig = new byte[cbSig];
                    Marshal.Copy(pSig, localSig, 0, cbSig);
                }

                // The locals StandAloneSig token stays valid in the unmodified module's metadata even
                // for NecroBit-encrypted methods (the JIT resolves it by token), so capturing it lets
                // the rebuilder synthesize a fat header that references the real locals signature.
                var t = (uint)Marshal.ReadInt32(methodInfo, _localsTokenOff);
                if ((t & 0xFF000000) == 0x11000000) localVarSigTok = t;
            }
            catch { }

            return new Captured
            {
                Il = il, MaxStack = maxStack, EHCount = ehCount, LocalVarSigTok = localVarSigTok,
                LocalSig = localSig, RawBody = rawBody
            };
        }

        [HandleProcessCorruptedStateExceptions]
        [SecurityCritical]
        private static byte[] TryReadFullBody(IntPtr ilCode, uint ilSize)
        {
            try
            {
                var ilAddr = ilCode.ToInt64();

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
                if ((kind & 0x1) == 0) return -1;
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
                foreach (var type in types)
                {
                    if (type == null) continue;
                    const BindingFlags bf = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static |
                                            BindingFlags.Instance | BindingFlags.DeclaredOnly;
                    foreach (var m in type.GetMethods(bf)) TryMap(m);
                    foreach (var c in type.GetConstructors(bf)) TryMap(c);
                }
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
                            uint lvt = 0;
                            if (version >= 4) lvt = br.ReadUInt32();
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
                                Il = il, MaxStack = ms, EHCount = eh, LocalVarSigTok = lvt,
                                LocalSig = ls.Length == 0 ? null : ls, RawBody = raw
                            };
                        }
                    }
                }
                catch { }
            }

            LoadSet(_donePath, Done);
            LoadSet(_badPath, Bad);

            // A leftover attempt marker means that token crashed the process last run: blacklist it.
            try
            {
                if (File.Exists(_attemptPath))
                {
                    var txt = File.ReadAllText(_attemptPath).Trim();
                    if (int.TryParse(txt, out var crashed))
                    {
                        Bad.Add(crashed);
                        AppendLine(_badPath, crashed);
                    }

                    File.Delete(_attemptPath);
                }
            }
            catch { }
        }

        private static void LoadSet(string path, HashSet<int> set)
        {
            if (!File.Exists(path)) return;
            foreach (var line in File.ReadAllLines(path))
                if (int.TryParse(line.Trim(), out var v)) set.Add(v);
        }

        private static void AppendLine(string path, int token)
        {
            try { File.AppendAllText(path, token + "\n"); }
            catch { }
        }

        private static void WriteAttempt(int token)
        {
            try { File.WriteAllText(_attemptPath, token.ToString()); }
            catch { }
        }

        private static void ClearAttempt()
        {
            try { if (File.Exists(_attemptPath)) File.Delete(_attemptPath); }
            catch { }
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
                bw.Write(4);
                bw.Write(snapshot.Count);
                foreach (var kv in snapshot)
                {
                    bw.Write(kv.Key);
                    bw.Write(kv.Value.MaxStack);
                    bw.Write(kv.Value.EHCount);
                    bw.Write(kv.Value.LocalVarSigTok);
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

        private static void Log(string msg)
        {
            try
            {
                File.AppendAllText(_logPath,
                    DateTime.Now.ToString("HH:mm:ss.fff") + "  " + msg + Environment.NewLine);
            }
            catch { }
        }
    }
}
