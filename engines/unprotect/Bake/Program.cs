using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.MD;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;
using dnlib.IO;
using dnlib.PE;

namespace NecroBitBake
{
    // Rebuilds an assembly whose method bodies were encrypted by .NET Reactor's NecroBit (IL
    // decrypted at JIT time) using the cleartext bodies captured by the companion JIT dumper
    // (tools/necrobit-jit-dump). Each captured record carries the full ECMA-335 method body
    // (tiny/fat header + IL + EH sections) copied out of the buffer Reactor decrypted in memory;
    // because the fat header still references the module's own StandAloneSig table, dnlib can
    // parse it against the same module and recover locals and exception handlers exactly.
    internal static class Program
    {
        private sealed class Rec
        {
            public byte[] Il;
            public byte[] RawBody;
            public byte[] LocalSig;
            public uint EhCount;
            public uint MaxStack;
            public uint LocalVarSigTok;
        }

        private static int Main(string[] args)
        {
            if (args.Length < 3)
            {
                Console.Error.WriteLine("usage: nbbake <target> <captured.bin> <out> [--keep-native]");
                return 2;
            }

            var target = Path.GetFullPath(args[0]);
            var capturedPath = Path.GetFullPath(args[1]);
            var outPath = Path.GetFullPath(args[2]);
            var stripNative = Array.IndexOf(args, "--keep-native") < 0;
            var noBake = Array.IndexOf(args, "--no-bake") >= 0;

            var caps = noBake ? new Dictionary<uint, Rec>() : LoadCaptured(capturedPath);
            Console.WriteLine($"[*] captured records: {caps.Count}");

            // Load the whole image into memory so the source file isn't left memory-mapped (lets us
            // overwrite it in place if input and output are the same path).
            var module = ModuleDefMD.Load(File.ReadAllBytes(target));
            Console.WriteLine($"[*] loaded {module.Name}, mixed-mode={(module.IsILOnly ? "no" : "yes")}");

            int replaced = 0, skipped = 0, failed = 0, rebuilt = 0, ehUnrec = 0, withRaw = 0, junkNopped = 0, argMismatch = 0, virtualTok = 0;
            foreach (var type in module.GetTypes())
            foreach (var m in type.Methods)
            {
                if (!caps.TryGetValue(m.MDToken.Raw, out var rec)) continue;
                if (BodyMatches(m, rec.Il)) { skipped++; continue; }

                CilBody body = null;
                try
                {
                    if (rec.RawBody != null)
                    {
                        // The captured buffer carried a full ECMA-335 method body (header + IL + EH).
                        withRaw++;
                        var reader = ByteArrayDataReaderFactory.CreateReader(rec.RawBody);
                        body = MethodBodyReader.CreateCilBody(module, reader, m);
                    }
                    else
                    {
                        // NecroBit hands the JIT only the IL stream plus a locals signature blob (the
                        // CORINFO_SIG_INFO pSig/cbSig) — there is no contiguous ECMA header or EH table.
                        // Rebuild EH-free bodies from that: read the IL with a header-less
                        // MethodBodyReader and inject the locals parsed from the captured blob (a
                        // StandAloneSig metadata token is rarely supplied, so the blob is authoritative).
                        if (rec.EhCount > 0) { ehUnrec++; continue; }
                        body = RebuildFromIl(module, m, rec);
                        rebuilt++;
                    }

                    // Structural sanity check: a body that references an argument slot beyond the
                    // method's real arity cannot belong to this method (it was mis-captured under the
                    // wrong token). Baking it would produce InvalidProgramException at runtime, so we
                    // leave the original (decoy) body instead.
                    if (!ArgsConsistent(m, body)) { argMismatch++; continue; }

                    // A reachable instruction whose metadata-token operand could not be resolved means
                    // the captured body references a NecroBit-virtualized token (the on-disk metadata is a
                    // decoy for this method). We cannot reconstruct it statically, and nopping a live
                    // token-bearing instruction corrupts the stack -> InvalidProgramException. Leave the
                    // original (decoy) body untouched instead of emitting a broken one.
                    if (HasReachableUnresolved(body)) { virtualTok++; Console.WriteLine($"[v] virtualTok tok=0x{m.MDToken.Raw:X8} {m.FullName}"); continue; }

                    junkNopped += SanitizeBody(body);
                    m.FreeMethodBody();
                    m.Body = body;
                    m.ImplAttributes &= ~MethodImplAttributes.Native;
                    m.ImplAttributes &= ~MethodImplAttributes.Unmanaged;
                    m.ImplAttributes &= ~MethodImplAttributes.PreserveSig;
                    m.ImplAttributes |= MethodImplAttributes.IL | MethodImplAttributes.Managed;
                    replaced++;
                }
                catch (Exception ex)
                {
                    failed++;
                    if (failed <= 15)
                        Console.WriteLine($"[!] parse fail tok=0x{m.MDToken.Raw:X8} {m.FullName}: {ex.Message}");
                }
            }

            Console.WriteLine($"[*] replaced={replaced} (fromRaw={withRaw} rebuiltFromIl={rebuilt}) skipped(identical)={skipped} parseFail={failed} ehUnrecovered={ehUnrec} argMismatch={argMismatch} virtualTok={virtualTok} junkNopped={junkNopped}");

            if (stripNative)
                StripNative(module);

            // Any encrypted body the JIT dump never captured (generic methods, methods that never
            // got force-JIT'd) is still a NecroBit decoy. dnlib's writer silently drops the bodies it
            // cannot serialize, leaving no-RVA methods that make the whole module fail to load
            // (TypeLoadException "no implementation"). Detecting every unserializable body up front is
            // unreliable, so we write, then reload and replace every method the writer left without a
            // body with a verifiable `ldnull; throw` stub, and write again. The result always loads;
            // only genuinely unrecovered methods fault (loudly) if they are ever invoked.
            WriteModule(module, outPath);
            var stubbed = StubDroppedBodies(outPath);
            Console.WriteLine($"[*] stubbed dropped bodies: {stubbed}");
            Console.WriteLine($"[*] wrote {outPath}");
            return 0;
        }

        // Returns true only when dnlib can read the on-disk body AND its code size matches the
        // captured cleartext IL, i.e. a plain method that was never NecroBit-encrypted, so we
        // leave it untouched. NecroBit-encrypted bodies either fail to parse or differ in size.
        private static bool BodyMatches(MethodDef m, byte[] capturedIl)
        {
            try
            {
                if (!m.HasBody) return false;
                return m.Body.Instructions.Sum(i => i.GetSize()) == capturedIl.Length;
            }
            catch
            {
                return false;
            }
        }

        // A token the StandAloneSig table can never contain (its rid space is far smaller), so the
        // operand resolver can use it as a private sentinel for the locals signature we inject.
        private const uint SyntheticLocalsToken = 0x11FFFFFE;

        // Wraps the module's token resolver but answers the synthetic locals token with an in-memory
        // StandAloneSig carrying the captured locals, so dnlib's body reader sees real locals.
        private sealed class LocalsTokenResolver : IInstructionOperandResolver
        {
            private readonly ModuleDefMD _module;
            private readonly dnlib.DotNet.StandAloneSig _localsSig;

            public LocalsTokenResolver(ModuleDefMD module, dnlib.DotNet.StandAloneSig localsSig)
            {
                _module = module;
                _localsSig = localsSig;
            }

            public IMDTokenProvider ResolveToken(uint token, GenericParamContext gpContext)
                => token == SyntheticLocalsToken ? _localsSig : _module.ResolveToken(token, gpContext);

            public string ReadUserString(uint token) => _module.ReadUserString(token);
        }

        // Reconstruct a CIL body from the captured IL stream and locals blob. NecroBit supplies the
        // locals to the JIT as a raw signature blob with no StandAloneSig metadata token, so we wrap
        // the IL in a synthesized fat header whose localVarSigTok is our sentinel and hand the reader a
        // resolver that maps that sentinel to the parsed locals — dnlib then resolves every ldloc/stloc
        // index against real variables while it reads the instructions.
        private static CilBody RebuildFromIl(ModuleDefMD module, MethodDef m, Rec rec)
        {
            LocalSig lsig = null;
            if (rec.LocalSig != null && rec.LocalSig.Length > 0)
                lsig = SignatureReader.ReadSig(module, rec.LocalSig) as LocalSig;
            else if (rec.LocalVarSigTok != 0 &&
                     module.ResolveToken(rec.LocalVarSigTok) is dnlib.DotNet.StandAloneSig sas)
                lsig = sas.LocalSig;

            var hasLocals = lsig != null && lsig.Locals.Count > 0;
            IInstructionOperandResolver resolver = module;
            uint localVarSigTok = 0;
            if (hasLocals)
            {
                resolver = new LocalsTokenResolver(module, new dnlib.DotNet.StandAloneSigUser(lsig));
                localVarSigTok = SyntheticLocalsToken;
            }

            var il = rec.Il;
            // Fat header: low 12 bits = flags (0x3 fat | 0x10 init-locals), high 4 bits = size in dwords (3).
            ushort headerFlags = (ushort)((0x0003 | (hasLocals ? 0x0010 : 0)) | (3 << 12));
            var full = new byte[12 + il.Length];
            full[0] = (byte)(headerFlags & 0xFF);
            full[1] = (byte)(headerFlags >> 8);
            BitConverter.GetBytes((ushort)rec.MaxStack).CopyTo(full, 2);
            BitConverter.GetBytes((uint)il.Length).CopyTo(full, 4);
            BitConverter.GetBytes(localVarSigTok).CopyTo(full, 8);
            Array.Copy(il, 0, full, 12, il.Length);

            var body = MethodBodyReader.CreateCilBody(resolver,
                ByteArrayDataReaderFactory.CreateReader(full), m);
            body.InitLocals = hasLocals;
            return body;
        }

        // Reactor pads its control-flow obfuscation with unreachable junk bytes after unconditional
        // branches; disassembled, these become instructions whose metadata-token operand resolves to
        // nothing (Operand == null), which the dnlib writer cannot serialize. They are never executed
        // (the branch jumps over them), so neutralize them to nop in place — branch targets reference
        // the Instruction object, not a byte offset, so offsets are recomputed safely on write.
        // Walk the CFG from the method entry (and every exception-handler/filter/try entry) to find
        // every instruction that can actually execute. Branch operands are Instruction references, so
        // we follow them directly; fall-through stops at unconditional branches, returns and throws.
        private static HashSet<Instruction> ComputeReachable(CilBody body)
        {
            var instrs = body.Instructions;
            var index = new Dictionary<Instruction, int>(instrs.Count);
            for (var i = 0; i < instrs.Count; i++) index[instrs[i]] = i;

            var reachable = new HashSet<Instruction>();
            var stack = new Stack<int>();
            if (instrs.Count > 0) stack.Push(0);
            foreach (var eh in body.ExceptionHandlers)
            {
                if (eh.TryStart != null && index.TryGetValue(eh.TryStart, out var ti)) stack.Push(ti);
                if (eh.FilterStart != null && index.TryGetValue(eh.FilterStart, out var fi)) stack.Push(fi);
                if (eh.HandlerStart != null && index.TryGetValue(eh.HandlerStart, out var hi)) stack.Push(hi);
            }

            while (stack.Count > 0)
            {
                var i = stack.Pop();
                if (i < 0 || i >= instrs.Count) continue;
                var ins = instrs[i];
                if (!reachable.Add(ins)) continue;

                if (ins.Operand is Instruction t && index.TryGetValue(t, out var t1)) stack.Push(t1);
                if (ins.Operand is Instruction[] arr)
                    foreach (var a in arr)
                        if (index.TryGetValue(a, out var ai)) stack.Push(ai);

                var fc = ins.OpCode.FlowControl;
                if (fc != FlowControl.Branch && fc != FlowControl.Return && fc != FlowControl.Throw)
                    stack.Push(i + 1);
            }

            return reachable;
        }

        // True if any *reachable* instruction carries an unresolved metadata-token operand. Unreachable
        // ones are Reactor junk (handled by SanitizeBody); reachable ones make the body unbakeable.
        private static bool HasReachableUnresolved(CilBody body)
        {
            var reachable = ComputeReachable(body);
            foreach (var instr in body.Instructions)
            {
                if (instr.Operand != null || !reachable.Contains(instr)) continue;
                switch (instr.OpCode.OperandType)
                {
                    case OperandType.InlineMethod:
                    case OperandType.InlineField:
                    case OperandType.InlineType:
                    case OperandType.InlineTok:
                    case OperandType.InlineSig:
                    case OperandType.InlineString:
                        return true;
                }
            }

            return false;
        }

        private static void WriteModule(ModuleDefMD module, string outPath)
        {
            var opts = new ModuleWriterOptions(module);
            opts.MetadataOptions.Flags |= MetadataFlags.PreserveAll;
            opts.Logger = DummyLogger.NoThrowInstance;
            module.Write(outPath, opts);
        }

        // Reloads a just-written module and replaces every method the writer left with no body (because
        // its decoy IL could not be serialized) with a verifiable `ldnull; throw` stub, then rewrites
        // the file. This guarantees no non-abstract method is left without an implementation, which is
        // what makes the CLR refuse to load the whole type ("method has no implementation (no RVA)").
        private static int StubDroppedBodies(string path)
        {
            var module = ModuleDefMD.Load(File.ReadAllBytes(path));
            var n = 0;
            foreach (var type in module.GetTypes())
            foreach (var m in type.Methods)
            {
                if (m.IsAbstract || m.IsPinvokeImpl || m.IsInternalCall || m.IsRuntime) continue;
                if (m.HasBody) continue;

                var body = new CilBody();
                body.Instructions.Add(OpCodes.Ldnull.ToInstruction());
                body.Instructions.Add(OpCodes.Throw.ToInstruction());
                m.FreeMethodBody();
                m.Body = body;
                m.ImplAttributes &= ~MethodImplAttributes.Native;
                m.ImplAttributes &= ~MethodImplAttributes.Unmanaged;
                m.ImplAttributes &= ~MethodImplAttributes.PreserveSig;
                m.ImplAttributes |= MethodImplAttributes.IL | MethodImplAttributes.Managed;
                n++;
            }

            if (n > 0) WriteModule(module, path);
            return n;
        }

        private static int SanitizeBody(CilBody body)
        {
            var n = 0;
            foreach (var instr in body.Instructions)
            {
                if (instr.Operand != null) continue;
                switch (instr.OpCode.OperandType)
                {
                    case OperandType.InlineMethod:
                    case OperandType.InlineField:
                    case OperandType.InlineType:
                    case OperandType.InlineTok:
                    case OperandType.InlineSig:
                    case OperandType.InlineString:
                        instr.OpCode = OpCodes.Nop;
                        instr.Operand = null;
                        n++;
                        break;
                }
            }
            return n;
        }

        // A reconstructed body must only reference argument slots that actually exist on the method.
        // MethodDef.Parameters includes the hidden `this` slot for instance methods, so its Count is the
        // exact number of valid arg indices. If any ldarg/ldarga/starg targets a higher index, the body
        // was captured under the wrong token (e.g. a static 0-arg method carrying an instance method's
        // `ldarg.0`), which the runtime rejects with InvalidProgramException.
        private static bool ArgsConsistent(MethodDef m, CilBody body)
        {
            var argCount = m.Parameters.Count;
            foreach (var instr in body.Instructions)
            {
                var idx = -1;
                switch (instr.OpCode.Code)
                {
                    case Code.Ldarg_0: idx = 0; break;
                    case Code.Ldarg_1: idx = 1; break;
                    case Code.Ldarg_2: idx = 2; break;
                    case Code.Ldarg_3: idx = 3; break;
                    case Code.Ldarg:
                    case Code.Ldarg_S:
                    case Code.Ldarga:
                    case Code.Ldarga_S:
                    case Code.Starg:
                    case Code.Starg_S:
                        if (instr.Operand is Parameter p) idx = p.Index;
                        break;
                }

                if (idx >= argCount) return false;
            }

            return true;
        }

        private static void StripNative(ModuleDef module)
        {
            // Setting NativeEntryPoint flips dnlib's entry-point mode to native and nulls the managed
            // entry point, and clobbering the flags drops the 32-bit attributes — both leave an exe the
            // CLR refuses to start. Capture them first and restore afterwards.
            var origFlags = module.Cor20HeaderFlags;
            var managedEp = module.ManagedEntryPoint;

            module.VTableFixups = null;
            var newFlags = ComImageFlags.ILOnly;
            if ((origFlags & ComImageFlags.Bit32Required) != 0) newFlags |= ComImageFlags.Bit32Required;
            if ((origFlags & ComImageFlags.Bit32Preferred) != 0) newFlags |= ComImageFlags.Bit32Preferred;
            module.Cor20HeaderFlags = newFlags;
            module.NativeEntryPoint = 0;
            if (managedEp != null) module.ManagedEntryPoint = managedEp;
            module.EncBaseId = null;
            module.EncId = null;
            Console.WriteLine($"[*] stripped native: VTableFixups, native EP; flags={newFlags}; managedEP={(managedEp?.ToString() ?? "<none>")}");

            // Neutralize the module initializer (and any global helper methods) that .NET Reactor
            // injects to boot its native NecroBit module / install the encrypted-assembly resolver.
            // Once the bodies are plaintext, the strings are inlined and the dependencies are on
            // disk, this bootstrap is dead weight and, after the native module is gone, throws
            // InvalidProgramException at startup. Replacing it with a bare `ret` defuses it.
            var global = module.GlobalType;
            if (global == null) return;
            foreach (var m in global.Methods)
            {
                if (m.Name != ".cctor") continue;
                var body = new CilBody();
                body.Instructions.Add(OpCodes.Ret.ToInstruction());
                m.Body = body;
                m.ImplAttributes &= ~MethodImplAttributes.Native;
                m.ImplAttributes &= ~MethodImplAttributes.Unmanaged;
                m.ImplAttributes |= MethodImplAttributes.IL | MethodImplAttributes.Managed;
                Console.WriteLine($"[*] neutralized <Module>::{m.Name}");
            }
        }

        private static Dictionary<uint, Rec> LoadCaptured(string path)
        {
            var dict = new Dictionary<uint, Rec>();
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read);
            using var br = new BinaryReader(fs);
            if (br.ReadInt32() != 0x324B4F48) throw new InvalidDataException("bad magic");
            var version = br.ReadInt32();
            var n = br.ReadInt32();
            for (var i = 0; i < n; i++)
            {
                var tok = (uint)br.ReadInt32();
                var maxStack = br.ReadUInt32();
                var ehCount = br.ReadUInt32();
                uint localVarSigTok = 0;
                if (version >= 4) localVarSigTok = br.ReadUInt32();
                var il = br.ReadBytes(br.ReadInt32());
                var localSig = br.ReadBytes(br.ReadInt32());
                byte[] raw = null;
                if (version >= 3)
                {
                    var rb = br.ReadBytes(br.ReadInt32());
                    raw = rb.Length == 0 ? null : rb;
                }
                dict[tok] = new Rec
                {
                    Il = il, RawBody = raw,
                    LocalSig = localSig.Length == 0 ? null : localSig,
                    EhCount = ehCount, MaxStack = maxStack, LocalVarSigTok = localVarSigTok
                };
            }
            return dict;
        }
    }
}
