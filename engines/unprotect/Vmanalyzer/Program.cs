using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

// Static analysis helpers for the .NET Reactor 7.5 VM (block C reverse engineering).
//   methodids <asm>  -> dump (methodId offset -> virtualized method) for every dispatcher call site
//   handlers   <asm> -> dump each VM opcode-handler method's body summary (reader width + calls)
internal static partial class Analyzer
{
    private static int Main(string[] argv)
    {
        if (argv.Length < 2) { Console.Error.WriteLine("usage: analyzer <methodids|handlers> <asm> [vmTypeName]"); return 2; }
        var cmd = argv[0];
        if (cmd == "mapimage") return MapImage(argv);
        if (cmd == "tracedelta") return TraceDelta(argv);
        if (cmd == "disasm") return Disasm(argv);
        if (cmd == "tails") return Tails(argv);
        if (cmd == "lift") return Lift(argv);
        if (cmd == "emit") return Emit(argv);
        if (cmd == "devirt") return Devirt(argv);
        if (cmd == "algtest") return AlgTest();
        if (cmd == "deltas") { var m = ModuleDefMD.Load(argv[1]); return Deltas(m, argv); }
        var module = ModuleDefMD.Load(argv[1]);
        switch (cmd)
        {
            case "methodids": return MethodIds(module);
            case "handlers": return Handlers(module);
            case "ildump": return IlDump(module, argv);
            case "ilcount": return IlCount(module, argv);
            case "algscan": return AlgScan(module, argv);
            case "popscan": return PopScan(module, argv);
            default: Console.Error.WriteLine("unknown cmd " + cmd); return 2;
        }
    }

    // mapimage <pe> <out.image.bin>: reconstruct the in-memory PE image statically (no execution). The VM
    // addresses its bytecode as moduleBase + methodId where moduleBase = the loaded image base, so methodId
    // offsets are offsets into the *mapped* image (sections placed at their VirtualAddress), not raw file
    // offsets. vmtrace produces this by copying the live process image; we reproduce the exact same layout
    // from the on-disk PE (allocate SizeOfImage, copy headers, copy each section to its RVA, leave gaps
    // zeroed) so the whole disasm/lift/devirt pipeline can run offline without launching the protected target.
    private static int MapImage(string[] argv)
    {
        if (argv.Length < 3) { Console.Error.WriteLine("usage: mapimage <pe> <out.image.bin>"); return 2; }
        var file = File.ReadAllBytes(argv[1]);
        int e_lfanew = BitConverter.ToInt32(file, 0x3C);
        if (BitConverter.ToUInt32(file, e_lfanew) != 0x00004550) { Console.Error.WriteLine("not a PE (bad signature)"); return 3; }
        int coff = e_lfanew + 4;
        int numSections = BitConverter.ToUInt16(file, coff + 2);
        int sizeOfOptionalHeader = BitConverter.ToUInt16(file, coff + 16);
        int opt = coff + 20;
        ushort magic = BitConverter.ToUInt16(file, opt); // 0x10B PE32, 0x20B PE32+
        // SizeOfImage @ opt+56, SizeOfHeaders @ opt+60 (same for PE32/PE32+).
        int sizeOfImage = BitConverter.ToInt32(file, opt + 56);
        int sizeOfHeaders = BitConverter.ToInt32(file, opt + 60);
        var buf = new byte[sizeOfImage];
        Array.Copy(file, 0, buf, 0, Math.Min(sizeOfHeaders, file.Length));
        int secTable = opt + sizeOfOptionalHeader;
        for (int s = 0; s < numSections; s++)
        {
            int sh = secTable + s * 40;
            int virtSize = BitConverter.ToInt32(file, sh + 8);
            int virtAddr = BitConverter.ToInt32(file, sh + 12);
            int rawSize = BitConverter.ToInt32(file, sh + 16);
            int rawPtr = BitConverter.ToInt32(file, sh + 20);
            int copy = Math.Min(rawSize, virtSize == 0 ? rawSize : virtSize);
            if (rawPtr + copy > file.Length) copy = Math.Max(0, file.Length - rawPtr);
            if (virtAddr + copy > buf.Length) copy = Math.Max(0, buf.Length - virtAddr);
            if (copy > 0) Array.Copy(file, rawPtr, buf, virtAddr, copy);
        }
        File.WriteAllBytes(argv[2], buf);
        Console.WriteLine($"[mapimage] magic=0x{magic:X} sizeOfImage=0x{sizeOfImage:X} sections={numSections} -> {argv[2]}");
        return 0;
    }

    // ildump <asm> <methodNameFragment>: print the IL of every method (across the VM type and its nested
    // types) whose name contains the fragment. Used to read handler semantics from ground truth.
    private static int IlDump(ModuleDefMD module, string[] argv)
    {
        if (argv.Length < 3) { Console.Error.WriteLine("usage: ildump <asm> <nameFragment>"); return 2; }
        var frag = argv[2];
        var n = 0;
        foreach (var t in module.GetTypes())
            foreach (var m in t.Methods)
            {
                var match = m.Name.String.IndexOf(frag, StringComparison.OrdinalIgnoreCase) >= 0
                            || t.Name.String.IndexOf(frag, StringComparison.OrdinalIgnoreCase) >= 0;
                if (!m.HasBody || !match) continue;
                n++;
                Console.WriteLine($"\n==== {t.Name}::{m.Name}  ({m.MethodSig}) ====");
                foreach (var loc in m.Body.Variables)
                    Console.WriteLine($"  .local [{loc.Index}] {loc.Type}");
                foreach (var ins in m.Body.Instructions)
                    Console.WriteLine($"  IL_{ins.Offset:X4}: {ins.OpCode,-12} {ins.Operand}");
                foreach (var eh in m.Body.ExceptionHandlers)
                    Console.WriteLine($"  .eh {eh.HandlerType} try IL_{eh.TryStart?.Offset:X4}..IL_{eh.TryEnd?.Offset:X4} handler IL_{eh.HandlerStart?.Offset:X4}..IL_{eh.HandlerEnd?.Offset:X4} catch={eh.CatchType}");
            }
        Console.Error.WriteLine($"dumped {n} method(s) matching '{frag}'");
        return 0;
    }

    // ilcount <asm> <includeRegexFile>: total the instruction count over every method whose dotted full name
    // (Namespace.NestedType...::Method, with '.' separators) matches one of the anchored regexes in the include
    // file (the same *.clean-include.txt the devirt step emits). Used to measure body-size reduction across the
    // exact set of devirtualised methods, consistently between two output assemblies.
    private static int IlCount(ModuleDefMD module, string[] argv)
    {
        if (argv.Length < 3) { Console.Error.WriteLine("usage: ilcount <asm> <includeRegexFile>"); return 2; }
        var pats = System.IO.File.ReadAllLines(argv[2])
            .Where(l => l.Trim().Length > 0)
            .Select(l => new System.Text.RegularExpressions.Regex(l.Trim()))
            .ToList();
        long total = 0; var methods = 0;
        foreach (var t in module.GetTypes())
            foreach (var m in t.Methods)
            {
                if (!m.HasBody) continue;
                var name = m.DeclaringType.FullName.Replace('/', '.').Replace('+', '.') + "." + m.Name;
                if (!pats.Any(p => p.IsMatch(name))) continue;
                methods++;
                total += m.Body.Instructions.Count;
            }
        Console.WriteLine($"methods={methods} instructions={total}");
        return 0;
    }

    // algscan <asm> <includeRegexFile>: over the included method set, report raw material available to the
    // Phase 2.5 algebraic simplifier — histogram of the relevant opcodes plus adjacency counts (ldc-identity
    // followed by the matching binop; not;not / neg;neg involutions). Diagnostic only.
    private static int AlgScan(ModuleDefMD module, string[] argv)
    {
        if (argv.Length < 3) { Console.Error.WriteLine("usage: algscan <asm> <includeRegexFile>"); return 2; }
        var pats = System.IO.File.ReadAllLines(argv[2]).Where(l => l.Trim().Length > 0)
            .Select(l => new System.Text.RegularExpressions.Regex(l.Trim())).ToList();
        var binops = new HashSet<Code> { Code.Add, Code.Sub, Code.Mul, Code.Div, Code.Div_Un, Code.And, Code.Or, Code.Xor, Code.Shl, Code.Shr, Code.Shr_Un };
        long notN = 0, negN = 0, ldcId = 0, binN = 0, adjNot = 0, adjNeg = 0, adjLdcBin = 0, adjLdcIdent = 0;
        var methods = 0;
        bool IdLdc(Instruction i, out long v)
        {
            v = 0;
            switch (i.OpCode.Code)
            {
                case Code.Ldc_I4: case Code.Ldc_I4_S:
                case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3:
                case Code.Ldc_I4_4: case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7:
                case Code.Ldc_I4_8: case Code.Ldc_I4_M1: v = i.GetLdcI4Value(); return true;
                case Code.Ldc_I8: if (i.Operand is long l) { v = l; return true; } return false;
                default: return false;
            }
        }
        bool Ident(Code op, long c) => op switch
        {
            Code.Add or Code.Sub or Code.Or or Code.Xor or Code.Shl or Code.Shr or Code.Shr_Un => c == 0,
            Code.Mul or Code.Div or Code.Div_Un => c == 1,
            Code.And => c == -1,
            _ => false
        };
        foreach (var t in module.GetTypes())
            foreach (var m in t.Methods)
            {
                if (!m.HasBody) continue;
                var name = m.DeclaringType.FullName.Replace('/', '.').Replace('+', '.') + "." + m.Name;
                if (!pats.Any(p => p.IsMatch(name))) continue;
                methods++;
                var ins = m.Body.Instructions;
                for (var i = 0; i < ins.Count; i++)
                {
                    var c = ins[i].OpCode.Code;
                    if (c == Code.Not) notN++;
                    if (c == Code.Neg) negN++;
                    if (binops.Contains(c)) binN++;
                    if (IdLdc(ins[i], out _)) ldcId++;
                    if (i + 1 < ins.Count)
                    {
                        var d = ins[i + 1].OpCode.Code;
                        if (c == Code.Not && d == Code.Not) adjNot++;
                        if (c == Code.Neg && d == Code.Neg) adjNeg++;
                        if (IdLdc(ins[i], out var v))
                        {
                            if (binops.Contains(d)) adjLdcBin++;
                            if (Ident(d, v)) adjLdcIdent++;
                        }
                    }
                }
            }
        Console.WriteLine($"methods={methods} not={notN} neg={negN} ldc={ldcId} binop={binN}");
        Console.WriteLine($"adjacent: not;not={adjNot} neg;neg={adjNeg} ldc;binop={adjLdcBin} ldc;IDENTITY-binop={adjLdcIdent}");
        return 0;
    }

    // popscan <asm> <includeRegexFile>: over the included method set, classify every `pop` by the producer
    // chain that feeds the discarded value (back-walked over straight-line code by net stack delta). Reports
    // the raw material for Phase 2.1 (rebind/elimination of dropped values): how many pops discard a
    // call/newobj result (the "true rebind" case, which the strict observable-call trace gate cannot dedup),
    // vs. how many discard a fully pure-and-total chain (removable, behaviour-preserving), split by chain
    // length (len>=2 = beyond the single-instruction EliminateDeadPushes pass). Diagnostic only.
    private static int PopScan(ModuleDefMD module, string[] argv)
    {
        if (argv.Length < 3) { Console.Error.WriteLine("usage: popscan <asm> <includeRegexFile>"); return 2; }
        var pats = System.IO.File.ReadAllLines(argv[2]).Where(l => l.Trim().Length > 0)
            .Select(l => new System.Text.RegularExpressions.Regex(l.Trim())).ToList();

        // Producer ops that are side-effect-free, cannot throw, and are NOT logged by the trace interpreter,
        // so a maximal chain of them feeding a `pop` can be removed while preserving observable behaviour.
        bool SafeRemovable(Code c)
        {
            switch (c)
            {
                case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_0: case Code.Ldc_I4_1:
                case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4: case Code.Ldc_I4_5:
                case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
                case Code.Ldc_I8: case Code.Ldc_R4: case Code.Ldc_R8: case Code.Ldnull: case Code.Ldstr:
                case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1:
                case Code.Ldloc_2: case Code.Ldloc_3: case Code.Ldloca: case Code.Ldloca_S:
                case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
                case Code.Ldarg_2: case Code.Ldarg_3: case Code.Ldarga: case Code.Ldarga_S:
                case Code.Dup:
                case Code.Add: case Code.Sub: case Code.Mul:
                case Code.And: case Code.Or: case Code.Xor: case Code.Not: case Code.Neg:
                case Code.Shl: case Code.Shr: case Code.Shr_Un:
                case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un:
                case Code.Conv_I1: case Code.Conv_U1: case Code.Conv_I2: case Code.Conv_U2:
                case Code.Conv_I4: case Code.Conv_U4: case Code.Conv_I8: case Code.Conv_U8:
                case Code.Conv_I: case Code.Conv_U: case Code.Conv_R4: case Code.Conv_R8: case Code.Conv_R_Un:
                case Code.Isinst:
                    return true;
                default:
                    return false;
            }
        }
        bool IsTransfer(Code c)
        {
            switch (c)
            {
                case Code.Br: case Code.Br_S: case Code.Leave: case Code.Leave_S:
                case Code.Brtrue: case Code.Brtrue_S: case Code.Brfalse: case Code.Brfalse_S:
                case Code.Beq: case Code.Beq_S: case Code.Bne_Un: case Code.Bne_Un_S:
                case Code.Bgt: case Code.Bgt_S: case Code.Bgt_Un: case Code.Bgt_Un_S:
                case Code.Bge: case Code.Bge_S: case Code.Bge_Un: case Code.Bge_Un_S:
                case Code.Blt: case Code.Blt_S: case Code.Blt_Un: case Code.Blt_Un_S:
                case Code.Ble: case Code.Ble_S: case Code.Ble_Un: case Code.Ble_Un_S:
                case Code.Switch: case Code.Ret: case Code.Throw: case Code.Rethrow: case Code.Endfinally:
                    return true;
                default: return false;
            }
        }

        long pops = 0, callPop = 0, newobjPop = 0, fldPop = 0, pureChain = 0, pureChainMulti = 0,
             impureChain = 0, unresolved = 0;
        var methods = 0;
        foreach (var t in module.GetTypes())
            foreach (var m in t.Methods)
            {
                if (!m.HasBody) continue;
                var name = m.DeclaringType.FullName.Replace('/', '.').Replace('+', '.') + "." + m.Name;
                if (!pats.Any(p => p.IsMatch(name))) continue;
                methods++;
                var ins = m.Body.Instructions;
                // instructions that something can branch/leave into (a producer chain may not cross one)
                var targets = new HashSet<Instruction>();
                foreach (var i2 in ins)
                {
                    if (i2.Operand is Instruction d) targets.Add(d);
                    else if (i2.Operand is Instruction[] dd) foreach (var x in dd) targets.Add(x);
                }
                foreach (var eh in m.Body.ExceptionHandlers)
                {
                    if (eh.TryStart != null) targets.Add(eh.TryStart);
                    if (eh.HandlerStart != null) targets.Add(eh.HandlerStart);
                    if (eh.FilterStart != null) targets.Add(eh.FilterStart);
                }
                for (var i = 0; i < ins.Count; i++)
                {
                    if (ins[i].OpCode.Code != Code.Pop) continue;
                    pops++;
                    // back-walk: accumulate producers until the window's net stack output is exactly the 1 value
                    var need = 1; var ok = false; var start = -1; var allSafe = true; var len = 0;
                    Code firstProducer = Code.Nop;
                    for (var j = i - 1; j >= 0; j--)
                    {
                        if (targets.Contains(ins[j + 1])) break;       // control flow can enter mid-chain
                        var c = ins[j].OpCode.Code;
                        if (IsTransfer(c)) break;                       // chain would span a transfer
                        ins[j].CalculateStackUsage(out var push, out var pop);
                        need = need - push + pop;
                        start = j; len++; firstProducer = c;
                        if (!SafeRemovable(c)) allSafe = false;
                        if (need == 0) { ok = true; break; }
                        if (need < 0) break;                           // misaligned (shouldn't happen)
                    }
                    if (!ok) { unresolved++; continue; }
                    if (allSafe) { pureChain++; if (len >= 2) pureChainMulti++; continue; }
                    // not fully safe: classify by the topmost (value-producing) instruction of the chain
                    var top = ins[i - 1].OpCode.Code;
                    if (top == Code.Call || top == Code.Callvirt) callPop++;
                    else if (top == Code.Newobj) newobjPop++;
                    else if (top == Code.Ldfld || top == Code.Ldsfld) fldPop++;
                    else impureChain++;
                }
            }
        Console.WriteLine($"methods={methods} pops={pops}");
        Console.WriteLine($"  pure-total chain (removable):  {pureChain}  (of which len>=2: {pureChainMulti})");
        Console.WriteLine($"  call;pop / callvirt;pop:        {callPop}");
        Console.WriteLine($"  newobj;pop:                     {newobjPop}");
        Console.WriteLine($"  ldfld/ldsfld;pop:               {fldPop}");
        Console.WriteLine($"  other impure chain;pop:         {impureChain}");
        Console.WriteLine($"  unresolved (chain not isolable):{unresolved}");
        return 0;
    }

    private static MethodDef FindDispatcher(ModuleDef module)
    {
        foreach (var t in module.GetTypes())
            foreach (var m in t.Methods)
            {
                if (m.IsStatic || !m.HasBody) continue;
                var sig = m.MethodSig;
                if (sig == null || sig.Params.Count != 2) continue;
                if (sig.Params[0].FullName != "System.Object[]") continue;
                if (sig.Params[1].FullName != "System.Int32") continue;
                if (m.ReturnType.FullName != "System.Object") continue;
                if (t.Fields.Any(f => f.FieldType is GenericInstSig g &&
                        g.GenericType?.FullName == "System.Collections.Generic.Dictionary`2"))
                    return m;
            }
        return null;
    }

    // Operand readers in this build (advance IP by N bytes); names are stable within the assembly.
    private static readonly Dictionary<string, string> Readers = new Dictionary<string, string>
    {
        ["635C0666"] = "u8", ["3306739C"] = "i16", ["07691083"] = "i32",
        ["18210734"] = "i64", ["1C261AFE"] = "f32", ["78DB55C3"] = "f64"
    };

    private static int Handlers(ModuleDef module)
    {
        var disp = FindDispatcher(module);
        if (disp == null) { Console.Error.WriteLine("dispatcher not found"); return 3; }
        var vm = disp.DeclaringType;

        Console.WriteLine("token\tname\tnInstr\treaders\tarithIl\tbclCalls\tlocalCalls\tfieldOps");
        foreach (var m in vm.Methods.OrderBy(x => x.MDToken.Raw))
        {
            if (!m.HasBody) continue;
            var readers = new List<string>();
            var bcl = new List<string>();
            var local = new HashSet<string>();
            var fieldOps = new List<string>();
            var arith = new List<string>();
            foreach (var ins in m.Body.Instructions)
            {
                if (IsArithmetic(ins.OpCode.Code)) arith.Add(ins.OpCode.Name);
                if (ins.Operand is IMethod im)
                {
                    var dt = im.DeclaringType?.Name?.String ?? "";
                    var nm = im.Name?.String ?? "";
                    if (dt == vm.Name && Readers.TryGetValue(nm, out var w)) readers.Add(w);
                    else if (dt == vm.Name) local.Add(nm);
                    else bcl.Add($"{dt}::{nm}");
                }
                else if (ins.Operand is IField fld)
                {
                    var c = ins.OpCode.Code;
                    fieldOps.Add($"{(c == Code.Ldfld || c == Code.Ldsfld || c == Code.Ldflda ? "ld" : c == Code.Stfld || c == Code.Stsfld ? "st" : "?")}:{fld.Name}");
                }
            }

            var bclInteresting = bcl.Where(IsInteresting).Distinct().ToList();
            Console.WriteLine(string.Join("\t", new[]
            {
                $"0x{m.MDToken.Raw:X8}", m.Name.String, m.Body.Instructions.Count.ToString(),
                string.Join(",", readers),
                string.Join(",", arith.GroupBy(x => x).Select(g => g.Count() > 1 ? $"{g.Key}x{g.Count()}" : g.Key)),
                string.Join(",", bclInteresting),
                string.Join(",", local),
                string.Join(",", fieldOps.GroupBy(x => x).Select(g => g.Count() > 1 ? $"{g.Key}x{g.Count()}" : g.Key))
            }));
        }

        return 0;
    }

    // disasm <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> [listingOut]
    // Builds opcode->operand-width from the handler readers, then decodes every virtualized method's
    // bytecode from its methodId offset. Validation: methods are packed contiguously, so decoding from
    // offset[i] must land exactly on offset[i+1]; misalignment means a wrong operand width.
    private static int Disasm(string[] argv)
    {
        if (argv.Length < 5) { Console.Error.WriteLine("usage: disasm <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> [listingOut] [resolveAsm]"); return 2; }
        var image = File.ReadAllBytes(argv[1]);
        var resolveMod = argv.Length >= 7 ? ModuleDefMD.Load(argv[6]) : null;

        // opcode -> handler token (+ handler method name for semantic overrides)
        var op2tok = new Dictionary<int, uint>();
        var op2hname = new Dictionary<int, string>();
        foreach (var line in File.ReadLines(argv[2]).Skip(1))
        {
            var p = line.Split('\t');
            if (p.Length < 4) continue;
            op2tok[int.Parse(p[0])] = Convert.ToUInt32(p[3], 16);
            var nm = p[2].Contains("::") ? p[2].Substring(p[2].IndexOf("::", StringComparison.Ordinal) + 2) : p[2];
            op2hname[int.Parse(p[0])] = nm;
        }

        // Optional handler-semantics override (handler method name -> recovered CIL mnemonic), produced by
        // the dynamic probe + helper-dispatch classification. Env var VM_SEMANTICS points at the TSV.
        var hsem = new Dictionary<string, string>();
        var semPath = Environment.GetEnvironmentVariable("VM_SEMANTICS");
        if (semPath != null && File.Exists(semPath))
            foreach (var line in File.ReadLines(semPath).Skip(1))
            {
                var p = line.Split('\t');
                if (p.Length >= 2 && p[1] != "?") hsem[p[0]] = p[1];
            }

        // handler token -> ordered inline reader widths (bytes)
        var tok2readers = new Dictionary<uint, string[]>();
        foreach (var line in File.ReadLines(argv[3]).Skip(1))
        {
            var p = line.Split('\t');
            if (p.Length < 4) continue;
            tok2readers[Convert.ToUInt32(p[0], 16)] = p[3].Length == 0 ? new string[0] : p[3].Split(',');
        }

        // opcode -> operand model
        var ops = new VmOp[256];
        for (var op = 0; op < 256; op++)
        {
            if (!op2tok.TryGetValue(op, out var tok)) { ops[op] = new VmOp { Op = op, Known = false }; continue; }
            tok2readers.TryGetValue(tok, out var readers);
            ops[op] = ClassifyOp(op, tok, readers ?? new string[0]);
            // Override the heuristic mnemonic with the recovered semantic (verified probe / helper-dispatch).
            if (op2hname.TryGetValue(op, out var hn) && hsem.TryGetValue(hn, out var sem))
                ops[op].Mnemonic = sem;
        }

        // opcodes whose handler is the terminator (ret) -> instruction stream ends after the last one.
        var retOps = new HashSet<int>();
        for (var op = 0; op < 256; op++)
            if (op2hname.TryGetValue(op, out var hn0) && hn0 == "34391492") retOps.Add(op);

        // methodId -> name
        var ids = new List<(int id, string name)>();
        foreach (var line in File.ReadLines(argv[4]).Skip(1))
        {
            var p = line.Split('\t');
            if (p.Length < 3) continue;
            ids.Add((int.Parse(p[0]), p[2]));
        }
        ids = ids.OrderBy(x => x.id).ToList();

        var listing = new StringBuilder();
        int clean = 0, misaligned = 0, unknownOps = 0;
        for (var i = 0; i < ids.Count; i++)
        {
            var start = ids[i].id;
            var hardEnd = i + 1 < ids.Count ? ids[i + 1].id : Math.Min(start + 4096, image.Length);
            var ip = start;
            var localUnknown = 0;
            var stoppedAtTrailer = false;
            var lastRetEnd = -1;          // ip just after the most recent valid ret
            var lenAtLastRet = 0;          // listing length snapshot at lastRetEnd (for derail rollback)
            listing.AppendLine($"\n; ---- {ids[i].name}  methodId=0x{start:X} (len<={hardEnd - start}) ----");
            // The method body ends at the terminating ret; the bytes between it and the next method are a
            // trailer. Two trailer shapes occur: a small self-describing table [count][00]+(count+1) int32
            // (catch-type/EH), and a larger int32 offset table (jump/EH targets into the code region). Rather
            // than enumerate shapes, we anchor on the last valid ret: if forward decoding ever over-reads past
            // hardEnd, the bytes after the last ret were trailer, so we roll back to it.
            bool IsSmallTrailer(int pos)
            {
                var rem = hardEnd - pos;
                if (rem == 0) return true;
                if (rem >= 2 && pos < image.Length && rem == 2 + 4 * (image[pos] + 1)) return true;
                if (rem <= 16 && AllZero(image, pos, hardEnd)) return true;
                return false;
            }
            var derailed = false;
            while (ip < hardEnd && ip < image.Length)
            {
                // Methods are aligned; the gap after the terminator up to the next method is zero padding.
                if (hardEnd - ip <= 16 && AllZero(image, ip, hardEnd)) { ip = hardEnd; break; }
                var op = image[ip];
                var model = ops[op];
                var insOff = ip;
                ip++;
                long operandVal = 0; var operandStr = "";
                if (!model.Known) { localUnknown++; }
                else if (model.IsSwitch)
                {
                    if (ip >= image.Length) { derailed = true; break; }
                    var n = image[ip]; ip++;
                    if (ip + 4 * n > hardEnd) { derailed = true; break; }   // over-read => bytes were trailer
                    var targets = new List<int>();
                    for (var k = 0; k < n; k++) { targets.Add(BitConverter.ToInt32(image, ip)); ip += 4; }
                    operandStr = $"n={n} [{string.Join(",", targets)}]";
                }
                else if (model.OperandBytes > 0)
                {
                    if (ip + model.OperandBytes > hardEnd) { derailed = true; break; } // over-read => trailer
                    operandVal = model.OperandBytes switch
                    {
                        2 => BitConverter.ToInt16(image, ip),
                        4 => model.Kind == "f32" ? BitConverter.ToInt32(image, ip) : BitConverter.ToInt32(image, ip),
                        8 => BitConverter.ToInt64(image, ip),
                        _ => 0
                    };
                    operandStr = model.Kind == "f32" ? BitConverter.ToSingle(image, ip).ToString()
                        : model.Kind == "f64" ? BitConverter.ToDouble(image, ip).ToString()
                        : operandVal.ToString();
                    if (model.Kind == "i32" && resolveMod != null)
                    {
                        var tokAnno = ResolveTok(resolveMod, unchecked((uint)operandVal));
                        if (tokAnno != null) operandStr += $"  ; {tokAnno}";
                    }
                    ip += model.OperandBytes;
                }

                listing.AppendLine($"  +{insOff - start,-6} {op:X2} {model.Mnemonic,-10} {operandStr}");
                if (retOps.Contains(op)) { lastRetEnd = ip; lenAtLastRet = listing.Length; }
                // Stop at the terminating ret once the remaining bytes form a valid small EH/type trailer.
                if (retOps.Contains(op) && IsSmallTrailer(ip))
                {
                    if (hardEnd - ip >= 2 && !AllZero(image, ip, hardEnd))
                        listing.AppendLine($"  ; trailer(EH/types) count={image[ip]} bytes={hardEnd - ip}");
                    stoppedAtTrailer = true;
                    break;
                }
                if (ip == hardEnd) break;
            }

            // Forward decode over-read into a trailer: the true end is the last ret; drop the lines we
            // tentatively emitted for the trailer bytes and record the trailer size.
            if (derailed && lastRetEnd > 0)
            {
                listing.Length = lenAtLastRet;
                listing.AppendLine($"  ; trailer(offset/EH table) bytes={hardEnd - lastRetEnd}");
                stoppedAtTrailer = true;
            }

            if (ip == hardEnd || stoppedAtTrailer) clean++;
            else { misaligned++; Console.Error.WriteLine($"misaligned\t{ids[i].name}\tdelta={ip - hardEnd}\tlen={hardEnd - start}"); }
            if (localUnknown > 0) unknownOps++;
        }

        Console.WriteLine($"methods={ids.Count} cleanAligned={clean} misaligned={misaligned} withUnknownOps={unknownOps}");
        if (argv.Length >= 6) { File.WriteAllText(argv[5], listing.ToString()); Console.WriteLine("listing -> " + argv[5]); }
        return 0;
    }

    // deltas <asm> <opcode_table.tsv>: exact eval-stack delta for every handler, by counting calls to the
    // Push (7EC52ACC) / Pop (1E13755B) helpers in its IL (Peek 569E4E2F is neutral). This replaces the
    // heuristic stack model in the lifter with ground truth so abstract interpretation stays aligned.
    private static int Deltas(ModuleDefMD module, string[] argv)
    {
        var tokens = new HashSet<string>();
        if (argv.Length >= 3)
            foreach (var line in File.ReadLines(argv[2]).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 3) { var n = p[2].Contains("::") ? p[2].Substring(p[2].IndexOf("::", StringComparison.Ordinal) + 2) : p[2]; tokens.Add(n); } }

        var sb = new StringBuilder();
        sb.AppendLine("handler\tpushes\tpops\tdelta\tnote");
        var seen = new HashSet<string>();
        foreach (var t in module.GetTypes())
            foreach (var m in t.Methods)
            {
                if (!m.HasBody || (tokens.Count > 0 && !tokens.Contains(m.Name.String))) continue;
                if (!seen.Add(m.Name.String)) continue;
                int push = 0, pop = 0, peek = 0;
                foreach (var ins in m.Body.Instructions)
                {
                    if (ins.OpCode.Code != Code.Call && ins.OpCode.Code != Code.Callvirt) continue;
                    var callee = (ins.Operand as IMethod)?.Name?.String ?? "";
                    if (callee == "7EC52ACC") push++;
                    else if (callee == "1E13755B") pop++;
                    else if (callee == "569E4E2F") peek++;
                }
                sb.AppendLine($"{m.Name}\t{push}\t{pop}\t{push - pop}\t{(peek > 0 ? "peek=" + peek : "")}");
            }
        var outp = argv.Length >= 4 ? argv[3] : "deltas.tsv";
        File.WriteAllText(outp, sb.ToString());
        Console.WriteLine($"[deltas] {seen.Count} handlers -> {outp}");
        return 0;
    }

    // Abstract value: an integer constant (K) and/or the set of in-range constants that flowed into it
    // (Cands). Conditional branches in this VM compute their target as an arithmetic select between two
    // constant offsets (e.g. (neg(c)&A)+(not(neg(c))&B)); the operand constants A,B are the real successors,
    // so we propagate them through the arithmetic and, at an unresolved branch, use them as the edges.
    private struct Abs
    {
        public bool K; public long V; public List<int> Cands;
        // Additive constant base of a non-constant value (`base + runtimeIndex`). When such a value is used as
        // the offset of `img.ldi4`, `base` is the start of a switch jump table (an int32 array of code
        // pointers), so the branch can be resolved by reading the table entries. -1 = none.
        public long TableBase;
        public static Abs U => new Abs { K = false, TableBase = -1 };
        public static Abs C(long v) => new Abs { K = true, V = v, TableBase = -1 };
        public static Abs Cand(long v, int cand) => new Abs { K = true, V = v, Cands = new List<int> { cand }, TableBase = -1 };
    }

    // Reads a switch jump table (consecutive int32 code pointers) at `base`, stopping at the first entry that
    // is not a valid in-code offset. Returns the arm targets. Requires >=2 entries to count as a real table
    // (a single in-range int32 could be a coincidence).
    private static List<int> ReadJumpTable(byte[] image, long basis, int codeLo, int codeHi)
    {
        var arms = new List<int>();
        for (var off = basis; off + 4 <= image.Length && arms.Count < 4096; off += 4)
        {
            var v = BitConverter.ToInt32(image, (int)off);
            if (v < codeLo || v >= codeHi) break;
            arms.Add(v);
        }
        return arms.Count >= 2 ? arms : new List<int>();
    }

    private static List<int> MergeCands(Abs a, Abs b)
    {
        if (a.Cands == null) return b.Cands;
        if (b.Cands == null) return a.Cands;
        var l = new List<int>(a.Cands);
        foreach (var c in b.Cands) if (!l.Contains(c)) l.Add(c);
        return l;
    }

    // lift <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> [reportOut] [resolveAsm]
    // CFG reconstruction (devirt stage 4b foundation). Under the corrected model, opcode 0x13 (handler
    // 34391492) is a computed branch `PC = pop()` (PC==0 => return), not a terminator, and 0F7B7C03
    // (img.ldi4) reads a 4-byte jump target from the image at a popped offset. We reachability-decode each
    // method from its entry, abstractly interpreting the eval stack with integer constant folding to resolve
    // each branch's target, discovering basic blocks and separating real code from the jump/EH tables. The
    // report quantifies how much of each method's control flow is statically recoverable (the input the IL
    // emitter needs) and flags computed/condition-dependent edges that need deeper analysis.
    private static int Lift(string[] argv)
    {
        if (argv.Length < 5) { Console.Error.WriteLine("usage: lift <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> [reportOut] [resolveAsm]"); return 2; }
        var image = File.ReadAllBytes(argv[1]);
        var resolveMod = argv.Length >= 7 ? ModuleDefMD.Load(argv[6]) : null;
        var (ops, op2hname) = BuildOps(argv[2], argv[3]);

        // opcode -> recovered CIL mnemonic (from the probe/ground-truth semantics file).
        var sem = new string[256];
        var hsem = new Dictionary<string, string>();
        var semPath = Environment.GetEnvironmentVariable("VM_SEMANTICS");
        if (semPath != null && File.Exists(semPath))
            foreach (var line in File.ReadLines(semPath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 2) hsem[p[0]] = p[1]; }
        for (var op = 0; op < 256; op++)
            sem[op] = op2hname.TryGetValue(op, out var hn) && hsem.TryGetValue(hn, out var m) ? m : ops[op].Mnemonic;

        // Ground-truth eval-stack deltas per handler (from `deltas`): keep abstract interpretation aligned.
        var pushN = new int[256]; var popN = new int[256];
        var dPath = Environment.GetEnvironmentVariable("VM_DELTAS");
        var hd = new Dictionary<string, (int p, int q)>();
        if (dPath != null && File.Exists(dPath))
            foreach (var line in File.ReadLines(dPath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 3) hd[p[0]] = (int.Parse(p[1]), int.Parse(p[2])); }
        for (var op = 0; op < 256; op++)
            if (op2hname.TryGetValue(op, out var hn2) && hd.TryGetValue(hn2, out var d)) { pushN[op] = d.p; popN[op] = d.q; }

        var ids = new List<(int id, string name)>();
        foreach (var line in File.ReadLines(argv[4]).Skip(1))
        { var p = line.Split('\t'); if (p.Length >= 3) ids.Add((int.Parse(p[0]), p[2])); }
        ids = ids.OrderBy(x => x.id).ToList();

        // Blocks are scattered across the whole image (VMProtect-style: a method's body is not a contiguous
        // region — branch targets are absolute image offsets that jump anywhere). The candidate-target range
        // is therefore the whole code area, and a candidate is only accepted if the byte there is a known
        // opcode (a plausible instruction boundary), which filters out non-offset integer constants.
        // Note: in this VM all 256 byte values are valid opcodes, so the "known opcode" test never filters;
        // the real bytecode also begins slightly before the first methodId (shared epilogue/EH blocks), so
        // codeLo is the first methodId minus a small slack (overridable via VM_CODELO for measurement).
        var minId = ids.Count > 0 ? ids[0].id : 0;
        var codeLo = int.TryParse(Environment.GetEnvironmentVariable("VM_CODELO"), out var clo) ? clo : minId - 4096;
        var codeHi = image.Length;
        bool IsBoundary(long off) => off >= codeLo && off < codeHi && ops[image[(int)off]].Known;

        var report = new StringBuilder();
        int fullyResolved = 0, partial = 0, totalBr = 0, resolvedBr = 0, computedBr = 0;
        for (var i = 0; i < ids.Count; i++)
        {
            var start = ids[i].id;
            var hardEnd = i + 1 < ids.Count ? ids[i + 1].id : Math.Min(start + 8192, image.Length);
            var blockHeads = new SortedSet<int> { start };
            var visited = new HashSet<int>();
            var work = new Queue<int>(); work.Enqueue(start);
            var mBr = 0; var mResolved = 0; var mComputed = 0; var mReturns = 0;
            var edges = new List<(int from, int to)>();
            var decodeErr = false;
            var dbgName = Environment.GetEnvironmentVariable("VM_LIFT_DEBUG");
            var dbg = dbgName != null && ids[i].name.IndexOf(dbgName, StringComparison.OrdinalIgnoreCase) >= 0;
            if (dbg) Console.Error.WriteLine($"== {ids[i].name} start=0x{start:X} len={hardEnd - start} ==");

            while (work.Count > 0)
            {
                var bp = work.Dequeue();
                if (!visited.Add(bp)) continue;
                if (visited.Count > 20000) { decodeErr = true; break; } // runtime safety cap
                var ip = bp; var stk = new List<Abs>();
                Abs Pop() { if (stk.Count == 0) return Abs.U; var v = stk[stk.Count - 1]; stk.RemoveAt(stk.Count - 1); return v; }
                void Push(Abs a) => stk.Add(a);
                while (ip >= codeLo && ip < codeHi)
                {
                    var op = image[ip]; var model = ops[op]; var mn = sem[op]; var at = ip; ip++;
                    if (!model.Known) { decodeErr = true; break; }
                    long opnd = 0;
                    if (model.IsSwitch)
                    {
                        if (ip >= image.Length) { decodeErr = true; break; }
                        var n = image[ip]; ip++;
                        if (ip + 4 * n > codeHi) { decodeErr = true; break; }
                        for (var k = 0; k < n; k++) { var t = BitConverter.ToInt32(image, ip); ip += 4; if (IsBoundary(t)) { edges.Add((at, t)); work.Enqueue(t); blockHeads.Add(t); } }
                        if (ip < codeHi) { edges.Add((at, ip)); work.Enqueue(ip); blockHeads.Add(ip); } // switch falls through to default
                        break; // switch ends the block
                    }
                    if (model.OperandBytes > 0)
                    {
                        if (ip + model.OperandBytes > codeHi) { decodeErr = true; break; }
                        opnd = model.OperandBytes switch { 2 => BitConverter.ToInt16(image, ip), 4 => BitConverter.ToInt32(image, ip), 8 => BitConverter.ToInt64(image, ip), 1 => image[ip], _ => 0 };
                        ip += model.OperandBytes;
                    }

                    if (mn == "br") // computed branch: PC = pop()
                    {
                        mBr++; totalBr++;
                        var emptyStack = stk.Count == 0;
                        var t = Pop();
                        if (dbg) Console.Error.WriteLine($"  br@{at - start} K={t.K} V={t.V} cands=[{(t.Cands == null ? "" : string.Join(",", t.Cands.Select(c => c - start)))}] depthAfter={stk.Count}");
                        var succ = new List<int>();
                        var vc = t.Cands?.Where(c => IsBoundary(c)).Distinct().ToList();
                        if (t.K && t.V == 0) { mReturns++; mResolved++; resolvedBr++; }
                        // br with nothing on the eval stack: no target was pushed, so it just advances PC to the
                        // next instruction (a degenerate/stub branch, e.g. a body that only rethrows).
                        else if (emptyStack && !t.K && t.Cands == null && t.TableBase <= 0 && ip < codeHi) { succ.Add(ip); mResolved++; resolvedBr++; }
                        // A >=2-candidate arithmetic select is the conditional branch; prefer it over a single
                        // concrete value, which may be a coincidental fold of the select expression.
                        else if (vc != null && vc.Count >= 2) { succ.AddRange(vc); mResolved++; resolvedBr++; }
                        else if (t.K && IsBoundary(t.V)) { succ.Add((int)t.V); mResolved++; resolvedBr++; }
                        else if (t.TableBase > 0 && ReadJumpTable(image, t.TableBase, codeLo, codeHi).Count > 0) // switch: read jump table
                        {
                            foreach (var c in ReadJumpTable(image, t.TableBase, codeLo, codeHi)) if (!succ.Contains(c)) succ.Add(c);
                            mResolved++; resolvedBr++;
                        }
                        else if (vc != null && vc.Count == 1) { succ.Add(vc[0]); mResolved++; resolvedBr++; }
                        else { mComputed++; computedBr++; }
                        foreach (var s in succ) { edges.Add((at, s)); work.Enqueue(s); blockHeads.Add(s); }
                        break; // branch ends the block
                    }
                    StepAbs(mn, opnd, model, image, resolveMod, Pop, Push, pushN[op], popN[op], codeLo, codeHi, ops);
                    if (mn == "throw" || mn == "rethrow" || mn == "leave" || mn == "endfinally" || mn == "endfilter") break;
                }
            }

            var codeBytes = visited.Count; // block heads visited (approx coverage signal)
            var resolvable = mBr == 0 || mComputed == 0;
            if (resolvable && !decodeErr) fullyResolved++; else partial++;
            report.AppendLine($"{ids[i].name}\tlen={hardEnd - start}\tblocks={blockHeads.Count}\tbr={mBr}\tresolved={mResolved}\tcomputed={mComputed}\treturns={mReturns}\tdecodeErr={decodeErr}");
        }

        Console.WriteLine($"methods={ids.Count} cfgFullyResolved={fullyResolved} partial={partial}");
        Console.WriteLine($"branches: total={totalBr} resolved(const)={resolvedBr} computed(unresolved)={computedBr}  resolveRate={(totalBr == 0 ? 0 : 100.0 * resolvedBr / totalBr):F1}%");
        if (argv.Length >= 6) { File.WriteAllText(argv[5], report.ToString()); Console.WriteLine("report -> " + argv[5]); }
        return 0;
    }

    // emit <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> <out.txt> <resolveAsm> [nameFilter]
    // Devirt stage 4c: lowers the recovered CFG of every (or one) virtualized method into a readable, block-
    // structured lifted listing — basic blocks labelled by image offset, each instruction mapped to its CIL
    // mnemonic with the operand token resolved to the real member/string, and each block's terminator lowered
    // back to `return` / `goto L_x` / `branch -> {L_a, L_b}` (the arithmetic select recovered as a 2-way edge).
    // This is the verifiable intermediate that proves the lift is semantically complete and is the direct
    // input to a dnlib byte-emitter (stage 5).
    private static int Emit(string[] argv)
    {
        if (argv.Length < 7) { Console.Error.WriteLine("usage: emit <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> <out.txt> <resolveAsm> [nameFilter]"); return 2; }
        var image = File.ReadAllBytes(argv[1]);
        var mod = ModuleDefMD.Load(argv[6]);
        var filter = argv.Length >= 8 ? argv[7] : null;
        var (ops, op2hname) = BuildOps(argv[2], argv[3]);

        var sem = new string[256];
        var hsem = new Dictionary<string, string>();
        var semPath = Environment.GetEnvironmentVariable("VM_SEMANTICS");
        if (semPath != null && File.Exists(semPath))
            foreach (var line in File.ReadLines(semPath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 2) hsem[p[0]] = p[1]; }
        for (var op = 0; op < 256; op++)
            sem[op] = op2hname.TryGetValue(op, out var hn) && hsem.TryGetValue(hn, out var m) ? m : ops[op].Mnemonic;

        var pushN = new int[256]; var popN = new int[256];
        var dPath = Environment.GetEnvironmentVariable("VM_DELTAS");
        var hd = new Dictionary<string, (int p, int q)>();
        if (dPath != null && File.Exists(dPath))
            foreach (var line in File.ReadLines(dPath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 3) hd[p[0]] = (int.Parse(p[1]), int.Parse(p[2])); }
        for (var op = 0; op < 256; op++)
            if (op2hname.TryGetValue(op, out var hn2) && hd.TryGetValue(hn2, out var d)) { pushN[op] = d.p; popN[op] = d.q; }

        var ids = new List<(int id, string name)>();
        foreach (var line in File.ReadLines(argv[4]).Skip(1))
        { var p = line.Split('\t'); if (p.Length >= 3) ids.Add((int.Parse(p[0]), p[2])); }
        ids = ids.OrderBy(x => x.id).ToList();
        var minId = ids.Count > 0 ? ids[0].id : 0;
        var codeLo = int.TryParse(Environment.GetEnvironmentVariable("VM_CODELO"), out var clo) ? clo : minId - 4096;
        var codeHi = image.Length;
        bool IsBoundary(long off) => off >= codeLo && off < codeHi && ops[image[(int)off]].Known;

        var outp = new StringBuilder();
        int emitted = 0, withResidual = 0;
        foreach (var (start, name) in ids)
        {
            if (filter != null && name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0) continue;

            // Reachability: discover all basic-block heads (entry + every recovered branch/switch target).
            var heads = new SortedSet<int> { start };
            var visited = new HashSet<int>();
            var work = new Queue<int>(); work.Enqueue(start);
            var blockText = new Dictionary<int, (List<string> body, string term)>();
            var residual = false;
            while (work.Count > 0)
            {
                var bp = work.Dequeue();
                if (!visited.Add(bp)) continue;
                if (visited.Count > 20000) { residual = true; break; }
                var ip = bp; var stk = new List<Abs>(); var body = new List<string>();
                Abs Pop() { if (stk.Count == 0) return Abs.U; var v = stk[stk.Count - 1]; stk.RemoveAt(stk.Count - 1); return v; }
                void Push(Abs a) => stk.Add(a);
                string term = "fallthrough";
                while (ip >= codeLo && ip < codeHi)
                {
                    var op = image[ip]; var model = ops[op]; var mn = sem[op]; var at = ip; ip++;
                    if (!model.Known) { term = "<decode-error>"; residual = true; break; }
                    long opnd = 0;
                    if (model.IsSwitch)
                    {
                        if (ip >= image.Length) { term = "<switch-error>"; residual = true; break; }
                        var n = image[ip]; ip++;
                        var tg = new List<int>();
                        if (ip + 4 * n > codeHi) { term = "<switch-error>"; residual = true; break; }
                        for (var k = 0; k < n; k++) { var t = BitConverter.ToInt32(image, ip); ip += 4; if (IsBoundary(t)) { tg.Add(t); work.Enqueue(t); heads.Add(t); } }
                        if (ip < codeHi) { work.Enqueue(ip); heads.Add(ip); } // switch falls through to default
                        var dflt = "default L_" + (ip - start).ToString("+0;-0;0");
                        term = tg.Count == 0 ? "goto " + dflt.Substring(8) : "switch -> {" + string.Join(", ", tg.Select(t => "L_" + (t - start).ToString("+0;-0;0"))) + "}, " + dflt;
                        break;
                    }
                    if (model.OperandBytes > 0)
                    {
                        if (ip + model.OperandBytes > codeHi) { term = "<operand-error>"; residual = true; break; }
                        opnd = model.OperandBytes switch { 2 => BitConverter.ToInt16(image, ip), 4 => BitConverter.ToInt32(image, ip), 8 => BitConverter.ToInt64(image, ip), 1 => image[ip], _ => 0 };
                        ip += model.OperandBytes;
                    }

                    if (mn == "br")
                    {
                        var emptyStack = stk.Count == 0;
                        var t = Pop();
                        var vc = t.Cands?.Where(c => IsBoundary(c)).Distinct().ToList();
                        if (t.K && t.V == 0) term = "return";
                        else if (emptyStack && !t.K && t.Cands == null && t.TableBase <= 0 && ip < codeHi) { heads.Add(ip); work.Enqueue(ip); term = "goto L_" + (ip - start).ToString("+0;-0;0") + " (fallthrough: empty-stack br)"; }
                        else if (vc != null && vc.Count >= 2)
                        {
                            foreach (var d in vc) { heads.Add(d); work.Enqueue(d); }
                            term = "branch cond ? " + string.Join(" : ", vc.Select(d => "L_" + (d - start).ToString("+0;-0;0")));
                        }
                        else if (t.K && IsBoundary(t.V)) { var d = (int)t.V; heads.Add(d); work.Enqueue(d); term = "goto L_" + (d - start).ToString("+0;-0;0"); }
                        else if (t.TableBase > 0 && ReadJumpTable(image, t.TableBase, codeLo, codeHi).Count > 0)
                        {
                            var arms = ReadJumpTable(image, t.TableBase, codeLo, codeHi);
                            foreach (var d in arms) { heads.Add(d); work.Enqueue(d); }
                            term = "switch[" + arms.Count + "] -> {" + string.Join(", ", arms.Select(d => "L_" + (d - start).ToString("+0;-0;0"))) + "}";
                        }
                        else if (t.Cands != null)
                        {
                            var ts = t.Cands.Where(c => IsBoundary(c)).Distinct().ToList();
                            foreach (var d in ts) { heads.Add(d); work.Enqueue(d); }
                            if (ts.Count == 0) { term = "branch <computed: runtime-data>"; residual = true; }
                            else if (ts.Count == 1) term = "goto L_" + (ts[0] - start).ToString("+0;-0;0");
                            else term = "branch cond ? " + string.Join(" : ", ts.Select(d => "L_" + (d - start).ToString("+0;-0;0")));
                        }
                        else { term = "branch <computed: runtime-data>"; residual = true; }
                        break;
                    }

                    // Render this instruction (resolve token operand to the real member/string when present).
                    var txt = mn;
                    if (model.OperandBytes > 0)
                    {
                        var anno = (mn == "ldc.i4" || mn.StartsWith("ld") || mn.Contains("call") || mn.Contains("fld") || mn.Contains("elem") || mn == "newobj" || mn == "newarr" || mn == "castclass" || mn == "isinst" || mn == "box" || mn == "conv" || mn == "ldtoken" || mn == "ldftn" || mn == "sizeof")
                            ? ResolveTok(mod, unchecked((uint)opnd)) : null;
                        txt += anno != null ? "  " + anno : "  " + opnd;
                    }
                    body.Add($"L_{(at - start).ToString("+0;-0;0"),-7} {txt}");
                    StepAbs(mn, opnd, model, image, mod, Pop, Push, pushN[op], popN[op], codeLo, codeHi, ops);
                    if (mn == "throw" || mn == "rethrow") { term = mn; break; }
                    if (mn == "leave" || mn == "endfinally" || mn == "endfilter") { term = mn; break; }
                }
                blockText[bp] = (body, term);
            }

            // Print the method's blocks in offset order.
            outp.AppendLine($"==== {name}  (entry @ 0x{start:X}, {blockText.Count} blocks{(residual ? ", HAS RESIDUAL" : "")}) ====");
            foreach (var bh in blockText.Keys.OrderBy(x => x))
            {
                outp.AppendLine($"  L_{(bh - start).ToString("+0;-0;0")}:");
                foreach (var l in blockText[bh].body) outp.AppendLine("      " + l);
                outp.AppendLine($"      ;; -> {blockText[bh].term}");
            }
            outp.AppendLine();
            emitted++;
            if (residual) withResidual++;
        }

        File.WriteAllText(argv[5], outp.ToString());
        Console.WriteLine($"[emit] methods={emitted} withResidual={withResidual} -> {argv[5]}");
        return 0;
    }

    // Abstract-interpretation step with integer constant folding (only the integer sub-lattice needed to
    // resolve branch targets; all object/ref/float producers yield Unknown but keep the stack depth correct).
    // Stack depth is driven strictly by the ground-truth (popN,pushN) for this opcode; value/candidate
    // semantics are overlaid on top. This keeps the abstract stack exactly aligned even though one CIL
    // mnemonic (e.g. "conv") maps to several handlers with different arities (pop1/pop2/pop3).
    private static void StepAbs(string mn, long opnd, VmOp model, byte[] image, ModuleDefMD mod,
        Func<Abs> pop, Action<Abs> push, int pushN, int popN, int codeLo, int codeHi, VmOp[] ops)
    {
        bool IsTok(long v) { var t = (uint)v >> 24; return t == 0x01 || t == 0x02 || t == 0x04 || t == 0x06 || t == 0x0A || t == 0x0B || t == 0x1B || t == 0x2B || t == 0x70; }
        // A plain integer that lands on a known-opcode boundary in the code area is a candidate branch target.
        Abs Mk(long v) => v >= codeLo && v < codeHi && ops[image[(int)v]].Known ? Abs.Cand(v, (int)v) : Abs.C(v);

        if (mn == "dup") { var a = pop(); push(a); push(a); return; } // peek+push (delta +1), value-preserving

        // Pop measured operands (args[0] = top of stack).
        var args = new Abs[popN];
        for (var k = 0; k < popN; k++) args[k] = pop();
        // Merge candidate target sets from every popped operand (conditional-select constants flow through).
        List<int> cands = null;
        for (var k = 0; k < popN; k++) cands = MergeCands(new Abs { Cands = cands }, args[k]);

        Abs res;
        switch (mn)
        {
            case "ldc.i4":
                res = IsTok(opnd) && mod != null && ResolveTok(mod, (uint)opnd) != null ? Abs.U : Mk(unchecked((int)opnd));
                break;
            case "ldc.i8": case "ldc.u8": res = Abs.C(opnd); break;
            case "img.ldi4":
                if (args.Length >= 1 && args[0].K && args[0].V >= 0 && args[0].V + 4 <= image.Length)
                    res = Mk(BitConverter.ToInt32(image, (int)args[0].V));
                else
                {
                    // table load `img.ldi4(base + runtimeIndex)`: carry the table base so the branch resolves
                    // into a switch by reading the int32 jump table at `base`.
                    res = Abs.U;
                    if (args.Length >= 1 && args[0].TableBase > 0) res.TableBase = args[0].TableBase;
                }
                break;
            // neg/not produce the 0/-1 select mask from the (runtime) condition; they never produce a branch
            // target, so candidates are dropped here. Real targets are introduced by the `& <offset>` that
            // applies the mask, i.e. after this point, so they are preserved.
            case "neg": res = new Abs { K = args.Length >= 1 && args[0].K, V = args.Length >= 1 && args[0].K ? -args[0].V : 0, Cands = null }; break;
            case "not": res = new Abs { K = args.Length >= 1 && args[0].K, V = args.Length >= 1 && args[0].K ? ~args[0].V : 0, Cands = null }; break;
            case "add":
                res = Fold(args, cands, (x, y) => x + y);
                // base + runtimeIndex: remember the constant addend as a candidate jump-table base.
                if (!res.K && args.Length >= 2)
                {
                    if (args[0].K && !args[1].K && args[0].V > codeLo && args[0].V < codeHi) res.TableBase = args[0].V;
                    else if (args[1].K && !args[0].K && args[1].V > codeLo && args[1].V < codeHi) res.TableBase = args[1].V;
                    else if (args[0].TableBase > 0) res.TableBase = args[0].TableBase;
                    else if (args[1].TableBase > 0) res.TableBase = args[1].TableBase;
                }
                break;
            case "sub": res = Fold(args, cands, (x, y) => x - y); break;
            case "mul": res = Fold(args, cands, (x, y) => x * y); break;
            case "and": res = Fold(args, cands, (x, y) => x & y); break;
            case "or": res = Fold(args, cands, (x, y) => x | y); break;
            case "xor": res = Fold(args, cands, (x, y) => x ^ y); break;
            case "shl": res = Fold(args, cands, (x, y) => x << (int)y); break;
            case "shr": case "shr_un": res = Fold(args, cands, (x, y) => x >> (int)y); break;
            case "div": case "div_un": res = Fold(args, cands, (x, y) => y == 0 ? 0 : x / y); break;
            case "rem": case "rem_un": res = Fold(args, cands, (x, y) => y == 0 ? 0 : x % y); break;
            case "conv":
                // value-preserving: keep the actual value among the popped cells (the type-token operand,
                // if any, is Unknown) plus the merged candidate set.
                { var v = args.FirstOrDefault(a => a.K); res = new Abs { K = v.K, V = v.V, Cands = cands }; break; }
            default:
                // ref/object/data producers: Unknown result(s) but carry merged candidates on the first.
                res = new Abs { K = false, Cands = cands };
                break;
        }
        if (pushN >= 1) push(res);
        for (var k = 1; k < pushN; k++) push(Abs.U);
    }

    // Folds the top two popped operands (args[0]=top=y, args[1]=x) when both known; always propagates cands.
    private static Abs Fold(Abs[] args, List<int> cands, Func<long, long, long> f)
    {
        if (args.Length >= 2 && args[0].K && args[1].K) return new Abs { K = true, V = f(args[1].V, args[0].V), Cands = cands };
        return new Abs { K = false, Cands = cands };
    }

    // tails <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv>
    // Decodes each method's instruction stream, stops at the terminating ret, and dumps the trailing bytes
    // (between the last ret and the next method's start) to reveal the exception-handler table layout.
    private static int Tails(string[] argv)
    {
        if (argv.Length < 5) { Console.Error.WriteLine("usage: tails <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv>"); return 2; }
        var image = File.ReadAllBytes(argv[1]);
        var (ops, op2hname) = BuildOps(argv[2], argv[3]);
        var retOps = new HashSet<int>();
        for (var op = 0; op < 256; op++)
            if (op2hname.TryGetValue(op, out var hn) && hn == "34391492") retOps.Add(op);

        var ids = new List<(int id, string name)>();
        foreach (var line in File.ReadLines(argv[4]).Skip(1))
        {
            var p = line.Split('\t');
            if (p.Length >= 3) ids.Add((int.Parse(p[0]), p[2]));
        }
        ids = ids.OrderBy(x => x.id).ToList();

        Console.WriteLine("method\tlen\tcodeEnd\ttrailerLen\ttrailerHex");
        for (var i = 0; i < ids.Count; i++)
        {
            var start = ids[i].id;
            var hardEnd = i + 1 < ids.Count ? ids[i + 1].id : Math.Min(start + 4096, image.Length);
            var ip = start;
            var lastRetEnd = -1;
            while (ip < hardEnd && ip < image.Length)
            {
                var op = image[ip];
                var model = ops[op];
                var insStart = ip;
                ip++;
                if (model.Known && model.IsSwitch)
                {
                    if (ip >= image.Length) break;
                    var n = image[ip]; ip++;
                    ip += 4 * n;
                }
                else if (model.Known && model.OperandBytes > 0) ip += model.OperandBytes;
                if (retOps.Contains(op)) lastRetEnd = ip;
                if (ip > hardEnd) { ip = insStart; break; } // straddled => trailer begins at last ret
            }
            var codeEnd = lastRetEnd > 0 ? lastRetEnd : ip;
            var trailerLen = hardEnd - codeEnd;
            var sb = new StringBuilder();
            for (var b = codeEnd; b < hardEnd && b < image.Length && b - codeEnd < 48; b++) sb.Append(image[b].ToString("X2")).Append(' ');
            Console.WriteLine($"{ids[i].name}\t{hardEnd - start}\t{codeEnd - start}\t{trailerLen}\t{sb}");
        }
        return 0;
    }

    // tracedelta <image.bin> <opcode_table.tsv> <handlers.tsv> <trace.tsv> [deltasOut]
    // Calibrates the per-handler eval-stack delta against the runtime trace (vmtrace --trace). For each
    // executed instruction the trace records the eval-stack depth *before* it; the delta of the instruction
    // at offset `off` is depth(off + len) - depth(off) whenever the fall-through successor was also executed.
    // Aggregated per opcode this exposes (a) handlers whose statically-counted Push/Pop delta is wrong, and
    // (b) the genuinely variable-arity handlers (the reflection call sites) that must instead be sized from
    // the resolved callee signature at each call site. This is the ground truth the destack pass needs.
    private static int TraceDelta(string[] argv)
    {
        if (argv.Length < 5) { Console.Error.WriteLine("usage: tracedelta <image.bin> <opcode_table.tsv> <handlers.tsv> <trace.tsv> [deltasOut]"); return 2; }
        var image = File.ReadAllBytes(argv[1]);
        var (ops, op2hname) = BuildOps(argv[2], argv[3]);

        var trace = new Dictionary<int, Dictionary<int, int>>();
        foreach (var line in File.ReadLines(argv[4]))
        {
            if (line.Length == 0 || line[0] == '#') continue;
            var p = line.Split('\t');
            if (p.Length < 4) continue;
            if (!int.TryParse(p[0], out var mid) || !int.TryParse(p[2], out var rel) || !int.TryParse(p[3], out var depth)) continue;
            if (!trace.TryGetValue(mid, out var mp)) trace[mid] = mp = new Dictionary<int, int>();
            mp[rel] = depth;
        }

        int InsnLen(int off)
        {
            if (off < 0 || off >= image.Length) return -1;
            var model = ops[image[off]];
            if (!model.Known) return -1;
            if (model.IsSwitch) { if (off + 1 >= image.Length) return -1; return 2 + 4 * image[off + 1]; }
            return 1 + model.OperandBytes;
        }

        var obs = new Dictionary<int, Dictionary<int, int>>(); // opcode -> (delta -> count)
        foreach (var mp in trace.Values)
            foreach (var off in mp.Keys)
            {
                var len = InsnLen(off);
                if (len <= 0 || !mp.TryGetValue(off + len, out var dn)) continue;
                var op = image[off];
                var delta = dn - mp[off];
                if (!obs.TryGetValue(op, out var dd)) obs[op] = dd = new Dictionary<int, int>();
                dd[delta] = dd.TryGetValue(delta, out var c) ? c + 1 : 1;
            }

        var staticDelta = new Dictionary<string, int>();
        var dpath = Environment.GetEnvironmentVariable("VM_DELTAS");
        if (dpath != null && File.Exists(dpath))
            foreach (var line in File.ReadLines(dpath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 4 && int.TryParse(p[3], out var d)) staticDelta[p[0]] = d; }

        var sb = new StringBuilder();
        sb.AppendLine("opcode\thandler\tstaticDelta\tobservedDeltas(count)\tverdict");
        int mism = 0, varc = 0;
        foreach (var op in obs.Keys.OrderBy(x => x))
        {
            var hn = op2hname.TryGetValue(op, out var h) ? h : "?";
            var dd = obs[op];
            var deltas = dd.Keys.OrderBy(x => x).ToList();
            var sd = staticDelta.TryGetValue(hn, out var s) ? s.ToString() : "?";
            string verdict;
            if (deltas.Count > 1) { verdict = "VARIABLE"; varc++; }
            else if (sd == "?") verdict = "no-static";
            else if (deltas[0].ToString() == sd) verdict = "ok";
            else { verdict = "MISMATCH"; mism++; }
            sb.AppendLine($"{op}\t{hn}\t{sd}\t{string.Join(",", deltas.Select(d => $"{d}({dd[d]})"))}\t{verdict}");
        }
        var outp = argv.Length >= 6 ? argv[5] : "tracedelta.tsv";
        File.WriteAllText(outp, sb.ToString());
        Console.WriteLine($"[tracedelta] {trace.Count} methods, {obs.Count} opcodes observed, {mism} mismatch, {varc} variable -> {outp}");
        return 0;
    }

    private static (VmOp[] ops, Dictionary<int, string> op2hname) BuildOps(string opcodeTablePath, string handlersPath)
    {
        var op2tok = new Dictionary<int, uint>();
        var op2hname = new Dictionary<int, string>();
        foreach (var line in File.ReadLines(opcodeTablePath).Skip(1))
        {
            var p = line.Split('\t');
            if (p.Length < 4) continue;
            op2tok[int.Parse(p[0])] = Convert.ToUInt32(p[3], 16);
            op2hname[int.Parse(p[0])] = p[2].Contains("::") ? p[2].Substring(p[2].IndexOf("::", StringComparison.Ordinal) + 2) : p[2];
        }
        var tok2readers = new Dictionary<uint, string[]>();
        foreach (var line in File.ReadLines(handlersPath).Skip(1))
        {
            var p = line.Split('\t');
            if (p.Length < 4) continue;
            tok2readers[Convert.ToUInt32(p[0], 16)] = p[3].Length == 0 ? new string[0] : p[3].Split(',');
        }
        var ops = new VmOp[256];
        for (var op = 0; op < 256; op++)
        {
            if (!op2tok.TryGetValue(op, out var tok)) { ops[op] = new VmOp { Op = op, Known = false }; continue; }
            tok2readers.TryGetValue(tok, out var readers);
            ops[op] = ClassifyOp(op, tok, readers ?? new string[0]);
        }
        return (ops, op2hname);
    }

    // Annotates an i32 operand that is a metadata token (TypeRef/MethodDef/MemberRef/Field/UserString...).
    private static string ResolveTok(ModuleDefMD mod, uint tok)
    {
        try
        {
            var table = tok >> 24;
            if (table == 0x70)
            {
                var s = mod.ReadUserString(tok & 0x00FFFFFF);
                return s == null ? null : $"\"{(s.Length > 40 ? s.Substring(0, 40) + "..." : s)}\"";
            }
            if (table == 0x01 || table == 0x02 || table == 0x04 || table == 0x06 ||
                table == 0x0A || table == 0x0B || table == 0x1B)
            {
                var o = mod.ResolveToken(tok);
                return o?.ToString();
            }
        }
        catch { }
        return null;
    }

    private static bool AllZero(byte[] b, int from, int to)
    {
        for (var i = from; i < to; i++) if (b[i] != 0) return false;
        return true;
    }

    private static VmOp ClassifyOp(int op, uint tok, string[] readers)
    {
        // The .NET Reactor EH-region definer (handler 0A803D1F) reads a fixed [u8 kind, i32 id, i32 k2,
        // i32 handlerIp, i32 catchTok] tuple inline. It was previously misclassified as a variable-length
        // switch (u8 count + i32 targets), which read only 2 bytes and derailed the prologue decode of every
        // try-bearing method. The VM has no real `switch` opcode (jump tables go through img.ldi4), so the
        // only u8+i32* handler is this region definer; treat the exact 5-reader shape as the EH-def.
        if (readers.Length == 5 && readers[0] == "u8" && readers.Skip(1).All(r => r == "i32"))
            return new VmOp { Op = op, Tok = tok, Known = true, IsEhDef = true, OperandBytes = 0, Mnemonic = "eh-def" };

        // The switch handler reads u8 count then a variable number of i32 targets.
        if (readers.Length >= 2 && readers[0] == "u8" && readers.Skip(1).All(r => r == "i32"))
            return new VmOp { Op = op, Tok = tok, Known = true, IsSwitch = true, Mnemonic = "switch" };

        if (readers.Length == 0)
            return new VmOp { Op = op, Tok = tok, Known = true, OperandBytes = 0, Mnemonic = $"op_{tok & 0xFFFF:X4}" };

        // A normal value-carrying opcode reads exactly one inline operand.
        var r = readers[0];
        var (bytes, kind, mn) = r switch
        {
            "u8" => (1, "u8", "ldc.u8"),
            "i16" => (2, "i16", "ldloc/arg"),
            "i32" => (4, "i32", "ldc.i4"),
            "i64" => (8, "i64", "ldc.i8"),
            "f32" => (4, "f32", "ldc.r4"),
            "f64" => (8, "f64", "ldc.r8"),
            _ => (0, "?", "op")
        };
        return new VmOp { Op = op, Tok = tok, Known = true, OperandBytes = bytes, Kind = kind, Mnemonic = mn };
    }

    private sealed class VmOp
    {
        public int Op;
        public uint Tok;
        public bool Known;
        public bool IsSwitch;
        public bool IsEhDef;
        public int OperandBytes;
        public string Kind = "";
        public string Mnemonic = "??";
    }

    private static bool IsArithmetic(Code c)
    {
        switch (c)
        {
            case Code.Add: case Code.Add_Ovf: case Code.Add_Ovf_Un:
            case Code.Sub: case Code.Sub_Ovf: case Code.Sub_Ovf_Un:
            case Code.Mul: case Code.Mul_Ovf: case Code.Mul_Ovf_Un:
            case Code.Div: case Code.Div_Un:
            case Code.Rem: case Code.Rem_Un:
            case Code.And: case Code.Or: case Code.Xor:
            case Code.Shl: case Code.Shr: case Code.Shr_Un:
            case Code.Neg: case Code.Not:
            case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un:
            case Code.Conv_I: case Code.Conv_I1: case Code.Conv_I2: case Code.Conv_I4: case Code.Conv_I8:
            case Code.Conv_U: case Code.Conv_U1: case Code.Conv_U2: case Code.Conv_U4: case Code.Conv_U8:
            case Code.Conv_R4: case Code.Conv_R8: case Code.Conv_R_Un:
            case Code.Box: case Code.Unbox: case Code.Unbox_Any: case Code.Castclass: case Code.Isinst:
                return true;
            default: return false;
        }
    }

    private static bool IsInteresting(string call)
    {
        // Filter out the obfuscation noise (state-machine arithmetic helpers) and keep calls that reveal semantics.
        return call.Contains("Resolve") || call.Contains("Invoke") || call.Contains("GetValue") ||
               call.Contains("SetValue") || call.Contains("CreateInstance") || call.Contains("Convert::") ||
               call.Contains("Stack`1") || call.Contains("List`1") || call.Contains("MethodBase") ||
               call.Contains("FieldInfo") || call.Contains("ConstructorInfo") || call.Contains("Type::") ||
               call.Contains("Array::") || call.Contains("BitConverter") || call.Contains("Marshal::") ||
               call.Contains("RuntimeHelpers") || call.Contains("Delegate") || call.Contains("Enum::") ||
               call.Contains("MethodInfo") || call.Contains("PropertyInfo") || call.Contains("Activator");
    }

    private static int MethodIds(ModuleDef module)
    {
        var disp = FindDispatcher(module);
        if (disp == null) { Console.Error.WriteLine("dispatcher not found"); return 3; }
        Console.Error.WriteLine($"# dispatcher {disp.DeclaringType.Name}::{disp.Name}");
        Console.WriteLine("methodId\tmethodIdHex\tdeclType::method\tret\tparams");
        var seen = 0;
        foreach (var t in module.GetTypes())
        {
            if (t == disp.DeclaringType) continue;
            foreach (var m in t.Methods)
            {
                if (!m.HasBody) continue;
                var ins = m.Body.Instructions;
                for (var i = 0; i < ins.Count; i++)
                {
                    if (ins[i].OpCode.Code != Code.Call && ins[i].OpCode.Code != Code.Callvirt) continue;
                    if (!(ins[i].Operand is IMethod im) || im.Name != disp.Name) continue;
                    // methodId is the last ldc.i4 before the dispatcher call
                    int? id = null;
                    for (var j = i - 1; j >= 0 && j >= i - 12; j--)
                        if (ins[j].IsLdcI4()) { id = ins[j].GetLdcI4Value(); break; }
                    if (id == null) continue;
                    Console.WriteLine($"{id}\t0x{(uint)id.Value:X8}\t{t.FullName}::{m.Name}\t{m.ReturnType.FullName}\t{m.MethodSig?.Params.Count}");
                    seen++;
                    break;
                }
            }
        }
        Console.Error.WriteLine($"# {seen} virtualized methods");
        return 0;
    }
}
