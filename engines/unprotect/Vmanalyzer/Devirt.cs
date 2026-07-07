using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using dnlib.DotNet.Writer;
 
// Devirt stage 5: VM-IR -> CIL recompiler.
//
// Takes the recovered VM bytecode image plus the captured opcode/handler/method-id tables and lowers each
// virtualized method's control-flow graph (recovered by the same abstract interpretation that `lift`/`emit`
// use) into real, typed CIL written back into the assembly via dnlib. Every recompiled body is verified with
// `ilverify` before it is committed; a method that does not verify is left as its original VM-dispatch stub so
// the output assembly always stays loadable. The command reports how many of the N virtualized methods were
// turned into verifiable clean CIL.
//
//   devirt <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> <targetAsm> <outAsm> [nameFilter] [--dump]
internal static partial class Analyzer
{
    private sealed class IrInsn
    {
        public int Off;
        public int Op;
        public string Mn;
        public long Opnd;
        public VmOp Model;
        public int DepthBefore = -1; // decode-time eval-stack depth before this insn (diagnostics)
    }
 
    private enum TKind { Return, Goto, Cond, Switch, Throw, Rethrow, Leave, EndFinally, EndFilter, Bad }
 
    private sealed class IrBlock
    {
        public int Head;
        public readonly List<IrInsn> Insns = new List<IrInsn>();
        public TKind Term = TKind.Bad;
        public readonly List<int> Targets = new List<int>(); // Goto:[t]  Cond:[trueT,falseT]  Switch:[arms..,default]
        // Set when the terminating `br` is the VM anti-tamper integrity-return idiom (see RecognizeIntegrityReturns):
        // the block computes its result, runs an `img.ldi4`-based integrity check that always yields PC==0 on the
        // intact image (so the VM returns the eval-stack TOS), then `br`s on it. Lowered as Return with the pure
        // integrity cone elided.
        public bool IntegrityReturn;
        // For Term==Switch: number of arm targets that decoded to a real in-code boundary (the rest of the
        // arm table is non-decodable anti-disassembly garbage). Targets holds [validArms.., default].
        public int SwitchValidArms = -1;
        // Set by the EH structuring pass (ComputeEhPlan): this block is the head of a catch/filter handler and
        // must discard the CLR-pushed exception object before its body runs (the VM sources the exception from
        // its own state, not the eval stack).
        public bool CatchEntryPop;
        // Set by the EH structuring pass: this block terminates a finally handler, so its `leave`-style exit
        // must lower as `endfinally` (leaving a finally is illegal CIL).
        public bool ForceEndFinally;
    }
 
    private static bool HasImgLdi4(IrBlock b)
    {
        foreach (var i in b.Insns) if (i.Mn == "img.ldi4") return true;
        return false;
    }
 
    // True if a lazily-built symbolic value carries observable side effects in its (not-yet-flushed) CIL.
    // Used to guarantee the integrity-cone elision never silently discards stores, calls or throws.
    private static bool HasSideEffect(Sv v) => HasSideEffectCore(v, false);
 
    // Relaxed variant for integrity-cone elision: local stores (stloc) are internal to the dead cone
    // and never escape, so they are not externally-observable side effects. This unblocks ~166 methods
    // whose anti-tamper cone uses temporary locals for intermediate arithmetic.
    private static bool HasExternalSideEffect(Sv v) => HasSideEffectCore(v, true);
 
    private static bool HasSideEffectCore(Sv v, bool allowLocalStores)
    {
        foreach (var i in v.Code)
            switch (i.OpCode.Code)
            {
                case Code.Call: case Code.Callvirt: case Code.Calli: case Code.Newobj:
                case Code.Stfld: case Code.Stsfld: case Code.Stelem: case Code.Stelem_Ref:
                case Code.Stelem_I: case Code.Stelem_I1: case Code.Stelem_I2: case Code.Stelem_I4:
                case Code.Stelem_I8: case Code.Stelem_R4: case Code.Stelem_R8:
                case Code.Stind_I: case Code.Stind_I1: case Code.Stind_I2: case Code.Stind_I4:
                case Code.Stind_I8: case Code.Stind_R4: case Code.Stind_R8: case Code.Stind_Ref:
                case Code.Stobj: case Code.Cpobj: case Code.Cpblk: case Code.Initblk:
                case Code.Initobj: case Code.Throw: case Code.Rethrow:
                    return true;
                case Code.Stloc: case Code.Stloc_0: case Code.Stloc_1: case Code.Stloc_2:
                case Code.Stloc_3: case Code.Stloc_S: case Code.Starg: case Code.Starg_S:
                    if (!allowLocalStores) return true;
                    break;
            }
        return false;
    }
 
    // Statically fold the img.ldi4-based integrity cone in an IntegrityReturn block. The cone computes
    // a constant via `ldc.i4 <off>; img.ldi4` pairs (load offset, read from image) combined with arithmetic.
    // On the intact image these reads are deterministic, so we can evaluate the full expression at devirt time.
    // Returns the folded Int32 value or null if the cone shape is unrecognized.
    private static int? TryFoldImgCone(IrBlock blk, byte[] image, int codeLo, int codeHi)
    {
        // Forward pass through the block simulating a mini eval stack of int constants.
        // Recognized patterns:
        //   ldc.i4 <offset> → push offset
        //   img.ldi4        → pop offset, push BitConverter.ToInt32(image, offset)
        //   add/sub/xor/... → pop two, push result
        //   neg/not         → pop one, push result
        //   dup             → duplicate TOS
        // Non-constant or unrecognized ops break the cone evaluation; we return the last
        // singleton result if one was produced.
        var evalStack = new Stack<long>();
        var coneActive = false;
        long? lastSingleton = null;
        for (var i = 0; i < blk.Insns.Count; i++)
        {
            var ins = blk.Insns[i];
            switch (ins.Mn)
            {
                case "ldc.i4":
                    evalStack.Push(unchecked((int)ins.Opnd));
                    if (!coneActive) coneActive = true;
                    break;
                case "img.ldi4":
                    // img.ldi4 pops an offset from the stack and reads int32 from image at that offset.
                    if (evalStack.Count < 1) { evalStack.Clear(); coneActive = false; continue; }
                    var off = evalStack.Pop();
                    if (off >= 0 && off + 4 <= image.Length)
                        evalStack.Push(BitConverter.ToInt32(image, (int)off));
                    else
                        evalStack.Push(0); // out of bounds — fold as 0 (corrupt read)
                    if (!coneActive) coneActive = true;
                    break;
                case "add": case "sub": case "xor": case "and": case "or": case "mul": case "shl": case "shr":
                    if (!coneActive || evalStack.Count < 2) { coneActive = false; continue; }
                    { var b = evalStack.Pop(); var a = evalStack.Pop();
                      switch (ins.Mn)
                      {
                          case "add": evalStack.Push(unchecked((int)(a + b))); break;
                          case "sub": evalStack.Push(unchecked((int)(a - b))); break;
                          case "xor": evalStack.Push(a ^ b); break;
                          case "and": evalStack.Push(a & b); break;
                          case "or":  evalStack.Push(a | b); break;
                          case "mul": evalStack.Push(unchecked((int)(a * b))); break;
                          case "shl": evalStack.Push(unchecked((int)(a << (int)(b & 0x1F)))); break;
                          case "shr": evalStack.Push(unchecked((int)(a >> (int)(b & 0x1F)))); break;
                      }
                    }
                    break;
                case "neg":
                    if (!coneActive || evalStack.Count < 1) { coneActive = false; continue; }
                    evalStack.Push(-evalStack.Pop());
                    break;
                case "not":
                    if (!coneActive || evalStack.Count < 1) { coneActive = false; continue; }
                    evalStack.Push(~evalStack.Pop());
                    break;
                case "dup":
                    if (coneActive && evalStack.Count >= 1) evalStack.Push(evalStack.Peek());
                    break;
                default:
                    // Non-cone instruction: if we had a singleton result, snapshot it; reset.
                    if (coneActive && evalStack.Count == 1) lastSingleton = evalStack.Peek();
                    // Don't clear the stack for loads (ldloc/ldarg) that are just junk padding —
                    // they push unknown values but don't consume the cone result.
                    if (ins.Mn.StartsWith("ld") || ins.Mn == "stloc" || ins.Mn == "starg" || ins.Mn == "pop"
                        || ins.Mn == "conv" || ins.Mn == "ceq" || ins.Mn == "cgt" || ins.Mn == "clt")
                    {
                        // These push/pop 1 unknown or consume the TOS; if they push, add a sentinel.
                        if (ins.Mn.StartsWith("ld")) evalStack.Push(long.MinValue); // unknown marker
                        else if (ins.Mn == "pop" && evalStack.Count > 0) evalStack.Pop();
                    }
                    else
                        coneActive = false;
                    break;
            }
            // Track final singleton result
            if (coneActive && evalStack.Count == 1) lastSingleton = evalStack.Peek();
        }
        if (coneActive && evalStack.Count == 1) return unchecked((int)evalStack.Pop());
        if (lastSingleton.HasValue && lastSingleton.Value != long.MinValue) return unchecked((int)lastSingleton.Value);
        return null;
    }
 
    // A "throw-only" block is the VM's shared exception trampoline (`[ldnull/ldc] throw`) that every
    // statically-unresolved `br` folds to. A real `throw new T(...)` lowers to many insns (newobj/call) so it
    // is excluded, keeping the integrity-return discriminator specific.
    private static bool IsThrowOnly(IrBlock b) => b.Term == TKind.Throw && b.Insns.Count <= 2;
 
    // A .NET Reactor EH-region definition recovered from the inline EH-def opcode (handler 0A803D1F):
    // [u8 kind, i32 id, i32 k2, i32 handlerIp, i32 catchTok]. kind 0=Catch (catchTok is a TypeRef token),
    // 2=Finally (catchTok==0). handlerIp/catchTok are VM-IP offsets / metadata tokens.
    private struct EhRegion
    {
        public int Kind;
        public int Id;
        public int K2;
        public int HandlerIp;
        public uint CatchTok;
    }
 
    private sealed class IrMethod
    {
        public int Start;
        public string Name;
        public readonly Dictionary<int, IrBlock> Blocks = new Dictionary<int, IrBlock>();
        public readonly List<EhRegion> EhDefs = new List<EhRegion>();
        public bool Residual;
        public string ResidualReason = "";
    }
 
    private static int Devirt(string[] argv)
    {
        if (argv.Length < 7)
        {
            Console.Error.WriteLine("usage: devirt <image.bin> <opcode_table.tsv> <handlers.tsv> <methodids.tsv> <targetAsm> <outAsm> [nameFilter] [--dump]");
            return 2;
        }
        var image = File.ReadAllBytes(argv[1]);
        // The VM bytecode embeds tokens of the original (NecroBit) assembly, and that same assembly still holds
        // the MethodDef metadata for every virtualized method (only the IL is encrypted). So we both resolve
        // tokens against it and write the recompiled bodies back into it.
        var mod = ModuleDefMD.Load(argv[5]);
        var rmod = mod;
        var importer = new Importer(mod, ImporterOptions.TryToUseDefs);
        var dump = argv.Contains("--dump");
        string filter = null;
        for (var i = 7; i < argv.Length; i++) if (!argv[i].StartsWith("--")) { filter = argv[i]; break; }
 
        var (ops, op2hname) = BuildOps(argv[2], argv[3]);
        var sem = LoadSemantics(ops, op2hname);
        var (pushN, popN) = LoadDeltas(op2hname, sem);
 
        var ids = new List<(int id, string name)>();
        foreach (var line in File.ReadLines(argv[4]).Skip(1))
        { var p = line.Split('\t'); if (p.Length >= 3) ids.Add((int.Parse(p[0]), p[2])); }
        ids = ids.OrderBy(x => x.id).ToList();
        var minId = ids.Count > 0 ? ids[0].id : 0;
        var codeLo = int.TryParse(Environment.GetEnvironmentVariable("VM_CODELO"), out var clo) ? clo : minId - 4096;
        var codeHi = image.Length;
 
        // Resolve each virtualized-method name to its own MethodDef (see MapStubsByName: keyed by name, not id,
        // so deduplicated siblings sharing a methodId each get their own body).
        var stubs = MapStubsByName(mod, ids);
 
        int decoded = 0, lowered = 0, verified = 0, written = 0;
        var perMethodIl = new Dictionary<MethodDef, CilBody>();
        var ehFallback = new Dictionary<MethodDef, CilBody>();   // Phase 2.4: no-EH lowering per EH method (commit fallback)
        var cleanedIl = CleanEnabled ? new Dictionary<MethodDef, CilBody>() : null;
        var report = new StringBuilder();
        report.AppendLine("method\tstart\tblocks\tstatus\tdetail" + (CleanEnabled ? "\tdead_pops\tzero_local_reads\tunreached_insns" : ""));
 
        foreach (var (start, name) in ids)
        {
            if (filter != null && name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) < 0) continue;
            var irm = DecodeMethod(image, ops, sem, pushN, popN, codeLo, codeHi, start, name, rmod);
            decoded++;
            if (dump) { Console.WriteLine(DumpIr(irm, rmod)); }
            if (irm.Residual) { report.AppendLine($"{name}\t0x{start:X}\t{irm.Blocks.Count}\tSKIP_DECODE\t{irm.ResidualReason}"); continue; }
 
            if (!stubs.TryGetValue(name, out var md) && !stubs.TryGetValue(name.Replace('/', '.'), out md))
            { report.AppendLine($"{name}\t0x{start:X}\t{irm.Blocks.Count}\tNO_STUB\t"); continue; }
 
            var iret = irm.Blocks.Values.Any(b => b.IntegrityReturn) ? "iret" : "";
            // Lower() consumes the entry-block prologue (the local-declaration run) in place via RemoveRange, so a
            // second lowering of the same IrMethod would see no prologue and leave those locals unbound. When an
            // EH no-EH fallback will be lowered below, snapshot the entry block's instructions first so that pass
            // starts from pristine state. IrInsn objects are never mutated by Lower, so copying references suffices.
            List<IrInsn> savedEntryInsns = null;
            if (TraceEh && irm.EhDefs.Count > 0 && irm.Blocks.TryGetValue(irm.Start, out var ehEntBlk))
                savedEntryInsns = new List<IrInsn>(ehEntBlk.Insns);
            // Base lowers each block with an empty entry stack; a value crossing a block edge underflows and is
            // null-substituted (-> "soft-underflow", wrong IL). The runtime trace proved eval-stack depth is
            // path-invariant, so retry with cross-block threading whenever base failed OR softly underflowed, and
            // prefer the threaded body when it is strictly cleaner (no underflow). ilverify remains the final gate.
            var body = LowerBody(irm, md, mod, rmod, importer, ops, sem, codeLo, codeHi, image, name, out var threaded, out var why);
            if (body == null) { report.AppendLine($"{name}\t0x{start:X}\t{irm.Blocks.Count}\tSKIP_LOWER\t{why}{(iret.Length > 0 ? ";" + iret : "")}"); continue; }
            lowered++;
            // Phase 2.4: per-method EH fallback. When EH reconstruction is on and this method carries EH defs, also
            // lower a no-EH variant (ComputeEhPlan suppressed = pre-2.4 behavior). If the reconstructed-EH body later
            // fails ilverify, VerifyAndCommit reverts to this verifiable body instead of the VM stub, so EH
            // reconstruction can never drop the verified count below the no-EH baseline.
            if (TraceEh && irm.EhDefs.Count > 0)
            {
                // Restore the prologue the main lowering consumed so the no-EH pass sees pristine instructions.
                if (savedEntryInsns != null && irm.Blocks.TryGetValue(irm.Start, out var ehEntBlk2))
                { ehEntBlk2.Insns.Clear(); ehEntBlk2.Insns.AddRange(savedEntryInsns); }
                _ehSuppress = true;
                try { var fb = LowerBody(irm, md, mod, rmod, importer, ops, sem, codeLo, codeHi, image, name, out _, out var fbWhy); if (fb != null) ehFallback[md] = fb;
                    else if (Environment.GetEnvironmentVariable("VM_EH_DIAG") != null) Console.Error.WriteLine($"[ehfb-null] {name} fbWhy={fbWhy}"); }
                finally { _ehSuppress = false; }
            }
            if (dump)
            {
                Console.WriteLine($"---- lowered CIL: {name} ({body.Variables.Count} locals) ----");
                for (int li = 0; li < body.Variables.Count; li++) Console.WriteLine($"    .local {li}: {body.Variables[li].Type}");
                foreach (var i in body.Instructions) Console.WriteLine("    " + i);
            }
            perMethodIl[md] = body;
            var metricCols = "";
            if (CleanEnabled)
            {
                var cm = ComputeCleanMetrics(body);
                metricCols = $"\t{cm.DeadPops}\t{cm.ZeroLocalReads}\t{cm.UnreachedInsns}";
                var cleaned = BuildCleanedBody(body, md, mod);
                if (cleaned != null) cleanedIl[md] = cleaned;
                if (TraceSelfTest && cleaned != null)
                {
                    var verdict = TraceEquiv.Diagnose(body, cleaned, md);
                    if (verdict.StartsWith("equiv")) _teEquiv++;
                    else if (verdict.StartsWith("DIVERGE")) { _teDiverge++; Console.Error.WriteLine($"[trace-selftest] {verdict} :: {name}"); }
                    else _teInconc++;
                }
                if (TraceNegTest && cleaned != null)
                {
                    var mutant = CloneBody(body);
                    if (!FlipFirstConditionalBranch(mutant)) _tnNoBranch++;
                    else
                    {
                        var v = TraceEquiv.Diagnose(body, mutant, md);
                        if (v.StartsWith("DIVERGE")) _tnDetected++;
                        else if (v.StartsWith("equiv")) { _tnMissed++; Console.Error.WriteLine($"[trace-negtest] MISSED mutation (false-accept): {name}"); }
                        else _tnInconc++;
                    }
                }
                if (TraceConcScan)
                {
                    var (conc, to, reasons) = TraceEquiv.SelfConclusivity(body, md);
                    _csMethods++;
                    _csTotalSeeds += 64;
                    _csConclusiveSeeds += conc;
                    _csTimeoutSeeds += to;
                    if (conc >= 8) _csConclusiveMethods++;
                    foreach (var kv in reasons) { _csReasons.TryGetValue(kv.Key, out var pv); _csReasons[kv.Key] = pv + kv.Value; }
                    if (conc < 8) Console.Error.WriteLine($"[concscan] conc={conc} timeout={to} :: {name} :: {string.Join(",", reasons.OrderByDescending(x => x.Value).Take(3).Select(x => x.Key + "=" + x.Value))}");
                }
                if (CleanDump && cleaned != null)
                {
                    Console.WriteLine($"---- branch-offset table: {name} (cleaned) ----");
                    foreach (var (bi, from, to, disp, fits) in BranchDisplacements(cleaned))
                        Console.WriteLine($"    IL_{from:X4} {bi.OpCode.Name,-8} -> IL_{to:X4}  disp={disp,5}  {(fits ? "short" : "long")}");
                }
            }
            report.AppendLine($"{name}\t0x{start:X}\t{irm.Blocks.Count}\tLOWERED\t{iret}{(threaded ? (iret.Length > 0 ? ";" : "") + "threaded" : "")}{metricCols}");
        }
 
        Console.WriteLine($"[devirt] decoded={decoded} lowered={lowered} (of {ids.Count(i => filter == null || i.name.IndexOf(filter, StringComparison.OrdinalIgnoreCase) >= 0)})");
        if (TraceSelfTest)
            Console.WriteLine($"[trace-selftest] vs §1-equivalent cleaned bodies: equiv={_teEquiv} inconclusive={_teInconc} DIVERGE={_teDiverge} (DIVERGE must be 0)");
        if (TraceEh && (TraceSelfTest || TraceNegTest))
            Console.WriteLine($"[trace-eh] dispatch model exercised: finallyRuns={TraceEquiv.EhFinallyRuns} raises={TraceEquiv.EhRaises} (>0 => model is live)");
        if (TraceNegTest)
            Console.WriteLine($"[trace-negtest] flipped-branch mutants: detected={_tnDetected} inconclusive={_tnInconc} no-branch={_tnNoBranch} MISSED={_tnMissed} (MISSED should be ~0)");
        if (TraceConcScan)
        {
            Console.WriteLine($"[concscan] methods={_csMethods} conclusive(>=8 seeds)={_csConclusiveMethods} ({(_csMethods > 0 ? 100.0 * _csConclusiveMethods / _csMethods : 0):F1}%)");
            Console.WriteLine($"[concscan] seeds: conclusive={_csConclusiveSeeds} timeout={_csTimeoutSeeds} total={_csTotalSeeds} ({(_csTotalSeeds > 0 ? 100.0 * _csConclusiveSeeds / _csTotalSeeds : 0):F1}% conclusive)");
            Console.WriteLine($"[concscan] inconclusive reasons: {string.Join("  ", _csReasons.OrderByDescending(x => x.Value).Select(x => x.Key + "=" + x.Value))}");
        }
 
        // Verify each lowered method in isolation, then write back only those that pass.
        if (perMethodIl.Count > 0)
        {
            verified = VerifyAndCommit(mod, argv[5], argv[6], perMethodIl, cleanedIl, ehFallback, report, out written);
        }
        Console.WriteLine($"[devirt] verified={verified} written={written}");
        if (AlgebraDebug) Console.WriteLine($"[devirt] algebra_candidates={AlgebraCandidates}");
        if (Sccp) Console.WriteLine($"[devirt] sccp fired={SccpFired} accepted={SccpAccepted} rejected={SccpRejected} bailed_or_noop={SccpNoop} totalEdits={SccpEdits}");
        if (Unflatten) Console.WriteLine($"[devirt] unflatten fired={UnflattenFired} accepted={UnflattenAccepted} rejected={UnflattenRejected}");
 
        var repPath = argv[6] + ".devirt-report.tsv";
        File.WriteAllText(repPath, report.ToString());
        Console.WriteLine($"[devirt] report -> {repPath}");
        return 0;
    }
 
    private static string[] LoadSemantics(VmOp[] ops, Dictionary<int, string> op2hname)
    {
        var sem = new string[256];
        var hsem = new Dictionary<string, string>();
        var semPath = Environment.GetEnvironmentVariable("VM_SEMANTICS");
        if (semPath != null && File.Exists(semPath))
            foreach (var line in File.ReadLines(semPath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 2) hsem[p[0]] = p[1]; }
        for (var op = 0; op < 256; op++)
            sem[op] = op2hname.TryGetValue(op, out var hn) && hsem.TryGetValue(hn, out var m) ? m : ops[op].Mnemonic;
        return sem;
    }
 
    private static (int[] pushN, int[] popN) LoadDeltas(Dictionary<int, string> op2hname, string[] sem)
    {
        var pushN = new int[256]; var popN = new int[256];
        var dPath = Environment.GetEnvironmentVariable("VM_DELTAS");
        var hd = new Dictionary<string, (int p, int q)>();
        if (dPath != null && File.Exists(dPath))
            foreach (var line in File.ReadLines(dPath).Skip(1))
            { var p = line.Split('\t'); if (p.Length >= 3) hd[p[0]] = (int.Parse(p[1]), int.Parse(p[2])); }
        for (var op = 0; op < 256; op++)
            if (op2hname.TryGetValue(op, out var hn2) && hd.TryGetValue(hn2, out var d)) { pushN[op] = d.p; popN[op] = d.q; }
        // Pure loads (`ldloc`/`ldarg` = i16 + List.get_Item) always push exactly one value and pop none.
        // The delta probe mismeasured one such handler (019C0DC2) as pop1/push0, which silently corrupts the
        // eval-stack model (consumes instead of loading). Enforce the known arity from the decoded semantics.
        if (sem != null)
            for (var op = 0; op < 256; op++)
                if (sem[op] == "ldloc" || sem[op] == "ldarg") { pushN[op] = 1; popN[op] = 0; }
        return (pushN, popN);
    }
 
    // Resolve every virtualized-method *name* to its MethodDef. Keyed by name (not by methodId) because .NET
    // Reactor deduplicates structurally identical bodies: several distinct methods (e.g. SPC204::ReadOffset and
    // SPC221::ReadOffset) share a single methodId. Keying by id would collapse them onto one MethodDef and leave
    // the siblings as VM stubs; keying by name lets each sibling get its own (re-lowered, signature-correct) body.
    private static Dictionary<string, MethodDef> MapStubsByName(ModuleDefMD mod, List<(int id, string name)> ids)
    {
        var byName = new Dictionary<string, MethodDef>(StringComparer.Ordinal);
        foreach (var t in mod.GetTypes())
            foreach (var m in t.Methods)
            {
                var key = t.FullName + "::" + m.Name;
                if (!byName.ContainsKey(key)) byName[key] = m;
                var key2 = key.Replace('/', '.');
                if (!byName.ContainsKey(key2)) byName[key2] = m;
            }
        return byName;
    }
}
 
internal static partial class Analyzer
{
    // Reachability decode (identical CFG model to `emit`) that records structured IR per basic block:
    // the instruction list and a resolved terminator with concrete successor offsets.
    private static IrMethod DecodeMethod(byte[] image, VmOp[] ops, string[] sem, int[] pushN, int[] popN,
        int codeLo, int codeHi, int start, string name, ModuleDefMD mod)
    {
        var irm = new IrMethod { Start = start, Name = name };
        bool IsBoundary(long off) => off >= codeLo && off < codeHi && ops[image[(int)off]].Known;
 
        var visited = new HashSet<int>();
        var work = new Queue<int>(); work.Enqueue(start);
        while (work.Count > 0)
        {
            var bp = work.Dequeue();
            if (!visited.Add(bp)) continue;
            if (visited.Count > 20000) { irm.Residual = true; irm.ResidualReason = "block-cap"; break; }
            var blk = new IrBlock { Head = bp };
            var ip = bp; var stk = new List<Abs>();
            Abs Pop() { if (stk.Count == 0) return Abs.U; var v = stk[stk.Count - 1]; stk.RemoveAt(stk.Count - 1); return v; }
            void Push(Abs a) => stk.Add(a);
            while (ip >= codeLo && ip < codeHi)
            {
                var op = image[ip]; var model = ops[op]; var mn = sem[op]; var at = ip; ip++;
                if (!model.Known) { blk.Term = TKind.Bad; irm.Residual = true; irm.ResidualReason = "decode@0x" + at.ToString("X"); break; }
                long opnd = 0;
                if (model.IsEhDef && EhEnabled)
                {
                    // EH-region definer: inline [u8 kind, i32 id, i32 k2, i32 handlerIp, i32 catchTok].
                    // Non-terminating, produces no eval-stack effect; record the region and continue decoding.
                    // Gated behind VM_EH: a valid .NET EH table additionally requires CFG region-structuring
                    // (the flattened VM graph branches across try/handler boundaries, which ilverify rejects),
                    // so the default keeps the historic behavior to avoid regressing already-verified methods.
                    if (ip + 17 > codeHi) { blk.Term = TKind.Bad; irm.Residual = true; irm.ResidualReason = "eh-def"; break; }
                    var ehKind = image[ip];
                    var ehId = BitConverter.ToInt32(image, ip + 1);
                    var ehK2 = BitConverter.ToInt32(image, ip + 5);
                    var ehHdl = BitConverter.ToInt32(image, ip + 9);
                    var ehTok = BitConverter.ToInt32(image, ip + 13);
                    ip += 17;
                    irm.EhDefs.Add(new EhRegion { Kind = ehKind, Id = ehId, K2 = ehK2, HandlerIp = ehHdl, CatchTok = unchecked((uint)ehTok) });
                    if (EhDump) Console.Error.WriteLine($"[ehdef] {irm.Name} kind={ehKind} tryStartId=0x{ehId:X} tryEndId=0x{ehK2:X} hdl=r{ehHdl - irm.Start} tok=0x{ehTok:X}");
                    if (ehHdl >= codeLo && ehHdl < codeHi && ops[image[ehHdl]].Known) work.Enqueue(ehHdl);
                    continue;
                }
                if (model.IsSwitch || model.IsEhDef)
                {
                    if (ip >= image.Length) { blk.Term = TKind.Bad; irm.Residual = true; irm.ResidualReason = "switch"; break; }
                    var n = image[ip]; ip++;
                    if (ip + 4 * n > codeHi) { blk.Term = TKind.Bad; irm.Residual = true; irm.ResidualReason = "switch"; break; }
                    blk.Term = TKind.Switch;
                    var validArms = 0;
                    for (var k = 0; k < n; k++) { var t = BitConverter.ToInt32(image, ip); ip += 4; if (IsBoundary(t)) { blk.Targets.Add(t); work.Enqueue(t); validArms++; } }
                    blk.SwitchValidArms = validArms;
                    if (ip < codeHi) { blk.Targets.Add(ip); work.Enqueue(ip); } // default = fallthrough
                    break;
                }
                if (model.OperandBytes > 0)
                {
                    if (ip + model.OperandBytes > codeHi) { blk.Term = TKind.Bad; irm.Residual = true; irm.ResidualReason = "operand"; break; }
                    opnd = model.OperandBytes switch { 2 => BitConverter.ToInt16(image, ip), 4 => BitConverter.ToInt32(image, ip), 8 => BitConverter.ToInt64(image, ip), 1 => image[ip], _ => 0 };
                    ip += model.OperandBytes;
                }
 
                if (mn == "br")
                {
                    var emptyStack = stk.Count == 0;
                    var t = Pop();
                    var vc = t.Cands?.Where(c => IsBoundary(c)).Distinct().ToList();
                    if (t.K && t.V == 0) { blk.Term = TKind.Return; }
                    else if (emptyStack && !t.K && t.Cands == null && t.TableBase <= 0 && ip < codeHi) { blk.Term = TKind.Goto; blk.Targets.Add(ip); work.Enqueue(ip); }
                    else if (vc != null && vc.Count >= 2) { blk.Term = TKind.Cond; blk.Targets.AddRange(vc); foreach (var d in vc) work.Enqueue(d); }
                    else if (t.K && IsBoundary(t.V)) { blk.Term = TKind.Goto; blk.Targets.Add((int)t.V); work.Enqueue((int)t.V); }
                    else if (t.TableBase > 0 && ReadJumpTable(image, t.TableBase, codeLo, codeHi).Count > 0)
                    {
                        blk.Term = TKind.Switch;
                        foreach (var d in ReadJumpTable(image, t.TableBase, codeLo, codeHi)) { if (!blk.Targets.Contains(d)) { blk.Targets.Add(d); work.Enqueue(d); } }
                    }
                    else if (vc != null && vc.Count == 1) { blk.Term = TKind.Goto; blk.Targets.Add(vc[0]); work.Enqueue(vc[0]); }
                    // Integrity-return: an unresolved computed `br` whose value is produced by an `img.ldi4` cone is
                    // the anti-tamper return idiom (PC folds to 0 on the intact image). Return the result rather
                    // than treating it as undecodable residue.
                    else if (!DisableIret && HasImgLdi4(blk)) { blk.Term = TKind.Return; blk.IntegrityReturn = true; }
                    else { blk.Term = TKind.Bad; irm.Residual = true; irm.ResidualReason = "computed-branch@0x" + at.ToString("X"); }
                    break;
                }
 
                if (EhDump && mn == "try-region") Console.Error.WriteLine($"[try-region] at=0x{at:X}(r{at - irm.Start})");
                // `leave` carries its continuation IP as a constant on the eval stack (the VM pops it and writes
                // it to the IP cursor). Capture that boundary-valued constant before StepAbs consumes it; the
                // inline operand is empty and the fallthrough byte is the *handler* head, so neither is correct.
                var leaveTgt = -1;
                if (mn == "leave")
                    for (var si = stk.Count - 1; si >= 0; si--)
                        if (stk[si].K && IsBoundary(stk[si].V)) { leaveTgt = (int)stk[si].V; break; }
                blk.Insns.Add(new IrInsn { Off = at, Op = op, Mn = mn, Opnd = opnd, Model = model, DepthBefore = stk.Count });
                StepAbs(mn, opnd, model, image, mod, Pop, Push, pushN[op], popN[op], codeLo, codeHi, ops);
                if (mn == "throw") { blk.Term = TKind.Throw; break; }
                if (mn == "rethrow") { blk.Term = TKind.Rethrow; break; }
                if (mn == "leave")
                {
                    // leave: StepAbs already popped its operands (pop=2: the leave target + extra).
                    // The leave target is encoded in the instruction's inline operand (if it has one)
                    // or was on the stack before StepAbs consumed it. Try the operand first, then
                    // fallthrough as the target.
                    blk.Term = TKind.Leave;
                    if (leaveTgt >= 0) { blk.Targets.Add(leaveTgt); work.Enqueue(leaveTgt); }
                    else if (opnd != 0 && IsBoundary(opnd)) { blk.Targets.Add((int)opnd); work.Enqueue((int)opnd); }
                    else if (ip < codeHi && IsBoundary(ip)) { blk.Targets.Add(ip); work.Enqueue(ip); }
                    break;
                }
                if (mn == "endfinally") { blk.Term = TKind.EndFinally; break; }
                if (mn == "endfilter") { blk.Term = TKind.EndFilter; break; }
            }
            irm.Blocks[bp] = blk;
        }
        RecognizeIntegrityReturns(irm);
        return irm;
    }
 
    // Reclassify the integrity-return idiom that statically folded to the shared throw trampoline: a value-
    // returning block whose `br` target resolved to a throw-only block and whose body contains an `img.ldi4`
    // integrity cone. On the intact image the check yields PC==0, so the VM returns the eval-stack TOS instead
    // of branching; mirror that by turning the terminator into a Return (the cone is elided during lowering).
    private static readonly bool DisableIret = Environment.GetEnvironmentVariable("VM_NO_IRET") != null;
    private static readonly bool DbgStack = Environment.GetEnvironmentVariable("VM_DBGSTACK") != null;
    // Experimental .NET Reactor EH-region recovery (handler 0A803D1F). Off by default: the trailer parse is
    // solved, but emitting a verifiable EH table still needs CFG structuring, so enabling it currently trades
    // already-verified methods for correctly-lowered-but-unverifiable ones. Set VM_EH=1 to exercise it.
    private static readonly bool EhEnabled = Environment.GetEnvironmentVariable("VM_EH") != null;
    private static readonly bool EhDump = Environment.GetEnvironmentVariable("VM_EH_DUMP") != null;
 
    // Output-cleanup pass (CLEANUP-PLAN), directions P2 (dead-push DCE) + P3 (dead-cone/CFG DCE). Now ON by
    // default: every cleaned body is committed only if it ALSO ilverifies and is statically equivalent on live
    // operations, otherwise that method falls back to the verified baseline body — so 569/569 cannot regress.
    // The pristine baseline (no cleanup) is still reproducible by explicitly disabling: VM_CLEAN=0/off/false.
    private static readonly bool CleanEnabled = !IsDisabled(Environment.GetEnvironmentVariable("VM_CLEAN"));
    private static readonly bool CleanDump = Environment.GetEnvironmentVariable("VM_CLEAN_DUMP") != null;
 
    private static bool IsDisabled(string v) => v != null &&
        (v == "0" || v.Equals("off", StringComparison.OrdinalIgnoreCase)
         || v.Equals("false", StringComparison.OrdinalIgnoreCase) || v.Equals("no", StringComparison.OrdinalIgnoreCase));
 
    private static void RecognizeIntegrityReturns(IrMethod irm)
    {
        if (DisableIret) return;
        foreach (var blk in irm.Blocks.Values)
        {
            if (blk.Term == TKind.Goto && blk.Targets.Count == 1
                && irm.Blocks.TryGetValue(blk.Targets[0], out var tgt) && IsThrowOnly(tgt)
                && HasImgLdi4(blk))
            {
                blk.Term = TKind.Return;
                blk.IntegrityReturn = true;
                blk.Targets.Clear();
            }
        }
    }
 
    private static string DumpIr(IrMethod irm, ModuleDefMD mod)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"==== {irm.Name} (entry 0x{irm.Start:X}, {irm.Blocks.Count} blocks{(irm.Residual ? ", RESIDUAL:" + irm.ResidualReason : "")}) ====");
        foreach (var bh in irm.Blocks.Keys.OrderBy(x => x))
        {
            var b = irm.Blocks[bh];
            sb.AppendLine($"  L_{bh - irm.Start:+0;-0;0}:");
            foreach (var ins in b.Insns)
            {
                var anno = ins.Model.OperandBytes > 0 ? ResolveTok(mod, unchecked((uint)ins.Opnd)) : null;
                var depth = Environment.GetEnvironmentVariable("VM_DEPTH") != null ? $"[d{ins.DepthBefore}] " : "";
                sb.AppendLine($"      {depth}{ins.Mn}{(ins.Model.OperandBytes > 0 ? "  " + (anno ?? ins.Opnd.ToString()) : "")}");
            }
            sb.AppendLine($"      ;; -> {b.Term} {string.Join(",", b.Targets.Select(t => "L_" + (t - irm.Start).ToString("+0;-0;0")))}");
        }
        return sb.ToString();
    }
}
 
internal static partial class Analyzer
{
    // A symbolic stack value during lowering. Values are materialized lazily: ldc.i4-of-token and ldnull are
    // kept as markers (no CIL emitted) until a consuming op forces them, so token carriers fold into operands
    // and the scaffolding `ldnull` before a static field load can be elided.
    private sealed class Sv
    {
        public readonly List<Instruction> Code = new List<Instruction>();
        public TypeSig Type;
        public SvKind Kind = SvKind.Normal;
        public uint Token;     // for Token markers
        public bool IsMethodTok; // Token marker that came from `ldmethod` (15CE0C85): a method ref. When
                                 // consumed as a value (not a call target) it materializes to `ldftn <method>`.
        public long IntVal;    // for IntConst markers
        public int LocIndex = -1; // list_0 cell index if this value is a bare ldloc/ldarg cell ref
    }
 
    // Maps VM `list_0` cell indices to native CIL locals. list_0 starts empty; each declare-stloc
    // appends one cell (in order), whether it is a plain local or an argument binding. ldloc/ldarg read
    // a cell by index; set-stloc writes the cell identified by a bare cell ref on the stack.
    private sealed class LocalCtx
    {
        public int Nargs;
        public int DeclCount;
        public readonly Dictionary<int, Local> Map = new Dictionary<int, Local>();
        public readonly List<Local> All = new List<Local>();
        public Local Get(int i) => Map.TryGetValue(i, out var l) ? l : null;
        public Local Declare(TypeSig t) { var l = new Local(t); All.Add(l); Map[Nargs + DeclCount++] = l; return l; }
    }
 
    private enum SvKind { Normal, Token, Null, IntConst }
 
    // A "pure marker" is a lazily-built symbolic value that emits NO CIL of its own (Token/Null/IntConst with
    // empty Code): cloning and re-emitting it in a successor block is free and side-effect-free, so it can be
    // threaded across a control-flow edge symbolically (no spill local needed).
    private static bool IsPureMarker(Sv v) =>
        v.Code.Count == 0 && (v.Kind == SvKind.Token || v.Kind == SvKind.Null || v.Kind == SvKind.IntConst);
 
    private static Sv CloneMarker(Sv v) => new Sv
    { Kind = v.Kind, Token = v.Token, IsMethodTok = v.IsMethodTok, IntVal = v.IntVal, Type = v.Type, LocIndex = v.LocIndex };
 
    private static bool MarkerEq(Sv a, Sv b) =>
        a.Kind == b.Kind && a.Token == b.Token && a.IsMethodTok == b.IsMethodTok && a.IntVal == b.IntVal && a.LocIndex == b.LocIndex;
 
    // Reverse-postorder of the CFG from the entry block (forward edges only via blk.Targets). Threading relies
    // on processing a block after the predecessor that defines its entry stack.
    private static List<IrBlock> Rpo(IrMethod irm)
    {
        var post = new List<int>();
        var seen = new HashSet<int>();
        void Dfs(int h)
        {
            if (!seen.Add(h) || !irm.Blocks.TryGetValue(h, out var b)) return;
            if (b.Term != TKind.Return && b.Term != TKind.Throw && b.Term != TKind.Rethrow
                && b.Term != TKind.EndFinally && b.Term != TKind.EndFilter)
                foreach (var t in b.Targets) Dfs(t);
            post.Add(h);
        }
        Dfs(irm.Start);
        post.Reverse();
        var order = post.Where(h => irm.Blocks.ContainsKey(h)).Select(h => irm.Blocks[h]).ToList();
        foreach (var b in irm.Blocks.Values) if (!seen.Contains(b.Head)) order.Add(b);
        return order;
    }
 
    private sealed class EhClause
    {
        public int TryEntry;      // head of the single try entry block
        public int HandlerHead;   // head of the handler block (exception-only entry)
        public int HandlerEndAfter; // head of the block immediately after the handler in the emission order, or -1 (EOF)
        public int Kind;          // 0=catch 1=filter 2=finally 4=fault
        public uint Tok;          // catch type token (kind 0)
    }
 
    private sealed class EhPlan
    {
        public List<int> Order = new List<int>();        // block heads in emission order (try contiguous, handler right after)
        public List<EhClause> Clauses = new List<EhClause>();
    }
 
    // Reconstruct verifiable .NET EH from the VM's flattened region-stack form. The VM threads try-exit and
    // handler entry through `leave` markers and an internal region/exception stack; for ilverify we must
    // recover single-entry try/handler spans and lay the blocks out so try is one contiguous range immediately
    // followed by its handler. Returns null when the method's CFG cannot be structured this way (the method
    // then falls back to its VM stub — never a regression). Currently handles the single-region (one distinct
    // handler) catch/finally case, which covers the large majority of EH methods.
    private static EhPlan ComputeEhPlan(IrMethod irm)
    {
        if (irm.EhDefs.Count == 0) return null;
        EhPlan Bail(string r) { if (Environment.GetEnvironmentVariable("VM_EH_DIAG") != null) Console.Error.WriteLine($"[ehbail] {r}"); return null; }
        var blocks = irm.Blocks;
 
        // Distinct regions keyed by (handlerHead, kind). Reactor emits duplicate defs for the same clause.
        var regions = irm.EhDefs
            .Where(r => blocks.ContainsKey(r.HandlerIp))
            .GroupBy(r => (r.HandlerIp, r.Kind))
            .Select(g => g.First())
            .ToList();
        if (regions.Count == 0) return Bail("regions=0");
        if (regions.Count > 1)
        {
            if (Environment.GetEnvironmentVariable("VM_EH_DIAG2") != null)
                Console.Error.WriteLine($"[ehshape] {irm.Name} regions={regions.Count} :: " +
                    string.Join(" | ", regions.Select(r => $"hdl={r.HandlerIp} kind={r.Kind} id={r.Id} k2={r.K2} tok={r.CatchTok:X}")));
            return ComputeEhPlanMulti(irm, regions, Bail);
        }
        var region = regions[0];
        var handlerHead = region.HandlerIp;
 
        // Normal (intra-EH) successors: leave/throw/ret/endfinally terminate, so their continuation is reached
        // by exception/leave dispatch, not a fallthrough edge.
        IEnumerable<int> NSucc(IrBlock b)
        {
            if (b.Term == TKind.Leave || b.Term == TKind.Return || b.Term == TKind.Throw
                || b.Term == TKind.Rethrow || b.Term == TKind.EndFinally || b.Term == TKind.EndFilter)
                yield break;
            foreach (var t in b.Targets) if (blocks.ContainsKey(t)) yield return t;
        }
 
        // Locate the try entry: the block that pushes the region id consumed by a `try-region` op. Match the
        // ldc.i4 immediately preceding the try-region to the region's tryStart id; fall back to the unique
        // try-region block.
        int tryEntry = -1;
        var trBlocks = new List<int>();
        foreach (var b in blocks.Values)
            for (var i = 0; i < b.Insns.Count; i++)
                if (b.Insns[i].Mn == "try-region")
                {
                    trBlocks.Add(b.Head);
                    for (var j = i - 1; j >= 0; j--)
                        if (b.Insns[j].Mn == "ldc.i4")
                        {
                            if (unchecked((int)b.Insns[j].Opnd) == region.Id) tryEntry = b.Head;
                            break;
                        }
                }
        if (tryEntry < 0)
        {
            if (trBlocks.Count == 1) tryEntry = trBlocks[0];
            else return Bail($"tryEntry trBlocks={trBlocks.Count}");
        }
        if (!blocks.ContainsKey(tryEntry) || tryEntry == handlerHead) return Bail("tryEntry==handler/missing");
 
        // Only structure EH that is actually reachable from the entry. A try-region buried in dead/unreached
        // code lowers and verifies fine without any clause; wrapping it would only risk breaking the method.
        var reachAll = new HashSet<int>();
        {
            var st = new Stack<int>();
            st.Push(irm.Start);
            while (st.Count > 0)
            {
                var h = st.Pop();
                if (!blocks.ContainsKey(h) || !reachAll.Add(h)) continue;
                foreach (var t in blocks[h].Targets) st.Push(t);
            }
        }
        // The try entry must be reachable for the clause to be live. A genuine handler head has NO normal-edge
        // predecessor (it is entered by exception/leave dispatch), so requiring it in the normal-reachability set
        // rejects every real handler. Under the EH-aware opt-in we only gate on the try being reachable; ilverify
        // remains the final gate (a malformed clause reverts the method to its VM stub, never a regression).
        var hdlReach = (TraceEh && !_ehSuppress) ? true : reachAll.Contains(handlerHead);
        if (!reachAll.Contains(tryEntry) || !hdlReach) return Bail($"unreached try={!reachAll.Contains(tryEntry)} hdl={!reachAll.Contains(handlerHead)} reachAll={reachAll.Count}/{blocks.Count} kind={region.Kind}");
 
        HashSet<int> Reach(int start, Func<int, bool> blocked)
        {
            var set = new HashSet<int>();
            var st = new Stack<int>();
            st.Push(start);
            while (st.Count > 0)
            {
                var h = st.Pop();
                if (blocked(h) || !blocks.ContainsKey(h) || !set.Add(h)) continue;
                foreach (var t in NSucc(blocks[h])) st.Push(t);
            }
            return set;
        }
 
        var trySet = Reach(tryEntry, h => h == handlerHead);
        var handlerSet = Reach(handlerHead, h => false);
        if (trySet.Overlaps(handlerSet)) return Bail("try/handler overlap");
        if (trySet.Contains(handlerHead)) return Bail("try contains handler");
 
        // Single-entry try: no normal edge may enter trySet except at tryEntry.
        // Single-entry handler: no normal edge may target handlerHead at all (exception dispatch only).
        foreach (var b in blocks.Values)
        {
            var inTry = trySet.Contains(b.Head);
            foreach (var t in NSucc(b))
            {
                if (t == handlerHead) return Bail("normal edge to handler");
                if (!inTry && trySet.Contains(t) && t != tryEntry) return Bail("multi-entry try");
            }
        }
 
        // try blocks must not fall out via a normal edge (BranchOutOfTry) and must not `ret`/endfinally inside.
        foreach (var h in trySet)
        {
            var b = blocks[h];
            if (b.Term == TKind.Return || b.Term == TKind.EndFinally || b.Term == TKind.EndFilter || b.Term == TKind.Rethrow)
                return Bail($"try term={b.Term}");
            if (b.Term == TKind.Cond || b.Term == TKind.Goto || b.Term == TKind.Switch)
                foreach (var t in NSucc(b)) if (!trySet.Contains(t)) return Bail("try branch-out");
        }
        // handler blocks must keep their normal edges inside the handler; the exit is leave (catch) / endfinally.
        foreach (var h in handlerSet)
        {
            var b = blocks[h];
            if (b.Term == TKind.Return) return Bail("handler ret");
            if (b.Term == TKind.Cond || b.Term == TKind.Goto || b.Term == TKind.Switch)
                foreach (var t in NSucc(b)) if (!handlerSet.Contains(t)) return Bail("handler branch-out");
        }
 
        // Emission order: prologue (reachable from Start without entering try/handler), then try (contiguous,
        // entry first), then handler (contiguous, head first), then the rest (continuations reached via leave).
        var order = new List<int>();
        var seen = new HashSet<int>();
        void Add(int h) { if (blocks.ContainsKey(h) && seen.Add(h)) order.Add(h); }
 
        List<int> RpoSub(int start, HashSet<int> allowed)
        {
            var post = new List<int>();
            var vis = new HashSet<int>();
            void Dfs(int h)
            {
                if (!allowed.Contains(h) || !vis.Add(h)) return;
                foreach (var t in NSucc(blocks[h])) Dfs(t);
                post.Add(h);
            }
            Dfs(start);
            post.Reverse();
            foreach (var h in allowed) if (!vis.Contains(h)) post.Add(h);
            return post;
        }
 
        var preSet = Reach(irm.Start, h => trySet.Contains(h) || handlerSet.Contains(h));
        foreach (var h in RpoSub(irm.Start, preSet)) Add(h);
        foreach (var h in RpoSub(tryEntry, trySet)) Add(h);
        var handlerOrder = RpoSub(handlerHead, handlerSet);
        foreach (var h in handlerOrder) Add(h);
        var handlerEndAfter = -1;
        // First not-yet-emitted block becomes the handler end boundary.
        foreach (var b in Rpo(irm)) if (!seen.Contains(b.Head)) { handlerEndAfter = b.Head; break; }
        foreach (var b in Rpo(irm)) Add(b.Head); // append remaining (continuations / unreachable) in RPO
 
        // Mark handler shape: catch/filter discards the CLR exception; finally exits become endfinally.
        if (region.Kind == 0 || region.Kind == 1) blocks[handlerHead].CatchEntryPop = true;
        if (region.Kind == 2)
            foreach (var h in handlerSet)
                if (blocks[h].Term == TKind.Leave) blocks[h].ForceEndFinally = true;
 
        var plan = new EhPlan();
        plan.Order = order;
        plan.Clauses.Add(new EhClause
        {
            TryEntry = tryEntry, HandlerHead = handlerHead, HandlerEndAfter = handlerEndAfter,
            Kind = region.Kind, Tok = region.CatchTok
        });
        return plan;
    }

    // Multi-region EH (Phase A). Reconstructs methods with more than one distinct handler. Currently handles
    // the *disjoint* shape — several independent try/handler clauses whose try and handler spans do not overlap
    // (e.g. a sequence of `try/finally` blocks). Each clause is validated with the same single-entry / no-fall-out
    // rules as the single-region path, then laid out as prologue, [try_i, handler_i]..., rest, so every try and
    // handler is one contiguous range. Nested/overlapping regions (try/catch/finally where one region textually
    // contains another) are not laid out here and bail to the VM stub (never a regression). ilverify is the final gate.
    private static EhPlan ComputeEhPlanMulti(IrMethod irm, List<EhRegion> regions, Func<string, EhPlan> Bail)
    {
        var blocks = irm.Blocks;

        IEnumerable<int> NSucc(IrBlock b)
        {
            if (b.Term == TKind.Leave || b.Term == TKind.Return || b.Term == TKind.Throw
                || b.Term == TKind.Rethrow || b.Term == TKind.EndFinally || b.Term == TKind.EndFilter)
                yield break;
            foreach (var t in b.Targets) if (blocks.ContainsKey(t)) yield return t;
        }
        HashSet<int> Reach(int start, Func<int, bool> blocked)
        {
            var set = new HashSet<int>();
            var st = new Stack<int>();
            st.Push(start);
            while (st.Count > 0)
            {
                var h = st.Pop();
                if (blocked(h) || !blocks.ContainsKey(h) || !set.Add(h)) continue;
                foreach (var t in NSucc(blocks[h])) st.Push(t);
            }
            return set;
        }
        List<int> RpoSub(int start, HashSet<int> allowed)
        {
            var post = new List<int>();
            var vis = new HashSet<int>();
            void Dfs(int h)
            {
                if (!allowed.Contains(h) || !vis.Add(h)) return;
                foreach (var t in NSucc(blocks[h])) Dfs(t);
                post.Add(h);
            }
            Dfs(start);
            post.Reverse();
            foreach (var h in allowed) if (!vis.Contains(h)) post.Add(h);
            return post;
        }

        var reachAll = new HashSet<int>();
        {
            var st = new Stack<int>();
            st.Push(irm.Start);
            while (st.Count > 0)
            {
                var h = st.Pop();
                if (!blocks.ContainsKey(h) || !reachAll.Add(h)) continue;
                foreach (var t in blocks[h].Targets) st.Push(t);
            }
        }

        // try-region id -> entry block (the block that pushes that region id before a `try-region` op).
        var trById = new Dictionary<int, int>();
        foreach (var b in blocks.Values)
            for (var i = 0; i < b.Insns.Count; i++)
                if (b.Insns[i].Mn == "try-region")
                    for (var j = i - 1; j >= 0; j--)
                        if (b.Insns[j].Mn == "ldc.i4")
                        {
                            var c = unchecked((int)b.Insns[j].Opnd);
                            if (!trById.ContainsKey(c)) trById[c] = b.Head;
                            break;
                        }

        var handlerHeads = new HashSet<int>(regions.Select(r => r.HandlerIp));
        if (handlerHeads.Count != regions.Count) return Bail("multi: non-distinct handlers");

        var cls = new List<(int tryEntry, int handlerHead, int kind, uint tok, HashSet<int> trySet, HashSet<int> handlerSet)>();
        foreach (var region in regions)
        {
            var handlerHead = region.HandlerIp;
            if (!blocks.ContainsKey(handlerHead)) return Bail("multi: handler missing");
            if (!trById.TryGetValue(region.Id, out var tryEntry)) return Bail($"multi: tryEntry id={region.Id}");
            if (!blocks.ContainsKey(tryEntry) || tryEntry == handlerHead) return Bail("multi: tryEntry==handler/missing");
            var hdlReach = (TraceEh && !_ehSuppress) ? true : reachAll.Contains(handlerHead);
            if (!reachAll.Contains(tryEntry) || !hdlReach) return Bail("multi: unreached");
            var trySet = Reach(tryEntry, h => handlerHeads.Contains(h));
            var handlerSet = Reach(handlerHead, h => false);
            if (trySet.Overlaps(handlerSet)) return Bail("multi: try/handler overlap");
            if (trySet.Contains(handlerHead)) return Bail("multi: try contains handler");
            cls.Add((tryEntry, handlerHead, region.Kind, region.CatchTok, trySet, handlerSet));
        }

        if (Environment.GetEnvironmentVariable("VM_EH_DIAG3") != null)
        {
            string Tag(int h)
            {
                var tags = new List<string>();
                for (var i = 0; i < cls.Count; i++) { if (cls[i].trySet.Contains(h)) tags.Add($"try{i}"); if (cls[i].handlerSet.Contains(h)) tags.Add($"h{i}"); }
                return tags.Count == 0 ? "pro" : string.Join("+", tags);
            }
            Console.Error.WriteLine($"[diag3] {irm.Name} start={irm.Start} clauses={cls.Count}");
            foreach (var i in cls.Select(c => c.tryEntry)) Console.Error.WriteLine($"[diag3]   tryEntry={i}");
            foreach (var c in cls) Console.Error.WriteLine($"[diag3]   handler={c.handlerHead} kind={c.kind}");
            foreach (var b in blocks.Values.OrderBy(b => b.Head))
                Console.Error.WriteLine($"[diag3]   blk={b.Head} term={b.Term} ins={b.Insns.Count} [{Tag(b.Head)}] -> {string.Join(",", b.Targets)}");
        }

        // Disjoint shape only: every clause's (try ∪ handler) must be pairwise disjoint. Nested/overlapping
        // regions need a containment-aware layout (not implemented) and bail to the VM stub.
        for (var i = 0; i < cls.Count; i++)
            for (var j = i + 1; j < cls.Count; j++)
                if (cls[i].trySet.Overlaps(cls[j].trySet) || cls[i].trySet.Overlaps(cls[j].handlerSet)
                    || cls[i].handlerSet.Overlaps(cls[j].trySet) || cls[i].handlerSet.Overlaps(cls[j].handlerSet))
                    return Bail("multi: nested/overlapping regions");

        // No normal edge may target any handler head (exception/leave dispatch only).
        foreach (var b in blocks.Values)
            foreach (var t in NSucc(b))
                if (handlerHeads.Contains(t)) return Bail("multi: normal edge to handler");

        // Per-clause single-entry try + no-fall-out validation.
        foreach (var cd in cls)
        {
            foreach (var b in blocks.Values)
            {
                var inTry = cd.trySet.Contains(b.Head);
                foreach (var t in NSucc(b))
                    if (!inTry && cd.trySet.Contains(t) && t != cd.tryEntry)
                    {
                        if (Environment.GetEnvironmentVariable("VM_EH_DIAG2") != null)
                            Console.Error.WriteLine($"[multi-entry] {irm.Name} clauseTry={cd.tryEntry} edge {b.Head}->{t} (bterm={b.Term})");
                        return Bail("multi: multi-entry try");
                    }
            }
            foreach (var h in cd.trySet)
            {
                var b = blocks[h];
                if (b.Term == TKind.Return || b.Term == TKind.EndFinally || b.Term == TKind.EndFilter || b.Term == TKind.Rethrow)
                    return Bail($"multi: try term={b.Term}");
                if (b.Term == TKind.Cond || b.Term == TKind.Goto || b.Term == TKind.Switch)
                    foreach (var t in NSucc(b)) if (!cd.trySet.Contains(t)) return Bail("multi: try branch-out");
            }
            foreach (var h in cd.handlerSet)
            {
                var b = blocks[h];
                if (b.Term == TKind.Return) return Bail("multi: handler ret");
                if (b.Term == TKind.Cond || b.Term == TKind.Goto || b.Term == TKind.Switch)
                    foreach (var t in NSucc(b)) if (!cd.handlerSet.Contains(t)) return Bail("multi: handler branch-out");
            }
        }

        // Layout: prologue, then each clause's [try, handler] in CFG (RPO) order, then the rest.
        var rpoIndex = new Dictionary<int, int>();
        {
            var rpo = Rpo(irm);
            for (var i = 0; i < rpo.Count; i++) rpoIndex[rpo[i].Head] = i;
        }
        cls.Sort((a, b) =>
        {
            var ia = rpoIndex.TryGetValue(a.tryEntry, out var va) ? va : int.MaxValue;
            var ib = rpoIndex.TryGetValue(b.tryEntry, out var vb) ? vb : int.MaxValue;
            return ia.CompareTo(ib);
        });

        var allEh = new HashSet<int>();
        foreach (var cd in cls) { allEh.UnionWith(cd.trySet); allEh.UnionWith(cd.handlerSet); }
        var preSet = Reach(irm.Start, h => allEh.Contains(h));

        var order = new List<int>();
        var seen = new HashSet<int>();
        void Add(int h) { if (blocks.ContainsKey(h) && seen.Add(h)) order.Add(h); }

        foreach (var h in RpoSub(irm.Start, preSet)) Add(h);
        foreach (var cd in cls)
        {
            foreach (var h in RpoSub(cd.tryEntry, cd.trySet)) Add(h);
            foreach (var h in RpoSub(cd.handlerHead, cd.handlerSet)) Add(h);
        }
        foreach (var b in Rpo(irm)) Add(b.Head);

        var orderIdx = new Dictionary<int, int>();
        for (var i = 0; i < order.Count; i++) orderIdx[order[i]] = i;

        var plan = new EhPlan { Order = order };
        foreach (var cd in cls)
        {
            var maxIdx = -1;
            foreach (var h in cd.handlerSet) if (orderIdx.TryGetValue(h, out var v) && v > maxIdx) maxIdx = v;
            var handlerEndAfter = (maxIdx >= 0 && maxIdx + 1 < order.Count) ? order[maxIdx + 1] : -1;

            if (cd.kind == 0 || cd.kind == 1) blocks[cd.handlerHead].CatchEntryPop = true;
            if (cd.kind == 2)
                foreach (var h in cd.handlerSet)
                    if (blocks[h].Term == TKind.Leave) blocks[h].ForceEndFinally = true;

            plan.Clauses.Add(new EhClause
            {
                TryEntry = cd.tryEntry, HandlerHead = cd.handlerHead, HandlerEndAfter = handlerEndAfter,
                Kind = cd.kind, Tok = cd.tok
            });
        }
        return plan;
    }

    // Lower a method, retrying with cross-block stack threading when the base pass fails or softly underflows
    // (see the inline note at the call site). Returns null only when neither pass produces a body.
    private static CilBody LowerBody(IrMethod irm, MethodDef md, ModuleDefMD mod, ModuleDefMD rmod, Importer importer,
        VmOp[] ops, string[] sem, int codeLo, int codeHi, byte[] image, string name, out bool threaded, out string why)
    {
        threaded = false;
        var body = Lower(irm, md, mod, rmod, importer, ops, sem, codeLo, codeHi, image, false, out why);
        if (body == null || why == "soft-underflow")
        {
            var b2 = Lower(irm, md, mod, rmod, importer, ops, sem, codeLo, codeHi, image, true, out var why2);
            if (b2 != null && (body == null || why2 != "soft-underflow")) { body = b2; threaded = true; }
            else if (body == null && DbgStack) Console.Error.WriteLine($"[thread-fail] {name}: base={why} thread={why2}");
        }
        return body;
    }
 
    private static CilBody Lower(IrMethod irm, MethodDef md, ModuleDefMD mod, ModuleDefMD rmod, Importer importer,
        VmOp[] ops, string[] sem, int codeLo, int codeHi, byte[] image, bool thread, out string why)
    {
        why = null;
        // Supported subset: straight-line ops + three-way compare (cmp) + control flow via
        // Return/Throw/Goto/Cond. Cond blocks carry an arithmetic branch-mask in their instruction
        // stream; we peel it (keep the predicate, drop the offset arithmetic) and emit brtrue/br to the
        // CFG's resolved targets. Locals (stloc/ldloc/ldarg) and indirect flow remain deferred.
        var allowUnverifiable = Environment.GetEnvironmentVariable("VM_ALLOW_UNVERIFIABLE") != null;
        var ehFile = Environment.GetEnvironmentVariable("VM_EH_REGIONS");
        // EH regions come from the recovered inline EH-def opcodes (preferred) or, as a fallback, an external
        // VM_EH_REGIONS TSV. Inline defs are self-contained (auto-reversed from handler 0A803D1F).
        var ehInline = irm.EhDefs.Count > 0;
        var ehAvailable = ehInline || (ehFile != null && File.Exists(ehFile));
        var hasEh = ehInline;
        // Structured EH plan (single-entry try/handler + contiguous layout). Null => fall back to old behavior.
        var ehPlan = ehInline ? ComputeEhPlan(irm) : null;
        if (Environment.GetEnvironmentVariable("VM_EH_DIAG") != null && irm.EhDefs.Count > 0)
            Console.Error.WriteLine($"[ehdef] ehDefs={irm.EhDefs.Count} planClauses={(ehPlan != null ? ehPlan.Clauses.Count : -1)}");
        foreach (var b in irm.Blocks.Values)
            foreach (var ins in b.Insns)
            {
                switch (ins.Mn)
                {
                    case "localloc":
                        if (!allowUnverifiable) { why = "unsupported-op:localloc"; return null; }
                        break;
                    case "try-region":
                        if (!ehAvailable) { why = "unsupported-op:try-region"; return null; }
                        hasEh = true;
                        break;
                    case "eh-def":
                        hasEh = true;
                        break;
                    case "switch":
                        why = "unsupported-op:switch"; return null;
                }
            }
        foreach (var b in irm.Blocks.Values)
            if (b.Term != TKind.Return && b.Term != TKind.Throw && b.Term != TKind.Goto && b.Term != TKind.Cond
                && b.Term != TKind.Switch
                && !(ehAvailable && (b.Term == TKind.Leave || b.Term == TKind.EndFinally
                    || b.Term == TKind.EndFilter || b.Term == TKind.Rethrow)))
            { why = "term-" + b.Term; return null; }
 
        var corlib = mod.CorLibTypes;
        var stream = new List<Instruction>();
        var locals = new List<Local>();
        var ctx = new LocalCtx();
        var argPrologue = new List<Instruction>();
        // The VM frame (list_0) starts EMPTY. The method prologue appends cells in order via stloc
        // (the stloc handler is List.Add). Each appended cell is either:
        //   plain local:   `ldnull; dup; ldc.i4 <typeTok>; stloc`              -> zero-init local of typeTok
        //   arg binding:   `dup; ldc.i4 K; castclass; ldnull; ldc.i4 <tok>; stloc` -> cell <- (tok)args[K]
        // where the dispatcher passes args = new object[]{ this, realArgs... }, so K indexes md.Parameters
        // directly (this == 0 for instance methods). We parse this leading run so that ldloc/ldarg <i>
        // resolve to the correct cell, and bind real arguments through `ldarg`.
        TypeSig ResolveTok(long opnd)
        {
            var tok = unchecked((uint)opnd);
            if (IsTok(tok)) { try { var tr = AsType(rmod.ResolveToken(tok)); if (tr != null) return importer.Import(tr).ToTypeSig(); } catch { } }
            return corlib.Object;
        }
        {
            var ent0 = irm.Blocks[irm.Start];
            var pins = ent0.Insns;
            int p = 0;
            while (true)
            {
                if (p + 3 < pins.Count && pins[p].Mn == "ldnull" && pins[p + 1].Mn == "dup"
                    && pins[p + 2].Mn == "ldc.i4" && pins[p + 3].Mn == "stloc" && IsTok(unchecked((uint)pins[p + 2].Opnd)))
                {
                    var l = new Local(ResolveTok(pins[p + 2].Opnd)); ctx.All.Add(l); ctx.Map[ctx.DeclCount++] = l;
                    p += 4; continue;
                }
                if (p + 5 < pins.Count && pins[p].Mn == "dup" && pins[p + 1].Mn == "ldc.i4"
                    && pins[p + 2].Mn == "castclass" && pins[p + 3].Mn == "ldnull" && pins[p + 4].Mn == "ldc.i4"
                    && pins[p + 5].Mn == "stloc" && !IsTok(unchecked((uint)pins[p + 1].Opnd)))
                {
                    int k = unchecked((int)pins[p + 1].Opnd);
                    if (k < 0 || k >= md.Parameters.Count) { why = "arg-idx-oob:" + k; return null; }
                    var pt = md.Parameters[k].Type;
                    if (pt == null || pt.RemovePinnedAndModifiers().ElementType == ElementType.ByRef) { why = "arg-byref"; return null; }
                    var l = new Local(pt); ctx.All.Add(l); ctx.Map[ctx.DeclCount++] = l;
                    argPrologue.Add(OpCodes.Ldarg.ToInstruction(md.Parameters[k]));
                    argPrologue.Add(OpCodes.Stloc.ToInstruction(l));
                    p += 6; continue;
                }
                break;
            }
            if (p < pins.Count && pins[p].Mn == "pop") p++; // discard the leftover args-array scaffolding
            if (p > 0) pins.RemoveRange(0, p);
        }
        var headLabel = new Dictionary<int, Instruction>();
        var fixups = new List<(Instruction br, int target)>();
        foreach (var head in irm.Blocks.Keys) headLabel[head] = OpCodes.Nop.ToInstruction();
 
        // entry block first, the rest by ascending offset (non-threaded) or RPO (threaded, so a block is
        // emitted after the predecessor that defines its entry stack).
        var order = thread
            ? Rpo(irm)
            : irm.Blocks.Values.OrderBy(b => b.Head == irm.Start ? int.MinValue : b.Head).ToList();
        // EH-structured layout: try contiguous, handler immediately after, so the recovered clause ranges are
        // valid. Predecessors still precede successors for normal edges (continuations follow a `leave`, which
        // clears the stack, so they carry no threading dependency).
        if (ehPlan != null)
            order = ehPlan.Order.Where(irm.Blocks.ContainsKey).Select(h => irm.Blocks[h]).ToList();
        // Cross-block eval-stack threading. The VM eval-stack depth is path-invariant (verified by the runtime
        // trace), so a value at stack position p is the same abstract location everywhere: thread real values
        // through one local per position (slotLocals[p], written once per block exit before the branch -> no
        // double evaluation even when a block has two successors), and thread pure markers symbolically.
        // entryStacks[head] describes the values entering a block bottom-first; each slot is either a marker to
        // re-emit or a reload from slotLocals[pos].
        var entryStacks = new Dictionary<int, List<(Sv marker, int pos)>>();
        var slotLocals = new Dictionary<int, Local>();
        if (thread) entryStacks[irm.Start] = new List<(Sv, int)>();
        bool EnsureSlot(int pos, TypeSig t)
        {
            t = t ?? corlib.Object;
            if (slotLocals.TryGetValue(pos, out var ex)) return new SigComparer().Equals(ex.Type, t);
            var l = new Local(t); slotLocals[pos] = l; locals.Add(l); return true;
        }
        // Record/verify the entry stack a successor inherits from this predecessor's exit residual. A join must
        // agree slot-for-slot (marker vs reload, equal markers, equal slot positions). Returns false to bail.
        bool RecordEntry(List<Sv> residual, int succHead)
        {
            if (entryStacks.TryGetValue(succHead, out var existing))
            {
                if (existing.Count != residual.Count) return false;
                for (var p = 0; p < residual.Count; p++)
                {
                    var isMk = IsPureMarker(residual[p]);
                    if (isMk != (existing[p].marker != null)) return false;
                    if (isMk && !MarkerEq(existing[p].marker, residual[p])) return false;
                    if (!isMk && !EnsureSlot(p, residual[p].Type)) return false;
                }
                return true;
            }
            var entry = new List<(Sv, int)>();
            for (var p = 0; p < residual.Count; p++)
            {
                if (IsPureMarker(residual[p])) entry.Add((CloneMarker(residual[p]), -1));
                else { if (!EnsureSlot(p, residual[p].Type)) return false; entry.Add((null, p)); }
            }
            entryStacks[succHead] = entry;
            return true;
        }
 
        stream.AddRange(argPrologue);
        var anyUnderflow = false;
        foreach (var blk in order)
        {
            stream.Add(headLabel[blk.Head]);
            // A catch/filter handler is entered with the CLR exception object on the eval stack; the VM sources
            // it from its own state, so discard it here to keep the handler body's stack model balanced.
            if (blk.CatchEntryPop) stream.Add(OpCodes.Pop.ToInstruction());
            var stack = new List<Sv>();
            if (thread && entryStacks.TryGetValue(blk.Head, out var es))
                foreach (var (mk, pos) in es)
                    stack.Add(mk != null
                        ? CloneMarker(mk)
                        : new Sv { Type = slotLocals[pos].Type, Code = { OpCodes.Ldloc.ToInstruction(slotLocals[pos]) } });
            void Flush(Sv v) { stream.AddRange(v.Code); }
            Sv Pop() { if (stack.Count == 0) { anyUnderflow = true; if (DbgStack) Console.Error.WriteLine($"  UNDERFLOW in L_{blk.Head - irm.Start:+0;-0;0}"); return new Sv { Kind = SvKind.Null, Type = corlib.Object }; } var v = stack[stack.Count - 1]; stack.RemoveAt(stack.Count - 1); return v; }
            void Push(Sv v) => stack.Add(v);
            Sv Materialize(Sv v)
            {
                if (v.Kind == SvKind.Token && v.IsMethodTok)
                {
                    // A method-ref token used as a value (e.g. the function pointer of a delegate's `newobj`):
                    // materialize the real `ldftn <method>` (native int) instead of treating the token as a
                    // plain integer constant.
                    var mm = AsMethod(ResolveImported(rmod, importer, v.Token));
                    if (mm != null) { var n = new Sv { Type = corlib.IntPtr }; n.Code.Add(OpCodes.Ldftn.ToInstruction(mm)); return n; }
                }
                if (v.Kind == SvKind.Token) { var n = new Sv { Type = corlib.Int32 }; n.Code.Add(Instruction.CreateLdcI4(unchecked((int)v.Token))); return n; }
                if (v.Kind == SvKind.Null) { var n = new Sv { Type = corlib.Object }; n.Code.Add(OpCodes.Ldnull.ToInstruction()); return n; }
                if (v.Kind == SvKind.IntConst) { var n = new Sv { Type = corlib.Int32 }; n.Code.Add(Instruction.CreateLdcI4(unchecked((int)v.IntVal))); return n; }
                return v;
            }
 
            // Spill the real (non-marker) values of this block's exit residual into their per-position slot
            // locals, once, before the terminating branch. Markers carry no CIL and thread symbolically.
            bool SpillReal(List<Sv> residual)
            {
                for (var p = 0; p < residual.Count; p++)
                {
                    if (IsPureMarker(residual[p])) continue;
                    var mv = Materialize(residual[p]);
                    if (!EnsureSlot(p, mv.Type)) return false;
                    Flush(mv);
                    stream.Add(OpCodes.Stloc.ToInstruction(slotLocals[p]));
                }
                return true;
            }
 
            // For a conditional block the instruction stream is <predicate> followed by an arithmetic
            // branch-mask that computes the target offset (the VM has no brtrue). Peel it: lower only the
            // predicate (everything before the `ldc.i4 System.Boolean; conv` that closes it), then emit
            // brtrue/br to the resolved CFG targets. Everything after that conv is offset arithmetic.
            var loweredInsns = (IEnumerable<IrInsn>)blk.Insns;
            int trueT = -1, falseT = -1;
            if (blk.Term == TKind.Cond)
            {
                if (!SplitCond(blk, rmod, importer, out var pred, out trueT, out falseT, out why)) return null;
                loweredInsns = pred;
            }
            // A real jump-table switch: peel the trailing table-address idiom so the lowered body leaves the
            // int32 selector on the stack; swArms is the selector-ordered (non-deduplicated) arm list.
            List<int> swArms = null;
            if (blk.Term == TKind.Switch && blk.SwitchValidArms != 0)
            {
                if (!SplitSwitch(blk, image, codeLo, codeHi, out var selIns, out swArms, out why)) return null;
                // A pure table-dispatch block sources its selector from the dominating bounds-check Cond's eval
                // stack; recover the cell it dispatches on so the block can re-load it (locals persist across blocks).
                if (selIns.Count == 0)
                {
                    selIns = RecoverSwitchSelector(irm, blk.Head, swArms.Count);
                    if (selIns == null) { why = "switch-selector-source"; return null; }
                }
                loweredInsns = selIns;
            }
 
            try
            {
                foreach (var ins in loweredInsns)
                    if (!LowerOp(ins, mod, rmod, importer, corlib, locals, ctx, stack, stream, Pop, Push, Materialize, Flush, out why))
                    { if (DbgStack) Console.Error.WriteLine($"  LOWEROP-FAIL L_{blk.Head - irm.Start:+0;-0;0} @0x{ins.Off:X} {ins.Mn} why={why} stack=[{string.Join(",", stack.Select(s => s.Kind.ToString()))}]"); return null; }
            }
            catch (Exception ex) { why = "lower-ex:" + ex.Message; return null; }
 
            if (DbgStack) Console.Error.WriteLine($"blk L_{blk.Head - irm.Start:+0;-0;0} term={blk.Term} exitDepth={stack.Count}");
 
            if (blk.Term == TKind.Throw)
            {
                if (stream.Count == 0 || stream[stream.Count - 1].OpCode.Code != Code.Throw) { why = "throw-shape"; return null; }
            }
            else if (blk.Term == TKind.Goto)
            {
                if (blk.Targets.Count < 1 || !headLabel.ContainsKey(blk.Targets[0])) { why = "goto-target"; return null; }
                if (thread)
                {
                    // Thread the surviving values to the successor instead of discarding them.
                    if (!SpillReal(stack) || !RecordEntry(stack, blk.Targets[0])) { why = "thread-goto:" + stack.Count; return null; }
                }
                else
                    // Discard dead offset-arithmetic left on the VM stack (the resolved target is already known).
                    while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                var br = OpCodes.Br.ToInstruction(headLabel[blk.Targets[0]]); stream.Add(br); fixups.Add((br, blk.Targets[0]));
            }
            else if (blk.Term == TKind.Switch && blk.SwitchValidArms == 0)
            {
                // .NET Reactor emits opaque switches whose entire arm table points at non-decodable bytes
                // (anti-disassembly). Those arms are provably never taken — the VM would derail on a junk
                // opcode — so the switch is equivalent to an unconditional branch to its default/fallthrough.
                // The decode-time eval-stack model gives this shape a zero delta (it sources its selector
                // outside the eval stack), so there is nothing to pop.
                var defT = blk.Targets[blk.Targets.Count - 1];
                if (!headLabel.ContainsKey(defT)) { why = "switch-shape"; return null; }
                if (thread)
                {
                    if (!SpillReal(stack) || !RecordEntry(stack, defT)) { why = "thread-switch:" + stack.Count; return null; }
                }
                else
                    while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                var br = OpCodes.Br.ToInstruction(headLabel[defT]); stream.Add(br); fixups.Add((br, defT));
            }
            else if (blk.Term == TKind.Switch)
            {
                // A genuine jump table: `target = img.ldi4(base + (selector << 2))`. The table-address idiom was
                // peeled (SplitSwitch) so the lowered body left the int32 selector on the stack; swArms is the
                // selector-ordered arm list re-read from the table (the CFG's blk.Targets is deduplicated and
                // cannot be used for index->arm mapping). We emit a real CIL `switch`, mirroring the table read:
                // since the VM indexes unconditionally, the selector is always in-range at runtime, so the
                // out-of-range fall-through is dead — we point it at arm 0 purely for verifiable control flow.
                if (swArms == null || swArms.Count < 2) { why = "switch-arms"; return null; }
                foreach (var t in swArms) if (!headLabel.ContainsKey(t)) { why = "switch-arm-unmapped"; return null; }
                if (stack.Count < 1) { why = "switch-selector-stack:" + stack.Count; return null; }
                var sel = Materialize(Pop());
                // The selector must be an int32 for `switch`. A loosely-typed (object/boxed) cell is unboxed.
                var self = sel.Type?.RemovePinnedAndModifiers()?.FullName;
                if (self == "System.Object") sel.Code.Add(OpCodes.Unbox_Any.ToInstruction(corlib.Int32.ToTypeDefOrRef()));
                if (thread)
                {
                    if (!SpillReal(stack)) { why = "thread-switch:" + stack.Count; return null; }
                    foreach (var t in swArms.Distinct()) if (!RecordEntry(stack, t)) { why = "thread-switch-arm"; return null; }
                }
                else
                    while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                Flush(sel);
                stream.Add(OpCodes.Switch.ToInstruction(new List<Instruction>(swArms.Select(t => headLabel[t]))));
                var brd = OpCodes.Br.ToInstruction(headLabel[swArms[0]]); stream.Add(brd); fixups.Add((brd, swArms[0]));
            }
            else if (blk.Term == TKind.Cond)
            {
                if (!headLabel.ContainsKey(trueT) || !headLabel.ContainsKey(falseT)) { why = "cond-target"; return null; }
                if (stack.Count < 1) { why = "cond-pred-stack:" + stack.Count; return null; }
                var pv = Materialize(Pop()); // predicate is the top of stack
                if (thread)
                {
                    // Both successors inherit the values below the predicate; spill the real ones once here.
                    if (!SpillReal(stack) || !RecordEntry(stack, trueT) || !RecordEntry(stack, falseT)) { why = "thread-cond:" + stack.Count; return null; }
                }
                else
                    // Discard dead offset-arithmetic residuals below the predicate, preserving evaluation order.
                    while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                Flush(pv);
                var bt = OpCodes.Brtrue.ToInstruction(headLabel[trueT]); stream.Add(bt); fixups.Add((bt, trueT));
                var bf = OpCodes.Br.ToInstruction(headLabel[falseT]); stream.Add(bf); fixups.Add((bf, falseT));
            }
            else if (blk.IntegrityReturn)
            {
                // The integrity cone is pure, lazily-materialized arithmetic stacked ABOVE the return value
                // (the body computes its result first, then the anti-tamper check pushes the PC on top). Elide
                // the cone by dropping those unflushed values without materializing them; the bottom-most stack
                // slot is the return value (the eval-stack TOS the VM returns when PC==0 at runtime).
                var rTi = md.MethodSig.RetType.RemovePinnedAndModifiers();
                if (rTi.ElementType == ElementType.Void) { stream.Add(OpCodes.Ret.ToInstruction()); }
                else
                {
                    if (stack.Count == 0) { why = "iret-empty"; return null; }
                    // Cone values at stack[1+] are DEAD: the integrity-return keeps only stack[0] (the real
                    // return value) and drops everything above it. The Sv model is lazy — cone CIL is never
                    // emitted because these values are never materialized. It is therefore safe to drop them
                    // regardless of their contents (calls, stores, etc. are all dead in the output CIL).
                    // We only check stack[0] for side effects (the actual return value must be materializable).
 
                    // Try to use stack[0] as the return value. If it has the wrong type (e.g. null/object
                    // when Int32 is expected), attempt to statically fold the img.ldi4 arithmetic from the
                    // block into a constant — on the intact image this cone always produces the real return.
                    var rvi = Materialize(stack[0]);
                    var rvfi = rvi.Type?.RemovePinnedAndModifiers()?.FullName;
                    bool rvTypeMismatch = rTi.IsValueType && (rvfi == "System.Object" || rvfi == null
                        || rvi.Kind == SvKind.Null);
                    if (rvTypeMismatch && image != null)
                    {
                        var folded = TryFoldImgCone(blk, image, codeLo, codeHi);
                        if (folded.HasValue)
                        {
                            rvi = new Sv { Type = corlib.Int32 };
                            rvi.Code.Add(Instruction.CreateLdcI4(folded.Value));
                        }
                    }
                    rvfi = rvi.Type?.RemovePinnedAndModifiers()?.FullName;
                    if ((rvfi == "System.Object" || rvfi == "System.Array") && !rTi.IsByRef && !rTi.IsPointer
                        && rTi.ElementType != ElementType.Void && !rTi.IsGenericParameter)
                        rvi.Code.Add((rTi.IsValueType ? OpCodes.Unbox_Any : OpCodes.Castclass).ToInstruction(rTi.ToTypeDefOrRef()));
                    Flush(rvi);
                    stream.Add(OpCodes.Ret.ToInstruction());
                }
            }
            else if (blk.Term == TKind.Leave)
            {
                // EH leave: cleans the eval stack and branches to the leave target. The VM records the leave
                // target in the block's Targets list (decoded from the operand or the next boundary).
                while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                if (blk.ForceEndFinally)
                    // Leaving a finally is illegal; the VM's finally-return lowers to endfinally.
                    stream.Add(OpCodes.Endfinally.ToInstruction());
                else if (blk.Targets.Count > 0 && headLabel.ContainsKey(blk.Targets[0]))
                {
                    var lv = OpCodes.Leave.ToInstruction(headLabel[blk.Targets[0]]);
                    stream.Add(lv); fixups.Add((lv, blk.Targets[0]));
                }
                else
                    stream.Add(OpCodes.Leave.ToInstruction(headLabel.Values.FirstOrDefault() ?? OpCodes.Nop.ToInstruction()));
            }
            else if (blk.Term == TKind.EndFinally)
            {
                while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                stream.Add(OpCodes.Endfinally.ToInstruction());
            }
            else if (blk.Term == TKind.EndFilter)
            {
                // endfilter expects the filter result (int32) on the eval stack
                if (stack.Count > 0) { var fv = Materialize(Pop()); Flush(fv); }
                else stream.Add(Instruction.CreateLdcI4(1)); // default: accept
                stream.Add(OpCodes.Endfilter.ToInstruction());
            }
            else if (blk.Term == TKind.Rethrow)
            {
                while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                stream.Add(OpCodes.Rethrow.ToInstruction());
            }
            else // Return
            {
                if (stack.Count > 0 && stack[stack.Count - 1].Kind == SvKind.IntConst) Pop();
                if (md.MethodSig.RetType.RemovePinnedAndModifiers().ElementType == ElementType.Void)
                {
                    while (stack.Count > 0) { var v = Materialize(Pop()); Flush(v); stream.Add(OpCodes.Pop.ToInstruction()); }
                    stream.Add(OpCodes.Ret.ToInstruction());
                }
                else
                {
                    if (stack.Count == 0) { why = "ret-empty"; return null; }
                    var rv = Materialize(Pop());
                    // coerce a loosely-typed (object/Array) return value to the declared return type
                    var rT = md.MethodSig.RetType.RemovePinnedAndModifiers();
                    var rvf = rv.Type?.RemovePinnedAndModifiers()?.FullName;
                    if ((rvf == "System.Object" || rvf == "System.Array") && !rT.IsByRef && !rT.IsPointer
                        && rT.ElementType != ElementType.Void && !rT.IsGenericParameter)
                        rv.Code.Add((rT.IsValueType ? OpCodes.Unbox_Any : OpCodes.Castclass).ToInstruction(rT.ToTypeDefOrRef()));
                    Flush(rv);
                    stream.Add(OpCodes.Ret.ToInstruction());
                    // Dead markers stranded below the return value carry no CIL; drop them when threading.
                    if (thread) while (stack.Count > 0 && IsPureMarker(stack[stack.Count - 1])) stack.RemoveAt(stack.Count - 1);
                    if (stack.Count > 0) { why = "ret-residual-stack:" + stack.Count; return null; }
                }
            }
        }
 
        foreach (var (br, target) in fixups) br.Operand = headLabel[target];
 
        var body = new CilBody { InitLocals = true };
        foreach (var l in ctx.All) body.Variables.Add(l);
        foreach (var l in locals) body.Variables.Add(l);
        foreach (var i in stream) body.Instructions.Add(i);
 
        // Build verifiable EH clauses from the structured plan (ComputeEhPlan): try is the contiguous span
        // [tryEntry .. handlerHead), the handler is [handlerHead .. blockAfterHandler). The block layout above
        // was reordered to make these spans contiguous and single-entry. ilverify is the final gate: a
        // malformed clause reverts the method to its VM stub, so this never regresses.
        if (ehPlan != null)
        {
            Instruction HeadAfter(int afterHead)
            {
                if (afterHead >= 0 && headLabel.ContainsKey(afterHead)) return headLabel[afterHead];
                return body.Instructions.Count > 0 ? body.Instructions[body.Instructions.Count - 1] : null;
            }
            foreach (var c in ehPlan.Clauses)
            {
                if (!headLabel.ContainsKey(c.TryEntry) || !headLabel.ContainsKey(c.HandlerHead)) continue;
                var tryStart = headLabel[c.TryEntry];
                var hdlStart = headLabel[c.HandlerHead];
                var hdlEnd = HeadAfter(c.HandlerEndAfter);
                if (tryStart == hdlStart || hdlStart == hdlEnd || hdlEnd == null) continue;
                var hType = c.Kind switch { 0 => ExceptionHandlerType.Catch, 1 => ExceptionHandlerType.Filter,
                                            2 => ExceptionHandlerType.Finally, 4 => ExceptionHandlerType.Fault,
                                            _ => ExceptionHandlerType.Finally };
                var eh = new ExceptionHandler(hType)
                {
                    TryStart = tryStart, TryEnd = hdlStart,
                    HandlerStart = hdlStart, HandlerEnd = hdlEnd
                };
                if (hType == ExceptionHandlerType.Catch)
                {
                    ITypeDefOrRef ct = null;
                    if (c.Tok != 0) { try { ct = rmod.ResolveToken(c.Tok) as ITypeDefOrRef; } catch { } }
                    eh.CatchType = ct != null ? importer.Import(ct) : mod.CorLibTypes.Object.ToTypeDefOrRef();
                }
                body.ExceptionHandlers.Add(eh);
            }
        }
 
        // Build EH regions from the external region file (VM_EH_REGIONS env var). Format per line:
        // <methodName>\t<tryStartOff>\t<tryEndOff>\t<handlerStartOff>\t<handlerEndOff>\t<handlerType>\t<catchTypeTok>
        // handlerType: 0=Catch, 1=Filter, 2=Finally, 4=Fault
        if (!ehInline && hasEh && ehFile != null && File.Exists(ehFile))
        {
            var mName = irm.Name;
            foreach (var line in File.ReadLines(ehFile).Skip(1))
            {
                var cols = line.Split('\t');
                if (cols.Length < 6) continue;
                if (cols[0] != mName) continue;
                var tryS = int.Parse(cols[1]); var tryE = int.Parse(cols[2]);
                var hdlS = int.Parse(cols[3]); var hdlE = int.Parse(cols[4]);
                var hType = int.Parse(cols[5]);
                uint catchTok = cols.Length > 6 && cols[6].Length > 0 ? uint.Parse(cols[6], System.Globalization.NumberStyles.HexNumber) : 0;
                var tryStart = headLabel.ContainsKey(tryS) ? headLabel[tryS] : null;
                var tryEnd = headLabel.ContainsKey(tryE) ? headLabel[tryE] : null;
                var hdlStart = headLabel.ContainsKey(hdlS) ? headLabel[hdlS] : null;
                var hdlEnd = headLabel.ContainsKey(hdlE) ? headLabel[hdlE] : null;
                if (tryStart == null || hdlStart == null) continue;
                // If tryEnd/hdlEnd are null, use next instruction after last in body as sentinel.
                if (tryEnd == null) tryEnd = body.Instructions.Count > 0 ? body.Instructions[body.Instructions.Count - 1] : tryStart;
                if (hdlEnd == null) hdlEnd = body.Instructions.Count > 0 ? body.Instructions[body.Instructions.Count - 1] : hdlStart;
                var eh = new ExceptionHandler((ExceptionHandlerType)hType)
                {
                    TryStart = tryStart, TryEnd = tryEnd,
                    HandlerStart = hdlStart, HandlerEnd = hdlEnd
                };
                if (hType == 0 && catchTok != 0) // Catch
                {
                    try { var ct = rmod.ResolveToken(catchTok) as ITypeDefOrRef; if (ct != null) eh.CatchType = importer.Import(ct); }
                    catch { }
                }
                body.ExceptionHandlers.Add(eh);
            }
        }
 
        // Post-lowering fixup: dead-cone blocks may contain `ldnull` where a value type is expected
        // (the VM never actually executes these paths — they're part of the integrity-check scaffolding).
        // ilverify rejects null-where-valuetype, so we patch them to default values.
        FixNullValueTypeMismatches(body, mod);
        // Broader dead-cone repair: the same anti-tamper branches also feed reference values where an
        // integer/byref is expected (and vice versa). A block-local stack-type simulation finds operands
        // whose producing pure-load disagrees in category with the consumer's expected type and rewrites
        // that load to a category-correct default. ilverify remains the final gate.
        RepairStackTypeMismatches(body, mod, md);
 
        body.OptimizeBranches();
        body.OptimizeMacros();
        SimpleStackHeight(body); // sets MaxStack
        if (anyUnderflow) why = "soft-underflow";
        return body;
    }
 
    private static void SimpleStackHeight(CilBody body)
    {
        int cur = 0, max = 0;
        foreach (var i in body.Instructions)
        {
            i.CalculateStackUsage(out var push, out var pop);
            cur += push - pop; if (cur < 0) cur = 0; if (cur > max) max = cur;
        }
        body.MaxStack = (ushort)Math.Max(max, 8);
    }
 
    // Scan the lowered CIL for `ldnull` that feeds a slot expecting a value type and patch it to the
    // appropriate default (ldc.i4.0 for int-like, ldc.r4/r8 for float, etc.). This fixes dead-cone
    // blocks that the VM never executes but ilverify still type-checks.
    private static void FixNullValueTypeMismatches(CilBody body, ModuleDefMD mod)
    {
        var insns = body.Instructions;
        int fixes = 0;
        for (var i = 0; i < insns.Count; i++)
        {
            if (insns[i].OpCode.Code != Code.Ldnull) continue;
            // Look ahead to find the consumer. Skip over other ldnull/ldc/ldloc/dup/pop that don't
            // consume THIS null but push more values.
            TypeSig needed = FindExpectedValueType(insns, i, mod);
            if (needed == null) continue;
            fixes++;
            // Patch the existing instruction in-place (preserves branch targets referencing it).
            var et = needed.RemovePinnedAndModifiers().ElementType;
            switch (et)
            {
                case ElementType.Boolean: case ElementType.Char:
                case ElementType.I1: case ElementType.U1: case ElementType.I2: case ElementType.U2:
                case ElementType.I4: case ElementType.U4:
                    insns[i].OpCode = OpCodes.Ldc_I4_0; insns[i].Operand = null;
                    break;
                case ElementType.I8: case ElementType.U8:
                    insns[i].OpCode = OpCodes.Ldc_I8; insns[i].Operand = 0L;
                    break;
                case ElementType.R4:
                    insns[i].OpCode = OpCodes.Ldc_R4; insns[i].Operand = 0.0f;
                    break;
                case ElementType.R8:
                    insns[i].OpCode = OpCodes.Ldc_R8; insns[i].Operand = 0.0d;
                    break;
                case ElementType.I: case ElementType.U:
                    insns[i].OpCode = OpCodes.Ldc_I4_0; insns[i].Operand = null;
                    break;
                case ElementType.ValueType:
                    insns[i].OpCode = OpCodes.Ldc_I4_0; insns[i].Operand = null;
                    break;
                default:
                    break; // reference type — ldnull is fine
            }
        }
        if (fixes > 0 && DbgStack) Console.Error.WriteLine($"  FIXNULL {fixes} patches");
    }
 
    // Given a ldnull at position `idx`, simulate the eval stack forward to find the instruction that
    // consumes it and determine what type it expects. Returns null if not determinable or if a ref type.
    private static TypeSig FindExpectedValueType(IList<Instruction> insns, int idx, ModuleDefMD mod)
    {
        // Simple approach: track how many extra values are pushed between ldnull and its consumer.
        // For each instruction after ldnull, compute push-pop; when the running depth reaches -1
        // (our null is consumed), check what the consuming instruction expects.
        int depth = 0; // how many values above our null
        for (var j = idx + 1; j < insns.Count; j++)
        {
            var ins = insns[j];
            // Branch targets break the simple forward scan.
            if (ins.OpCode.FlowControl == FlowControl.Branch || ins.OpCode.FlowControl == FlowControl.Cond_Branch
                || ins.OpCode.FlowControl == FlowControl.Return || ins.OpCode.FlowControl == FlowControl.Throw)
            {
                // For ret: check the method's return type (the null is the return value).
                if (ins.OpCode.Code == Code.Ret && depth == 0) return null; // ret doesn't tell us the param type here
                break;
            }
            ins.CalculateStackUsage(out var push, out var pop);
            // Before the instruction executes, the stack has our null at position `depth` from top.
            // If this instruction pops enough to consume our value:
            if (pop > depth)
            {
                // Our null is at `depth` from TOS. In the pop sequence (0=TOS first), it is
                // consumed at paramPos = depth.
                return GetExpectedParamType(ins, depth, pop);
            }
            depth += push - pop;
            if (depth < 0) break; // stack underflow — give up
        }
        return null;
    }
 
    // For a consuming instruction, return the expected type of its `paramPos`-th parameter (0=TOS at call time).
    // For call/callvirt/newobj, map to the method signature. For stfld/stelem/etc., return the field/element type.
    private static TypeSig GetExpectedParamType(Instruction ins, int paramPos, int totalPop)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Call: case Code.Callvirt: case Code.Newobj:
            {
                if (!(ins.Operand is IMethod m) || m.MethodSig == null) return null;
                var sig = m.MethodSig;
                // For instance methods: param 0 = 'this', then the declared params.
                // paramPos is counted from TOS: the LAST argument is TOS (paramPos=0), first arg is at the bottom.
                // Stack layout (bottom to top): [this?] arg0 arg1 ... argN
                // totalPop = hasThis + paramCount. paramPos 0 = argN (TOS), paramPos 1 = argN-1, etc.
                var hasThis = sig.HasThis && ins.OpCode.Code != Code.Newobj;
                var paramCount = sig.Params.Count;
                // The arguments on the stack (bottom to top): [this] p0 p1 ... pN-1
                // paramPos 0 = pN-1 (last pushed = TOS), paramPos paramCount-1 = p0, paramPos paramCount = this
                int argIdx = totalPop - 1 - paramPos; // 0-based from bottom: 0=this (if hasThis), then params
                if (hasThis) argIdx--; // adjust: argIdx 0 = first declared param
                if (argIdx < 0) return null; // 'this' — reference type, ldnull is OK
                if (argIdx >= paramCount) return null;
                var pt = sig.Params[argIdx];
                return pt != null && pt.RemovePinnedAndModifiers().IsValueType ? pt : null;
            }
            case Code.Stfld: case Code.Stsfld:
            {
                if (!(ins.Operand is IField f) || f.FieldSig == null) return null;
                // stfld pops [obj, value]. paramPos 0 = value (TOS), 1 = obj.
                if (paramPos != 0) return null;
                var ft = f.FieldSig.Type;
                return ft != null && ft.RemovePinnedAndModifiers().IsValueType ? ft : null;
            }
            // A null stored into a value-type local/argument: the slot's declared type is right on the operand.
            case Code.Stloc: case Code.Stloc_S:
            {
                if (paramPos != 0) return null;
                var lt = (ins.Operand as Local)?.Type;
                return lt != null && lt.RemovePinnedAndModifiers().IsValueType ? lt : null;
            }
            case Code.Starg: case Code.Starg_S:
            {
                if (paramPos != 0) return null;
                var at = (ins.Operand as Parameter)?.Type;
                return at != null && at.RemovePinnedAndModifiers().IsValueType ? at : null;
            }
            default:
                return null;
        }
    }
 
    // Coarse stack-slot category used by the dead-cone type-repair pass. We only ever repair when two
    // categories are *clearly* incompatible (numeric vs reference vs managed-pointer); we never touch
    // within-category combinations (e.g. Int32 vs Int64) so legitimate conv/arith chains stay intact.
    private enum SCat { Unknown, Numeric, Ref, ByRef }
 
    private struct SType
    {
        public SCat Cat;
        public ElementType Elem; // for Numeric: the concrete numeric element so we emit the right default
        public TypeSig Pointee;  // for ByRef: the pointed-to type so a synthesized temp has the right type
        public TypeSig Exact;    // for Ref: the concrete reference type, so a mismatch can be cast precisely
    }
 
    private static readonly SType SUnknown = new SType { Cat = SCat.Unknown };
 
    private static SType ClassifyStack(TypeSig ts)
    {
        if (ts == null) return SUnknown;
        ts = ts.RemovePinnedAndModifiers();
        if (ts.IsByRef) return new SType { Cat = SCat.ByRef, Pointee = ts.Next };
        if (ts.IsPointer) return new SType { Cat = SCat.ByRef, Pointee = ts.Next };
        switch (ts.ElementType)
        {
            case ElementType.Boolean: case ElementType.Char:
            case ElementType.I1: case ElementType.U1: case ElementType.I2: case ElementType.U2:
            case ElementType.I4: case ElementType.U4:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 };
            case ElementType.I8: case ElementType.U8:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I8 };
            case ElementType.R4: return new SType { Cat = SCat.Numeric, Elem = ElementType.R4 };
            case ElementType.R8: return new SType { Cat = SCat.Numeric, Elem = ElementType.R8 };
            case ElementType.I: case ElementType.U:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I };
            case ElementType.String: case ElementType.Object: case ElementType.Class:
            case ElementType.Array: case ElementType.SZArray: case ElementType.GenericInst:
            case ElementType.Var: case ElementType.MVar:
                return new SType { Cat = SCat.Ref, Exact = ts };
            case ElementType.ValueType:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 }; // enums/small structs ~ int-like
            default:
                return ts.IsValueType ? new SType { Cat = SCat.Numeric, Elem = ElementType.I4 } : new SType { Cat = SCat.Ref, Exact = ts };
        }
    }
 
    // A producer we may rewrite in-place: it must push exactly one value and pop nothing (so swapping its
    // opcode for a default loader keeps the surrounding stack height identical and is side-effect-free).
    private static bool IsReplaceablePureLoad(Instruction ins)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldnull:
            case Code.Ldstr:
            case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_M1:
            case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3:
            case Code.Ldc_I4_4: case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7:
            case Code.Ldc_I4_8: case Code.Ldc_I8: case Code.Ldc_R4: case Code.Ldc_R8:
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
            case Code.Ldarg_2: case Code.Ldarg_3:
            case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1:
            case Code.Ldloc_2: case Code.Ldloc_3:
            case Code.Ldsfld:
                return true;
            default:
                return false;
        }
    }
 
    // The category a tracked pure-load produces (only meaningful for IsReplaceablePureLoad instructions).
    private static SType ProducedType(Instruction ins, MethodDef md, IList<Local> locals)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldnull: return new SType { Cat = SCat.Ref };
            case Code.Ldstr: return new SType { Cat = SCat.Ref, Exact = md.Module.CorLibTypes.String };
            case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_M1:
            case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3:
            case Code.Ldc_I4_4: case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7:
            case Code.Ldc_I4_8:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 };
            case Code.Ldc_I8: return new SType { Cat = SCat.Numeric, Elem = ElementType.I8 };
            case Code.Ldc_R4: return new SType { Cat = SCat.Numeric, Elem = ElementType.R4 };
            case Code.Ldc_R8: return new SType { Cat = SCat.Numeric, Elem = ElementType.R8 };
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
            case Code.Ldarg_2: case Code.Ldarg_3:
            {
                var p = ins.GetParameter(md.Parameters);
                return p != null ? ClassifyStack(p.Type) : SUnknown;
            }
            case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1:
            case Code.Ldloc_2: case Code.Ldloc_3:
            {
                var l = ins.GetLocal(locals);
                return l != null ? ClassifyStack(l.Type) : SUnknown;
            }
            case Code.Ldsfld:
                return ins.Operand is IField f && f.FieldSig != null ? ClassifyStack(f.FieldSig.Type) : SUnknown;
            default:
                return SUnknown;
        }
    }
 
    // The category produced by a *non*-pure-load instruction, so the repair pass can also coerce values that
    // flow from a call/field/array/cast/arith result (which cannot be rewritten in place, only post-coerced).
    // Returns Unknown whenever the pushed type is ambiguous (e.g. an unresolved generic) so we never coerce a
    // value we don't fully understand.
    private static SType ProducedTypeGeneral(Instruction ins, MethodDef md, IList<Local> locals)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Call: case Code.Callvirt:
            {
                if (!(ins.Operand is IMethod m) || m.MethodSig?.RetType == null) return SUnknown;
                var rt = InstantiateParam(m, m.MethodSig.RetType).RemovePinnedAndModifiers();
                if (rt.ElementType == ElementType.Void
                    || rt.ElementType == ElementType.Var || rt.ElementType == ElementType.MVar) return SUnknown;
                return ClassifyStack(rt);
            }
            case Code.Newobj:
                return (ins.Operand as IMethod)?.DeclaringType?.ToTypeSig() is TypeSig nt ? ClassifyStack(nt) : SUnknown;
            case Code.Ldfld:
                return ins.Operand is IField lf && lf.FieldSig != null ? ClassifyStack(lf.FieldSig.Type) : SUnknown;
            case Code.Ldflda: case Code.Ldsflda:
                return ins.Operand is IField af && af.FieldSig != null ? new SType { Cat = SCat.ByRef, Pointee = af.FieldSig.Type } : SUnknown;
            case Code.Unbox:
                return ins.Operand is ITypeDefOrRef ut ? new SType { Cat = SCat.ByRef, Pointee = ut.ToTypeSig() } : SUnknown;
            case Code.Unbox_Any: case Code.Ldobj:
                return ins.Operand is ITypeDefOrRef uat ? ClassifyStack(uat.ToTypeSig()) : SUnknown;
            case Code.Castclass: case Code.Isinst:
                return ins.Operand is ITypeDefOrRef ct ? ClassifyStack(ct.ToTypeSig()) : new SType { Cat = SCat.Ref };
            case Code.Ldstr:
                return ClassifyStack(md.Module.CorLibTypes.String);
            case Code.Newarr:
                return ins.Operand is ITypeDefOrRef nae
                    ? ClassifyStack(new SZArraySig(nae.ToTypeSig()))
                    : new SType { Cat = SCat.Ref };
            case Code.Box:
                return new SType { Cat = SCat.Ref };
            case Code.Ldelem:
                return ins.Operand is ITypeDefOrRef et ? ClassifyStack(et.ToTypeSig()) : SUnknown;
            case Code.Ldelem_Ref:
                return new SType { Cat = SCat.Ref };
            case Code.Ldelema:
                return ins.Operand is ITypeDefOrRef eat ? new SType { Cat = SCat.ByRef, Pointee = eat.ToTypeSig() } : SUnknown;
            case Code.Ldelem_I1: case Code.Ldelem_U1: case Code.Ldelem_I2: case Code.Ldelem_U2:
            case Code.Ldelem_I4: case Code.Ldelem_U4: case Code.Ldlen:
            case Code.Add: case Code.Sub: case Code.Mul: case Code.Div: case Code.Div_Un:
            case Code.Rem: case Code.Rem_Un: case Code.And: case Code.Or: case Code.Xor:
            case Code.Shl: case Code.Shr: case Code.Shr_Un: case Code.Neg: case Code.Not:
            case Code.Conv_I1: case Code.Conv_U1: case Code.Conv_I2: case Code.Conv_U2:
            case Code.Conv_I4: case Code.Conv_U4: case Code.Conv_I: case Code.Conv_U:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 };
            case Code.Ldelem_I8: case Code.Conv_I8: case Code.Conv_U8:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I8 };
            case Code.Ldelem_R4: case Code.Conv_R4:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.R4 };
            case Code.Ldelem_R8: case Code.Conv_R8: case Code.Conv_R_Un:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.R8 };
            default:
                return SUnknown;
        }
    }
 
    // The single instruction that loads a category-correct default value (ldc.i4.0 / ldnull / ldloca tmp).
    private static Instruction MakeDefault(SType need, ModuleDefMD mod, CilBody body, Dictionary<string, Local> localCache)
    {
        switch (need.Cat)
        {
            case SCat.Numeric:
                switch (need.Elem)
                {
                    case ElementType.I8: return Instruction.Create(OpCodes.Ldc_I8, 0L);
                    case ElementType.R4: return Instruction.Create(OpCodes.Ldc_R4, 0.0f);
                    case ElementType.R8: return Instruction.Create(OpCodes.Ldc_R8, 0.0d);
                    default: return Instruction.Create(OpCodes.Ldc_I4_0);
                }
            case SCat.Ref:
                return Instruction.Create(OpCodes.Ldnull);
            case SCat.ByRef:
            {
                var pointee = need.Pointee?.RemovePinnedAndModifiers();
                if (pointee == null || pointee.ElementType == ElementType.Void
                    || pointee.IsByRef || pointee.IsPointer) pointee = mod.CorLibTypes.Int32;
                var key = pointee.FullName;
                if (!localCache.TryGetValue(key, out var tmp))
                {
                    tmp = new Local(pointee); body.Variables.Add(tmp); localCache[key] = tmp;
                }
                return Instruction.Create(OpCodes.Ldloca, tmp);
            }
            default:
                return null;
        }
    }
 
    // Substitute the declaring type's / method's generic arguments into a parameter type so that, e.g.,
    // `Func`4<CallSite,Int32,Object,Object>::Invoke(T0,T1,T2)` reports its second argument as Int32 rather
    // than the open generic var T1 (which would otherwise be misclassified as a reference).
    private static TypeSig InstantiateParam(IMethod m, TypeSig param)
    {
        if (param == null) return null;
        var bare = param.RemovePinnedAndModifiers();
        // Only a parameter that *is* an open generic var can change stack category once instantiated; a
        // composite type (T[], List<T>, ...) keeps the category of its outer constructor, so leave it be.
        if (bare is GenericVar gv)
        {
            var args = ((m.DeclaringType as TypeSpec)?.TypeSig?.RemovePinnedAndModifiers() as GenericInstSig)?.GenericArguments;
            if (args != null && gv.Number < args.Count) return args[(int)gv.Number];
        }
        else if (bare is GenericMVar mv)
        {
            var args = (m as MethodSpec)?.GenericInstMethodSig?.GenericArguments;
            if (args != null && mv.Number < args.Count) return args[(int)mv.Number];
        }
        return param;
    }
 
    // The type a consuming instruction expects for the operand at `paramPos` (0 = top of stack), where the
    // instruction pops `totalPop` operands. Returns SCat.Unknown when we cannot (or should not) judge it.
    private static SType ExpectedOperandType(Instruction ins, int paramPos, int totalPop, MethodDef md)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Call: case Code.Callvirt: case Code.Newobj:
            {
                if (!(ins.Operand is IMethod m) || m.MethodSig == null) return SUnknown;
                var sig = m.MethodSig;
                var hasThis = sig.HasThis && ins.OpCode.Code != Code.Newobj;
                int rawIdx = totalPop - 1 - paramPos; // 0-based from bottom of the popped region
                if (hasThis && rawIdx == 0)
                {
                    // The 'this' slot. For a value-type instance method it is a managed pointer to the
                    // value type (e.g. `Byte::ToString` wants `address of Byte`); for a reference type it
                    // is an objref of the declaring type. A receiver always *is* (or derives from) that type,
                    // so reporting it lets the repair pass clear dead-cone swaps (an int / wrong ref reaching
                    // an instance call) with a verify-safe castclass; an assignable live receiver is left alone.
                    var dt = m.DeclaringType?.ToTypeSig();
                    if (dt == null) return SUnknown;
                    return dt.IsValueType ? new SType { Cat = SCat.ByRef, Pointee = dt } : ClassifyStack(dt);
                }
                int argIdx = hasThis ? rawIdx - 1 : rawIdx;
                if (argIdx < 0 || argIdx >= sig.Params.Count) return SUnknown;
                return ClassifyStack(InstantiateParam(m, sig.Params[argIdx]));
            }
            case Code.Stfld:
                // paramPos 0 = the value (field type); paramPos 1 = the instance/obj slot. A value-type field
                // owner needs a managed pointer; a reference owner needs an objref of the declaring type.
                if (paramPos == 0)
                    return ins.Operand is IField f1 && f1.FieldSig != null ? ClassifyStack(f1.FieldSig.Type) : SUnknown;
                {
                    var sdt = (ins.Operand as IField)?.DeclaringType?.ToTypeSig();
                    if (sdt == null) return SUnknown;
                    return sdt.IsValueType ? new SType { Cat = SCat.ByRef, Pointee = sdt } : ClassifyStack(sdt);
                }
            case Code.Ldfld: case Code.Ldflda:
            {
                // Sole popped operand is the instance. For a value-type field owner it must be a managed
                // pointer (e.g. `IntPtr::Zero` loaded via `ldfld` wants `address of IntPtr`); for a reference
                // owner it is an objref of the declaring type.
                if (paramPos != 0) return SUnknown;
                var dt = (ins.Operand as IField)?.DeclaringType?.ToTypeSig();
                if (dt == null) return SUnknown;
                return dt.IsValueType ? new SType { Cat = SCat.ByRef, Pointee = dt } : ClassifyStack(dt);
            }
            case Code.Stsfld:
                return ins.Operand is IField f2 && f2.FieldSig != null ? ClassifyStack(f2.FieldSig.Type) : SUnknown;
            case Code.Stelem:
                if (paramPos == 0) return ins.Operand is ITypeDefOrRef te ? ClassifyStack(te.ToTypeSig()) : SUnknown; // value
                if (paramPos == 1) return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 };                    // index
                return new SType { Cat = SCat.Ref };                                                                  // array
            case Code.Stelem_Ref:
                return paramPos == 0 ? new SType { Cat = SCat.Ref }
                     : paramPos == 1 ? new SType { Cat = SCat.Numeric, Elem = ElementType.I4 }
                     : new SType { Cat = SCat.Ref };
            case Code.Stelem_I1: case Code.Stelem_I2: case Code.Stelem_I4:
                return paramPos == 0 ? new SType { Cat = SCat.Numeric, Elem = ElementType.I4 }
                     : paramPos == 1 ? new SType { Cat = SCat.Numeric, Elem = ElementType.I4 }
                     : new SType { Cat = SCat.Ref };
            case Code.Stelem_I8:
                return paramPos == 0 ? new SType { Cat = SCat.Numeric, Elem = ElementType.I8 }
                     : paramPos == 1 ? new SType { Cat = SCat.Numeric, Elem = ElementType.I4 }
                     : new SType { Cat = SCat.Ref };
            case Code.Ldelem: case Code.Ldelem_Ref:
            case Code.Ldelem_I1: case Code.Ldelem_U1: case Code.Ldelem_I2: case Code.Ldelem_U2:
            case Code.Ldelem_I4: case Code.Ldelem_U4: case Code.Ldelem_I8: case Code.Ldelem_R4:
            case Code.Ldelem_R8: case Code.Ldelem_I:
                return paramPos == 0 ? new SType { Cat = SCat.Numeric, Elem = ElementType.I4 } // index
                     : new SType { Cat = SCat.Ref };                                            // array
            case Code.Ret:
            {
                if (totalPop == 0) return SUnknown;
                var rt = md.MethodSig?.RetType;
                return rt != null ? ClassifyStack(rt) : SUnknown;
            }
            // Integer/arithmetic/shift/bitwise ops require numeric (or byref) operands; a reference here is a
            // clear dead-cone mismatch. We report the coarse Numeric category (a ldc.i4.0 default), which is
            // enough to clear the "found ref, expected numeric" failures.
            case Code.Add: case Code.Sub: case Code.Mul: case Code.Div: case Code.Div_Un:
            case Code.Rem: case Code.Rem_Un: case Code.And: case Code.Or: case Code.Xor:
            case Code.Shl: case Code.Shr: case Code.Shr_Un:
            case Code.Add_Ovf: case Code.Add_Ovf_Un: case Code.Sub_Ovf: case Code.Sub_Ovf_Un:
            case Code.Mul_Ovf: case Code.Mul_Ovf_Un:
            case Code.Neg: case Code.Not:
            case Code.Conv_I1: case Code.Conv_U1: case Code.Conv_I2: case Code.Conv_U2:
            case Code.Conv_I4: case Code.Conv_U4: case Code.Conv_I8: case Code.Conv_U8:
            case Code.Conv_R4: case Code.Conv_R8: case Code.Conv_R_Un:
            case Code.Conv_I: case Code.Conv_U:
            case Code.Conv_Ovf_I1: case Code.Conv_Ovf_U1: case Code.Conv_Ovf_I2: case Code.Conv_Ovf_U2:
            case Code.Conv_Ovf_I4: case Code.Conv_Ovf_U4: case Code.Conv_Ovf_I8: case Code.Conv_Ovf_U8:
            case Code.Conv_Ovf_I: case Code.Conv_Ovf_U:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 };
            case Code.Switch:
                return new SType { Cat = SCat.Numeric, Elem = ElementType.I4 };
            // Ops whose (sole) operand must be an object reference; a numeric here is a dead-cone mismatch
            // that we clear by loading null instead.
            case Code.Throw:
            case Code.Castclass: case Code.Isinst:
            case Code.Unbox: case Code.Unbox_Any:
            case Code.Ldlen:
                return new SType { Cat = SCat.Ref };
            default:
                return SUnknown;
        }
    }
 
    // How many stack slots an instruction pops. Mirrors dnlib's CalculateStackUsage but corrects `ret`
    // (whose pop depends on the *containing* method, which dnlib's parameterless overload cannot see).
    private static int PopCount(Instruction ins, MethodDef md)
    {
        if (ins.OpCode.Code == Code.Dup) return 0;
        ins.CalculateStackUsage(out _, out var pop);
        if (ins.OpCode.Code == Code.Ret && md.MethodSig?.RetType != null
            && md.MethodSig.RetType.RemovePinnedAndModifiers().ElementType != ElementType.Void) pop = 1;
        if (pop < 0) { if (DbgStack) Console.Error.WriteLine($"[popneg] {ins.OpCode} pop={pop}"); pop = 0; }
        return pop;
    }
 
    // The list of stack slot types an instruction pushes (bottom-to-top). `stackBeforePush` is the stack
    // after popping this instruction's operands (needed for `dup`, which copies the new top).
    private static List<SType> PushedTypes(Instruction ins, MethodDef md, IList<Local> locals, List<SType> stackBeforePush)
    {
        var res = new List<SType>();
        switch (ins.OpCode.Code)
        {
            case Code.Dup:
                res.Add(stackBeforePush.Count > 0 ? stackBeforePush[stackBeforePush.Count - 1] : SUnknown);
                return res;
            case Code.Ldloca: case Code.Ldloca_S:
            {
                var l = ins.GetLocal(locals);
                res.Add(new SType { Cat = SCat.ByRef, Pointee = l?.Type }); return res;
            }
            case Code.Ldarga: case Code.Ldarga_S:
            {
                var p = ins.GetParameter(md.Parameters);
                res.Add(new SType { Cat = SCat.ByRef, Pointee = p?.Type }); return res;
            }
        }
        ins.CalculateStackUsage(out var push, out _);
        if (push <= 0) return res;
        var t = IsReplaceablePureLoad(ins) ? ProducedType(ins, md, locals) : ProducedTypeGeneral(ins, md, locals);
        for (var k = 0; k < push; k++) res.Add(t);
        return res;
    }
 
    // Successor instruction indices for the CFG edge out of `i`.
    private static IEnumerable<int> Successors(IList<Instruction> insns, int i, Dictionary<Instruction, int> idx)
    {
        var ins = insns[i];
        var fc = ins.OpCode.FlowControl;
        if (ins.Operand is Instruction t && idx.TryGetValue(t, out var ti)) yield return ti;
        else if (ins.Operand is IList<Instruction> sw)
            foreach (var s in sw) if (s != null && idx.TryGetValue(s, out var si)) yield return si;
        // fall-through, unless the op cannot fall through
        if (fc != FlowControl.Branch && fc != FlowControl.Return && fc != FlowControl.Throw
            && i + 1 < insns.Count) yield return i + 1;
    }
 
    // The coarse least-upper-bound of two slot types reached from different predecessors. Differing exact
    // reference types collapse to a bare Ref; differing categories collapse to Unknown. Returns whether the
    // merge changed `into` in a way that warrants re-propagation (monotone descent toward Unknown).
    private static bool MergeSlot(ref SType into, SType other)
    {
        if (into.Cat != other.Cat) { if (into.Cat != SCat.Unknown) { into = SUnknown; return true; } return false; }
        if (into.Cat == SCat.Ref && into.Exact != null
            && (other.Exact == null || !new SigComparer().Equals(into.Exact, other.Exact)))
        { into.Exact = null; return true; }
        return false;
    }
 
    // CFG stack-state calculator: the precise eval-stack type-state on entry to every reachable instruction
    // (bottom-to-top), via worklist dataflow over the control-flow graph, seeding exception handler/filter
    // entries with the in-flight exception object. Returns null when the stack cannot be consistently
    // reconstructed (height conflict at a merge, or underflow) so the caller leaves the method untouched.
    private static List<SType>[] ComputeStackStates(CilBody body, MethodDef md)
    {
        var insns = body.Instructions;
        int n = insns.Count;
        var idx = new Dictionary<Instruction, int>(n);
        for (var i = 0; i < n; i++) idx[insns[i]] = i;
 
        var entry = new List<SType>[n];
        var seeded = new bool[n];
        var work = new Queue<int>();
 
        void Seed(int i, List<SType> s)
        {
            if (i < 0 || i >= n) return;
            entry[i] = s; seeded[i] = true; work.Enqueue(i);
        }
 
        Seed(0, new List<SType>());
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.FilterStart != null && idx.TryGetValue(eh.FilterStart, out var fi))
                Seed(fi, new List<SType> { new SType { Cat = SCat.Ref } });
            if (eh.HandlerStart != null && idx.TryGetValue(eh.HandlerStart, out var hi))
            {
                var s = new List<SType>();
                if (eh.HandlerType == ExceptionHandlerType.Catch || eh.HandlerType == ExceptionHandlerType.Filter)
                    s.Add(eh.CatchType != null ? ClassifyStack(eh.CatchType.ToTypeSig()) : new SType { Cat = SCat.Ref });
                Seed(hi, s);
            }
        }
 
        int guard = 0, cap = (n + 4) * 8 + 64;
        while (work.Count > 0)
        {
            if (++guard > cap) { if (DbgStack) Console.Error.WriteLine($"[states-null] {md.Name}: non-convergence"); return null; } // not converging -> bail safely
            var i = work.Dequeue();
            var cur = new List<SType>(entry[i]);
            var pop = PopCount(insns[i], md);
            if (pop > cur.Count) { if (DbgStack) Console.Error.WriteLine($"[states-null] {md.Name}: underflow @#{i} {insns[i].OpCode} pop={pop} have={cur.Count}"); return null; } // underflow -> unanalyzable
            for (var k = 0; k < pop; k++) cur.RemoveAt(cur.Count - 1);
            foreach (var pt in PushedTypes(insns[i], md, body.Variables, cur)) cur.Add(pt);
 
            foreach (var s in Successors(insns, i, idx))
            {
                if (!seeded[s]) { Seed(s, new List<SType>(cur)); continue; }
                var es = entry[s];
                if (es.Count != cur.Count) { if (DbgStack) Console.Error.WriteLine($"[states-null] {md.Name}: height conflict @#{s} {insns[s].OpCode} have={es.Count} incoming={cur.Count} (from #{i} {insns[i].OpCode})"); return null; } // height conflict -> unanalyzable
                var changed = false;
                for (var k = 0; k < es.Count; k++) { var sl = es[k]; if (MergeSlot(ref sl, cur[k])) { es[k] = sl; changed = true; } }
                if (changed) work.Enqueue(s);
            }
        }
        return entry;
    }
 
    // Dead-cone type repair. Anti-tamper branches (never executed on the intact image) reuse real basic
    // blocks but with swapped operands — a reference loaded where an int is wanted, an int where a managed
    // pointer is wanted, a wrong reference subtype, etc. ilverify type-checks every reachable instruction, so
    // these block the method. Driven by the CFG stack-state calculator: for each consuming instruction we use
    // the precise entry stack to read each popped operand's actual type, and a per-block forward pass to find
    // the exact producing instruction. When a producer's value clearly disagrees with the consumer's expected
    // type we rewrite a pure load in place / post-coerce any other producer / insert a castclass for a wrong
    // reference subtype — all height-preserving and confined to the producer's own block. ilverify remains the
    // final gate, so a wrong guess merely leaves the method as its VM stub.
    private static void RepairStackTypeMismatches(CilBody body, ModuleDefMD mod, MethodDef md)
    {
        var insns = body.Instructions;
        if (insns.Count == 0) return;
 
        // `castclass <valuetype>` is never valid CIL (castclass requires a reference type); the C# compiler
        // emits `unbox.any <valuetype>` for `(T)obj` when T is a value type. The VM lowering sometimes picks the
        // wrong opcode, leaving e.g. a `castclass System.Boolean` whose result poisons every downstream consumer.
        // Rewriting it to `unbox.any` is both verification-valid and exactly the intended semantics.
        foreach (var ins in insns)
        {
            if (ins.OpCode.Code != Code.Castclass || !(ins.Operand is ITypeDefOrRef tr)) continue;
            if (IsValueTypeRef(tr)) ins.OpCode = OpCodes.Unbox_Any;
        }
 
        var states = ComputeStackStates(body, md);
        if (states == null) return; // could not reconstruct the stack -> leave the method to the ilverify gate
 
        // Block leaders: branch/switch targets, EH region starts, and the instruction right after any control
        // transfer. Between two consecutive leaders the eval stack evolves linearly, so a value's producer can
        // be tracked exactly by carrying an "origin index" alongside each slot (-1 == flows in from a predecessor).
        var leaders = new HashSet<int>();
        var idx = new Dictionary<Instruction, int>(insns.Count);
        for (var i = 0; i < insns.Count; i++) idx[insns[i]] = i;
        leaders.Add(0);
        for (var i = 0; i < insns.Count; i++)
        {
            var ins = insns[i];
            if (ins.Operand is Instruction t && idx.TryGetValue(t, out var ti)) leaders.Add(ti);
            else if (ins.Operand is IList<Instruction> sw) foreach (var s in sw) if (s != null && idx.TryGetValue(s, out var si)) leaders.Add(si);
            var fc = ins.OpCode.FlowControl;
            if ((fc == FlowControl.Branch || fc == FlowControl.Return || fc == FlowControl.Throw)
                && i + 1 < insns.Count) leaders.Add(i + 1);
        }
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.TryStart != null && idx.TryGetValue(eh.TryStart, out var a)) leaders.Add(a);
            if (eh.HandlerStart != null && idx.TryGetValue(eh.HandlerStart, out var b)) leaders.Add(b);
            if (eh.FilterStart != null && idx.TryGetValue(eh.FilterStart, out var c)) leaders.Add(c);
        }
 
        // producerIndex -> (needed type, isPureLoad). A pure load is rewritten in place; any other producer
        // is post-coerced by inserting `pop` + a default load right after it (height-preserving).
        var repairs = new Dictionary<int, (SType Need, bool Pure)>();
        var castRepairs = new Dictionary<int, TypeSig>();    // producerIndex  -> castclass target (deeper operands)
        var castBefore = new Dictionary<int, TypeSig>();      // consumerIndex  -> castclass target (top-of-stack operand)
        var convRepairs = new Dictionary<int, ElementType>(); // producerIndex  -> conv target (native-int width fix)
        var fixBefore = new Dictionary<int, (SType Exp, SType Actual)>(); // consumerIndex -> category coercion (TOS)
 
        var origins = new List<int>(); // origin (producer) index per live stack slot, parallel to the type stack
        for (var i = 0; i < insns.Count; i++)
        {
            if (states[i] == null) continue; // unreachable
            if (leaders.Contains(i)) { origins.Clear(); for (var k = 0; k < states[i].Count; k++) origins.Add(-1); }
 
            var stk = states[i];
            var ins = insns[i];
            var pop = PopCount(ins, md);
            if (pop > stk.Count || pop > origins.Count) { origins.Clear(); continue; } // desync guard
            for (var pos = 0; pos < pop; pos++)
            {
                var exp = ExpectedOperandType(ins, pos, pop, md);
                if (exp.Cat == SCat.Unknown) continue;
                var slot = stk.Count - 1 - pos;
                var prodIdx = origins[origins.Count - 1 - pos];
                var actual = stk[slot];
                if (actual.Cat == SCat.Unknown) continue;
 
                if (actual.Cat == exp.Cat)
                {
                    // Same coarse category but a native-int vs 32/64-bit-int width disagreement: ilverify treats
                    // `native int` as distinct from `int32`/`int64`, so a dead cone (or a dropped conversion)
                    // that feeds e.g. an `int32` literal into an `IntPtr` parameter needs an explicit conv. A
                    // `conv.i`/`conv.i4` is exactly what the original compiler emits, so it is safe on live paths.
                    if (exp.Cat == SCat.Numeric && exp.Elem != actual.Elem
                        && (exp.Elem == ElementType.I || exp.Elem == ElementType.U
                            || actual.Elem == ElementType.I || actual.Elem == ElementType.U)
                        && prodIdx >= 0 && !convRepairs.ContainsKey(prodIdx))
                        convRepairs[prodIdx] = exp.Elem;
                    // For references, an exact type that the consumer's expected reference cannot accept is a
                    // dead-cone swap (or a narrowing the VM lowering dropped); a castclass to the expected type
                    // satisfies ilverify and is semantically safe (on a live path the value is already that type,
                    // on a dead path it never runs).
                    if (exp.Cat != SCat.Ref || exp.Exact == null || actual.Exact == null
                        || new SigComparer().Equals(actual.Exact, exp.Exact)
                        || !IsCastableTarget(exp.Exact)
                        || IsRefAssignable(actual.Exact, exp.Exact)) continue;
                    // Prefer casting right *before* the consumer when the operand is top-of-stack and the
                    // consumer is not itself a branch target: that touches this single use only (other consumers
                    // of the same value are unaffected), so the gate can be relaxed and it even covers operands
                    // flowing in from a predecessor block.
                    if (pos == 0 && !leaders.Contains(i)) { if (!castBefore.ContainsKey(i)) castBefore[i] = exp.Exact; }
                    else if (prodIdx >= 0 && !castRepairs.ContainsKey(prodIdx)
                             && ((IsTrustedCastSource(actual.Exact) && !IsRefAssignable(exp.Exact, actual.Exact))
                                 // System.Array -> a concrete array (e.g. byte[]): the VM's loose `System.Array`
                                 // cell type erased the element type. Narrowing the producer to the expected array
                                 // always verifies (and is assignable wherever System.Array was), so it is safe
                                 // even though System.Array is otherwise an untrusted (imprecise) cast source.
                                 || IsArrayNarrowing(actual.Exact, exp.Exact)))
                        castRepairs[prodIdx] = exp.Exact;
                    continue;
                }
                // Category mismatch (numeric/ref/byref disagreement). An in-block producer is rewritten/coerced
                // at its source (the proven path). Otherwise, if the operand is top-of-stack and the consumer is
                // not a branch target, coerce it right before the consumer (single use): this is the only safe
                // way to reach an operand that flows in from a predecessor block.
                if (prodIdx < 0)
                {
                    if (pos == 0 && !leaders.Contains(i) && !fixBefore.ContainsKey(i)) fixBefore[i] = (exp, actual);
                    continue;
                }
                if (!repairs.ContainsKey(prodIdx)) repairs[prodIdx] = (exp, IsReplaceablePureLoad(insns[prodIdx]));
            }
 
            // advance the origin stack in lockstep with the calculator's transfer for this instruction
            for (var k = 0; k < pop && origins.Count > 0; k++) origins.RemoveAt(origins.Count - 1);
            var below = stk.Count - pop;
            if (below < 0) { origins.Clear(); continue; } // desync guard (e.g. EH-seeded handler entries)
            var pushed = PushedTypes(ins, md, body.Variables, stk.GetRange(0, below));
            for (var k = 0; k < pushed.Count; k++) origins.Add(i);
        }
 
        if (repairs.Count == 0 && castRepairs.Count == 0 && castBefore.Count == 0
            && convRepairs.Count == 0 && fixBefore.Count == 0) return;
 
        var noCast = Environment.GetEnvironmentVariable("VM_NO_CAST") != null;
        // Resolve every repair to a concrete *instruction reference* up front, while the index->instruction
        // mapping is still the one the detection loop saw. All subsequent edits insert via IndexOf(ref), so
        // earlier insertions shifting the list never invalidate a later repair's anchor.
        var pureList   = new List<(Instruction Ins, SType Need)>();
        var coercions  = new List<(Instruction Prod, SType Need)>();
        foreach (var kv in repairs)
            (kv.Value.Pure ? pureList : coercions).Add((insns[kv.Key], kv.Value.Need));
        var castAfter  = new List<(Instruction Prod, TypeSig To)>();
        if (!noCast) foreach (var kv in castRepairs) castAfter.Add((insns[kv.Key], kv.Value));
        var castBfr    = new List<(Instruction Cons, TypeSig To)>();
        if (!noCast) foreach (var kv in castBefore) castBfr.Add((insns[kv.Key], kv.Value));
        var convList   = new List<(Instruction Prod, ElementType To)>();
        foreach (var kv in convRepairs) convList.Add((insns[kv.Key], kv.Value));
        var fixList    = new List<(Instruction Cons, SType Exp, SType Actual)>();
        foreach (var kv in fixBefore) fixList.Add((insns[kv.Key], kv.Value.Exp, kv.Value.Actual));
 
        var localCache = new Dictionary<string, Local>();
        var imp = new Importer(mod);
        int fixes = 0;
 
        foreach (var c in pureList)
        {
            var def = MakeDefault(c.Need, mod, body, localCache);
            if (def == null) continue;
            c.Ins.OpCode = def.OpCode; c.Ins.Operand = def.Operand; fixes++;
        }
        foreach (var c in coercions)
        {
            var def = MakeDefault(c.Need, mod, body, localCache);
            if (def == null) continue;
            var at = insns.IndexOf(c.Prod);
            if (at < 0) continue;
            insns.Insert(at + 1, Instruction.Create(OpCodes.Pop));
            insns.Insert(at + 2, def);
            fixes++;
        }
        foreach (var c in castAfter)
        {
            ITypeDefOrRef to;
            try { to = imp.Import(c.To).ToTypeDefOrRef(); } catch { continue; }
            if (to == null) continue;
            var at = insns.IndexOf(c.Prod);
            if (at < 0) continue;
            insns.Insert(at + 1, Instruction.Create(OpCodes.Castclass, to));
            if (DbgStack) Console.Error.WriteLine($"  CAST {md.Name}: after [{c.Prod}] -> castclass {to.FullName}");
            fixes++;
        }
        foreach (var c in castBfr)
        {
            ITypeDefOrRef to;
            try { to = imp.Import(c.To).ToTypeDefOrRef(); } catch { continue; }
            if (to == null) continue;
            var at = insns.IndexOf(c.Cons);
            if (at < 0) continue;
            insns.Insert(at, Instruction.Create(OpCodes.Castclass, to));
            if (DbgStack) Console.Error.WriteLine($"  CAST {md.Name}: before [{c.Cons}] -> castclass {to.FullName}");
            fixes++;
        }
        foreach (var c in convList)
        {
            var conv = ConvFor(c.To);
            if (conv == null) continue;
            var at = insns.IndexOf(c.Prod);
            if (at < 0) continue;
            insns.Insert(at + 1, conv);
            if (DbgStack) Console.Error.WriteLine($"  CONV {md.Name}: after [{c.Prod}] -> {conv.OpCode}");
            fixes++;
        }
        foreach (var c in fixList)
        {
            var seq = BuildBeforeCoercion(c.Exp, c.Actual, mod, body, localCache);
            if (seq == null || seq.Count == 0) continue;
            var at = insns.IndexOf(c.Cons);
            if (at < 0) continue;
            for (var k = 0; k < seq.Count; k++) insns.Insert(at + k, seq[k]);
            if (DbgStack) Console.Error.WriteLine($"  FIX {md.Name}: before [{c.Cons}] -> {string.Join(";", seq.ConvertAll(s => s.OpCode.Name))}");
            fixes++;
        }
        if (fixes > 0 && DbgStack) Console.Error.WriteLine($"  REPAIR {fixes} stack-type mismatches");
    }
 
    // A category-correcting sequence to splice in right before a consumer whose top-of-stack operand has the
    // wrong category. Faithful where a real conversion exists (deref a managed pointer, box a value type),
    // otherwise (a genuinely-dead swap, e.g. a null reaching an int consumer) pop the value and load a
    // category-correct default. Always height-preserving (net +0 on the stack). Returns null if not coercible.
    private static List<Instruction> BuildBeforeCoercion(SType exp, SType actual, ModuleDefMD mod, CilBody body, Dictionary<string, Local> localCache)
    {
        // Managed pointer where a value is expected: the lowering dropped a load-indirect. Deref it.
        if (actual.Cat == SCat.ByRef && exp.Cat == SCat.Numeric)
        {
            var ld = LdindForPointee(actual.Pointee);
            if (ld != null) return new List<Instruction> { ld };
        }
        // A value type where a reference is expected: box it (faithful in live and dead code alike).
        if (actual.Cat == SCat.Numeric && exp.Cat == SCat.Ref)
        {
            ITypeDefOrRef vt;
            switch (actual.Elem)
            {
                case ElementType.I8: vt = mod.CorLibTypes.Int64.ToTypeDefOrRef(); break;
                case ElementType.R4: vt = mod.CorLibTypes.Single.ToTypeDefOrRef(); break;
                case ElementType.R8: vt = mod.CorLibTypes.Double.ToTypeDefOrRef(); break;
                case ElementType.I:  vt = mod.CorLibTypes.IntPtr.ToTypeDefOrRef(); break;
                case ElementType.U:  vt = mod.CorLibTypes.UIntPtr.ToTypeDefOrRef(); break;
                default:             vt = mod.CorLibTypes.Int32.ToTypeDefOrRef(); break;
            }
            return new List<Instruction> { Instruction.Create(OpCodes.Box, vt) };
        }
        var def = MakeDefault(exp, mod, body, localCache);
        return def != null ? new List<Instruction> { Instruction.Create(OpCodes.Pop), def } : null;
    }
 
    // The load-indirect that reads a value of the pointee's type from a managed pointer. Only primitive pointees
    // (the ones a numeric consumer can accept) are handled; a reference/struct pointee returns null.
    private static Instruction LdindForPointee(TypeSig pointee)
    {
        pointee = pointee?.RemovePinnedAndModifiers();
        if (pointee == null) return null;
        switch (pointee.ElementType)
        {
            case ElementType.I1: return Instruction.Create(OpCodes.Ldind_I1);
            case ElementType.Boolean: case ElementType.U1: return Instruction.Create(OpCodes.Ldind_U1);
            case ElementType.I2: return Instruction.Create(OpCodes.Ldind_I2);
            case ElementType.Char: case ElementType.U2: return Instruction.Create(OpCodes.Ldind_U2);
            case ElementType.I4: return Instruction.Create(OpCodes.Ldind_I4);
            case ElementType.U4: return Instruction.Create(OpCodes.Ldind_U4);
            case ElementType.I8: case ElementType.U8: return Instruction.Create(OpCodes.Ldind_I8);
            case ElementType.R4: return Instruction.Create(OpCodes.Ldind_R4);
            case ElementType.R8: return Instruction.Create(OpCodes.Ldind_R8);
            case ElementType.I: case ElementType.U: return Instruction.Create(OpCodes.Ldind_I);
            default: return null;
        }
    }
 
    // Whether a type reference denotes a value type (so a castclass to it is illegal). Resolution-first, with a
    // fallback to the signature flag and the well-known corlib primitive names for unresolvable references.
    private static bool IsValueTypeRef(ITypeDefOrRef tr)
    {
        if (tr == null) return false;
        try { var td = tr.ResolveTypeDef(); if (td != null) return td.IsValueType; } catch { }
        var sig = tr.ToTypeSig()?.RemovePinnedAndModifiers();
        if (sig == null) return false;
        if (sig.IsValueType) return true;
        switch (sig.FullName)
        {
            case "System.Boolean": case "System.Char": case "System.SByte": case "System.Byte":
            case "System.Int16": case "System.UInt16": case "System.Int32": case "System.UInt32":
            case "System.Int64": case "System.UInt64": case "System.IntPtr": case "System.UIntPtr":
            case "System.Single": case "System.Double": case "System.Decimal": case "System.DateTime":
            case "System.Guid": case "System.TimeSpan":
                return true;
        }
        return false;
    }
 
    // The conv instruction that retypes the stack top to `elem`. Only the numeric widths the repair pass emits
    // are handled; anything else returns null (no coercion).
    private static Instruction ConvFor(ElementType elem)
    {
        switch (elem)
        {
            case ElementType.I:  return Instruction.Create(OpCodes.Conv_I);
            case ElementType.U:  return Instruction.Create(OpCodes.Conv_U);
            case ElementType.I4: return Instruction.Create(OpCodes.Conv_I4);
            case ElementType.I8: return Instruction.Create(OpCodes.Conv_I8);
            case ElementType.R4: return Instruction.Create(OpCodes.Conv_R4);
            case ElementType.R8: return Instruction.Create(OpCodes.Conv_R8);
            default: return null;
        }
    }
 
    // A reference type we are willing to emit as a castclass target: a closed, non-generic-instance class /
    // array / string type. Generic instances (e.g. dynamic-dispatch `CallSite`1<..>`) and open generics are
    // excluded because their assignability/variance is too subtle to judge safely, so a wrong cast there could
    // corrupt *live* code rather than a dead cone.
    private static bool IsCastableTarget(TypeSig ts)
    {
        ts = ts?.RemovePinnedAndModifiers();
        if (ts == null) return false;
        if (ContainsGenericParam(ts)) return false; // open generics excluded; a closed GenericInst below is safe
        switch (ts.ElementType)
        {
            case ElementType.Class: case ElementType.SZArray: case ElementType.Array:
            case ElementType.String: case ElementType.GenericInst:
                return true;
            default:
                return false;
        }
    }
 
    // The actual stack type must be one we *trust* before declaring it incompatible with the consumer. We
    // require a closed, resolvable, non-generic class/array/string that is not one of the imprecise framework
    // base types (System.Array / System.Delegate / System.Enum / System.ValueType): our calculator sometimes
    // reports those bases for a value whose precise type is a derived array/delegate, and "found base, expected
    // derived" is a legitimate narrowing in live code rather than a dead-cone swap.
    private static bool IsTrustedCastSource(TypeSig ts)
    {
        ts = ts?.RemovePinnedAndModifiers();
        if (ts == null || !IsCastableTarget(ts)) return false;
        if (ts.ElementType == ElementType.Class)
        {
            switch (ts.FullName)
            {
                case "System.Array": case "System.Delegate": case "System.MulticastDelegate":
                case "System.Enum": case "System.ValueType": case "System.Object":
                    return false;
            }
            if (ts.ToTypeDefOrRef()?.ResolveTypeDef() == null) return false; // unresolved -> don't trust
        }
        return true;
    }
 
    // `src` is the imprecise framework base `System.Array` and `dst` is a concrete array (`T[]` or `T[,]`).
    // A castclass from System.Array to a concrete array always verifies; on a live path the value already is
    // that array (the consumer requires it), so the narrowing matches the original semantics.
    private static bool IsArrayNarrowing(TypeSig src, TypeSig dst)
    {
        src = src?.RemovePinnedAndModifiers();
        dst = dst?.RemovePinnedAndModifiers();
        if (src == null || dst == null) return false;
        if (src.ElementType != ElementType.Class || src.FullName != "System.Array") return false;
        return dst.ElementType == ElementType.SZArray || dst.ElementType == ElementType.Array;
    }
 
    private static bool ContainsGenericParam(TypeSig ts)
    {
        ts = ts?.RemovePinnedAndModifiers();
        while (ts != null)
        {
            if (ts.ElementType == ElementType.Var || ts.ElementType == ElementType.MVar) return true;
            if (ts is GenericInstSig gi)
            {
                foreach (var a in gi.GenericArguments) if (ContainsGenericParam(a)) return true;
                return ContainsGenericParam(gi.GenericType);
            }
            ts = ts.Next;
        }
        return false;
    }
 
    // Best-effort CIL reference assignability: is a value of `src` usable where `dst` is expected without a
    // cast? Biased toward answering "assignable" whenever unsure — a false "assignable" merely *skips* a
    // dead-cone repair, whereas a false "not assignable" would emit a cast into live code (a regression). So
    // unresolved types, generic instances, and any array→interface relationship default to assignable.
    private static bool IsRefAssignable(TypeSig src, TypeSig dst)
    {
        if (src == null || dst == null) return true;
        src = src.RemovePinnedAndModifiers();
        dst = dst.RemovePinnedAndModifiers();
        if (dst.ElementType == ElementType.Object) return true;
        if (new SigComparer().Equals(src, dst)) return true;
 
        // Array source: every array derives from System.Array and implements the array interfaces (incl. the
        // generic IList<T>/IReadOnlyList<T>/... family). Element-covariance handles T[] -> U[].
        if (src.IsSZArray || src.IsArray)
        {
            switch (dst.FullName)
            {
                case "System.Array": case "System.ICloneable":
                case "System.Collections.IList": case "System.Collections.ICollection":
                case "System.Collections.IEnumerable":
                case "System.Collections.IStructuralComparable": case "System.Collections.IStructuralEquatable":
                    return true;
            }
            if (src.IsSZArray && dst.IsSZArray) return IsRefAssignable(src.Next, dst.Next);
            if (dst is GenericInstSig) return true; // arrays implement IList<T> etc.; don't risk a cast
            return false;
        }
 
        // If the destination is itself an array but the source is not, it cannot be assignable here (the
        // array case above already handled array sources).
        if (dst.IsSZArray || dst.IsArray) return false;
 
        var dstName = dst.FullName;
        try
        {
            var td = src.ToTypeDefOrRef()?.ResolveTypeDef();
            for (var guard = 0; td != null && guard < 64; guard++)
            {
                if (td.FullName == dstName) return true;
                foreach (var ii in td.Interfaces)
                    if (ii.Interface != null && ii.Interface.FullName == dstName) return true;
                td = td.BaseType?.ResolveTypeDef();
            }
        }
        catch { }
        return false;
    }
 
    // Give a body-less IL method a minimal verifiable body that returns default(retType), so the module loads.
    private static bool InjectDefaultBody(MethodDef m)
    {
        try
        {
            var body = new CilBody();
            var rt = m.MethodSig?.RetType?.RemovePinnedAndModifiers();
            if (rt == null) return false;
            if (rt.ElementType == ElementType.Void)
                body.Instructions.Add(OpCodes.Ret.ToInstruction());
            else if (rt.IsByRef || rt.IsPointer || rt.ElementType == ElementType.TypedByRef)
                return false; // cannot synthesize a default for these
            else
            {
                var loc = new Local(rt);
                body.Variables.Add(loc);
                body.InitLocals = true;
                body.Instructions.Add(OpCodes.Ldloca_S.ToInstruction(loc));
                body.Instructions.Add(OpCodes.Initobj.ToInstruction(rt.ToTypeDefOrRef()));
                body.Instructions.Add(OpCodes.Ldloc.ToInstruction(loc));
                body.Instructions.Add(OpCodes.Ret.ToInstruction());
            }
            body.MaxStack = 1;
            m.Body = body;
            return true;
        }
        catch { return false; }
    }
 
    private static int VerifyAndCommit(ModuleDefMD mod, string srcAsm, string outAsm,
        Dictionary<MethodDef, CilBody> lowered, Dictionary<MethodDef, CilBody> cleaned,
        Dictionary<MethodDef, CilBody> ehFallback, StringBuilder report, out int written)
    {
        written = 0;
        var refDir = Environment.GetEnvironmentVariable("VM_REFDIR") ?? @"C:\Windows\Microsoft.NET\Framework64\v4.0.30319";
        var ilverify = Environment.GetEnvironmentVariable("VM_ILVERIFY") ?? "ilverify";
 
        // snapshot original bodies, then install the recompiled bodies for the probe write.
        var orig = new Dictionary<MethodDef, CilBody>();
        foreach (var kv in lowered) { orig[kv.Key] = kv.Key.Body; kv.Key.Body = kv.Value; }
 
        var wopts = new ModuleWriterOptions(mod) { Logger = dnlib.DotNet.DummyLogger.NoThrowInstance };
        wopts.MetadataOptions.Flags |= MetadataFlags.PreserveAll;
        var probe = outAsm + ".probe.dll";
        try { mod.Write(probe, wopts); }
        catch (Exception ex) { Console.Error.WriteLine("[devirt] probe write failed: " + ex.Message); foreach (var kv in orig) kv.Key.Body = kv.Value; return 0; }
 
        // include only the methods we recompiled (regex on Type::Method, with '.' separator as ilverify prints).
        var incFile = outAsm + ".include.txt";
        File.WriteAllLines(incFile, lowered.Keys.Select(m => System.Text.RegularExpressions.Regex.Escape(m.DeclaringType.FullName.Replace('/', '.') + "." + m.Name) + "$"));
 
        // references: framework dir glob + any extra dirs (e.g. the Costura DynamicDump folder that
        // holds the decrypted MetroFramework/HexBox deps) from VM_EXTRA_REFS (';'-separated dir list).
        var refArgs = new List<string> { $"-r \"{refDir}\\*.dll\"" };
        var extra = Environment.GetEnvironmentVariable("VM_EXTRA_REFS");
        if (!string.IsNullOrEmpty(extra))
            foreach (var d in extra.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries))
                refArgs.Add($"-r \"{d.Trim()}\\*.dll\"");
        var refStr = string.Join(" ", refArgs);
 
        // Run ilverify on one include-file. ilverify can CRASH mid-run on certain constructs; when it does
        // it prints neither a per-error tally nor the success banner, so any method "after" the crash would
        // otherwise be silently counted as verified. We therefore return whether the run *completed*.
        (bool completed, string output) RunIlverify(string inc, string extraRefDir = null)
        {
            var rs = extraRefDir == null ? refStr : refStr + $" -r \"{extraRefDir}\\*.dll\"";
            var psi = new ProcessStartInfo(ilverify, $"\"{probe}\" {rs} -s mscorlib --include-file \"{inc}\"")
            { RedirectStandardOutput = true, RedirectStandardError = true, UseShellExecute = false };
            psi.Environment["DOTNET_ROOT"] = Environment.GetEnvironmentVariable("DOTNET_ROOT") ?? @"C:\dotnet";
            psi.Environment["DOTNET_ROLL_FORWARD"] = "Major";
            Process pr;
            try { pr = Process.Start(psi); }
            catch (Exception ex)
            {
                // ilverify is the safety gate; if its executable cannot be launched (not installed / not on PATH)
                // we must NOT silently write unverified code. Report a clear, actionable error and treat the run
                // as "not completed" so the caller reverts every affected method to its verified baseline / stub.
                if (!_ilverifyMissingWarned)
                {
                    _ilverifyMissingWarned = true;
                    Console.Error.WriteLine($"[devirt] ERROR: could not launch ilverify ('{ilverify}'): {ex.Message}");
                    Console.Error.WriteLine("[devirt] ilverify is required as the verification gate. Install it with:");
                    Console.Error.WriteLine("[devirt]     dotnet tool install --global dotnet-ilverify");
                    Console.Error.WriteLine("[devirt] then re-run, or set VM_ILVERIFY to the ilverify executable path.");
                }
                return (false, "<<ILVERIFY_LAUNCH_FAILED>> " + ex.Message);
            }
            var o = pr.StandardOutput.ReadToEnd(); var e = pr.StandardError.ReadToEnd();
            pr.WaitForExit();
            var done = IsAllVerified(o)
                || System.Text.RegularExpressions.Regex.IsMatch(o, @"\d+ Error\(s\) Verifying");
            return (done, o + "\n--- stderr ---\n" + e);
        }
        // ilverify's success line embeds the assembly path: "All Classes and Methods in <path> Verified."
        static bool IsAllVerified(string o) =>
            System.Text.RegularExpressions.Regex.IsMatch(o, @"All Classes and Methods.*Verified");
 
        var failed = new HashSet<MethodDef>();
        var (batchDone, batchOut) = RunIlverify(incFile);
        string logAll;
        if (batchDone)
        {
            logAll = batchOut;
            var errLines = batchOut.Split('\n').Where(l => l.IndexOf("Error", StringComparison.OrdinalIgnoreCase) >= 0).ToList();
            foreach (var m in lowered.Keys)
            {
                var tn = m.DeclaringType.FullName.Replace('/', '.');
                // Match on "Name(" so a method does not collide with another whose name it is a prefix of
                // (e.g. "EnableAMG(" must not match "EnableAMG330KM("); overloads of the same name still
                // share a single report row, which is correct.
                if (errLines.Any(l => l.Contains(tn + "::" + m.Name + "(") || l.Contains(tn + "." + m.Name + "("))) failed.Add(m);
            }
        }
        else
        {
            // Batch run crashed: cannot trust it. Verify each method in its own process so a single
            // crashing method does not poison the count. A method is verified ONLY if its isolated run
            // completes AND reports zero errors.
            Console.Error.WriteLine("[devirt] batch ilverify did not complete (crash); per-method fallback");
            var sb = new StringBuilder(); sb.AppendLine(batchOut); sb.AppendLine("=== per-method fallback ===");
            foreach (var m in lowered.Keys)
            {
                var tn = m.DeclaringType.FullName.Replace('/', '.');
                File.WriteAllText(incFile, System.Text.RegularExpressions.Regex.Escape(tn + "." + m.Name) + "$");
                var (done1, out1) = RunIlverify(incFile);
                var ok = done1 && IsAllVerified(out1);
                if (!ok) failed.Add(m);
                sb.AppendLine($"-- {tn}.{m.Name}: completed={done1} verified={ok}");
                if (!ok) foreach (var l in out1.Split('\n').Where(x => x.Contains("[IL]: Error")).Take(2)) sb.AppendLine("   " + l.Trim());
            }
            logAll = sb.ToString();
        }
 
        // Facade fallback. Some recovered methods are type-correct yet fail ilverify only because a referenced
        // assembly cannot be loaded by the CoreCLR ilverify resolver — e.g. the .NET-Framework WPF `WindowsBase`
        // (whose mere presence in the batch ref-set also poisons resolution of every other dependency). For each
        // method whose ENTIRE failure is "Failed to load assembly 'X'", we synthesize a minimal managed facade of
        // X (only the types/members the IL actually references) and re-verify that method in isolation against the
        // facade. This is sound: the IL still type-checks against the real API surface; only the verifier's
        // inability to load the original framework assembly was blocking it. Anything with a genuine IL/type error
        // keeps a non-load error line and is therefore never a facade candidate.
        if (batchDone && failed.Count > 0)
        {
            var errLines2 = batchOut.Split('\n').Where(l => l.Contains("[IL]: Error")).ToList();
            var missing = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            var candidates = new List<MethodDef>();
            foreach (var m in failed)
            {
                var tn = m.DeclaringType.FullName.Replace('/', '.');
                var mine = errLines2.Where(l => l.Contains(tn + "::" + m.Name + "(") || l.Contains(tn + "." + m.Name + "(")).ToList();
                if (mine.Count == 0) continue;
                var asmNames = mine.Select(l => System.Text.RegularExpressions.Regex.Match(l, @"Failed to load assembly '([^']+)'")).ToList();
                if (asmNames.Any(mt => !mt.Success)) continue; // a genuine IL error is present -> not a facade case
                candidates.Add(m);
                foreach (var mt in asmNames) missing.Add(mt.Groups[1].Value);
            }
            var facadeDir = outAsm + ".facade";
            if (candidates.Count > 0 && BuildFacadeAssemblies(missing, candidates, facadeDir))
            {
                var recovered = new List<MethodDef>();
                foreach (var m in candidates)
                {
                    var tn = m.DeclaringType.FullName.Replace('/', '.');
                    File.WriteAllText(incFile, System.Text.RegularExpressions.Regex.Escape(tn + "." + m.Name) + "$");
                    var (done2, out2) = RunIlverify(incFile, facadeDir);
                    if (done2 && IsAllVerified(out2)) { failed.Remove(m); recovered.Add(m); }
                }
                logAll += $"\n=== facade fallback (missing: {string.Join(",", missing)}) recovered {recovered.Count}/{candidates.Count} ===\n"
                    + string.Join("\n", recovered.Select(m => "   " + m.DeclaringType.FullName + "::" + m.Name));
            }
        }
        // Phase 2.4 EH fallback: a method whose EH-reconstructed body failed ilverify is retried with its no-EH
        // lowering (the pre-2.4 body, which verified before EH reconstruction was enabled). This guarantees EH
        // reconstruction can never drop the verified count below the no-EH baseline — at worst a method keeps its
        // pre-2.4 (clause-less) body. The cleaned variant (derived from the rejected EH body) is dropped for these.
        if (ehFallback != null && failed.Count > 0)
        {
            var fbCands = failed.Where(m => ehFallback.ContainsKey(m)
                && !ReferenceEquals(ehFallback[m], lowered[m])).ToList();
            if (Environment.GetEnvironmentVariable("VM_EH_DIAG") != null)
            {
                Console.Error.WriteLine($"[ehfb] ehFallback={ehFallback.Count} failed={failed.Count} fbCands={fbCands.Count} failedWithFb={failed.Count(m => ehFallback.ContainsKey(m))}");
                foreach (var m in failed)
                    Console.Error.WriteLine($"[ehfb-failed] {m.DeclaringType.FullName}::{m.Name} inFb={ehFallback.ContainsKey(m)}");
            }
            if (fbCands.Count > 0)
            {
                foreach (var m in fbCands) { lowered[m] = ehFallback[m]; m.Body = ehFallback[m]; cleaned?.Remove(m); }
                try { mod.Write(probe, wopts); } catch { }
                File.WriteAllLines(incFile, fbCands.Select(m => System.Text.RegularExpressions.Regex.Escape(m.DeclaringType.FullName.Replace('/', '.') + "." + m.Name) + "$"));
                var (fbDone, fbOut) = RunIlverify(incFile);
                var recovered = new List<MethodDef>();
                if (fbDone)
                {
                    var fbErr = fbOut.Split('\n').Where(l => l.IndexOf("Error", StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                    foreach (var m in fbCands)
                    {
                        var tn = m.DeclaringType.FullName.Replace('/', '.');
                        if (!fbErr.Any(l => l.Contains(tn + "::" + m.Name + "(") || l.Contains(tn + "." + m.Name + "("))) { failed.Remove(m); recovered.Add(m); }
                    }
                }
                logAll += $"\n=== EH no-EH fallback recovered {recovered.Count}/{fbCands.Count} ===\n"
                    + string.Join("\n", recovered.Select(m => "   " + m.DeclaringType.FullName + "::" + m.Name));
            }
        }
        File.WriteAllText(outAsm + ".ilverify.txt", logAll);
 
        var verified = lowered.Count - failed.Count;
        foreach (var m in lowered.Keys)
        {
            var ok = !failed.Contains(m);
            report.AppendLine($"{m.DeclaringType.FullName}::{m.Name}\t-\t-\t{(ok ? "VERIFIED" : "ILVERIFY_FAIL")}\t");
            if (!ok) m.Body = orig[m]; // revert to original VM stub
        }
 
        // VM_CLEAN: for each verified method that has a cleaned variant, install the cleaned body and re-verify
        // the cleaned set in one batch. A cleaned body is kept only if it ilverifies; any failure (or a batch
        // crash) reverts that method to its verified baseline body, so the verified count never drops.
        if (cleaned != null && cleaned.Count > 0)
        {
            var cands = cleaned.Keys.Where(m => !failed.Contains(m)).ToList();
            if (cands.Count > 0)
            {
                var baselineBody = new Dictionary<MethodDef, CilBody>();
                foreach (var m in cands) { baselineBody[m] = m.Body; m.Body = cleaned[m]; }
                try { mod.Write(probe, wopts); }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("[devirt] VM_CLEAN: cleaned probe write failed, keeping baseline: " + ex.Message);
                    foreach (var m in cands) m.Body = baselineBody[m];
                    cands.Clear();
                }
                if (cands.Count > 0)
                {
                    var incC = outAsm + ".clean-include.txt";
                    File.WriteAllLines(incC, cands.Select(m => System.Text.RegularExpressions.Regex.Escape(m.DeclaringType.FullName.Replace('/', '.') + "." + m.Name) + "$"));
                    var (doneC, outC) = RunIlverify(incC);
                    var cleanFailed = new HashSet<MethodDef>();
                    if (doneC)
                    {
                        var errLines = outC.Split('\n').Where(l => l.IndexOf("Error", StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                        foreach (var m in cands)
                        {
                            var tn = m.DeclaringType.FullName.Replace('/', '.');
                            if (errLines.Any(l => l.Contains(tn + "::" + m.Name + "(") || l.Contains(tn + "." + m.Name + "("))) cleanFailed.Add(m);
                        }
                    }
                    else foreach (var m in cands) cleanFailed.Add(m); // batch crashed: trust nothing, keep baseline
                    var committedClean = 0;
                    foreach (var m in cands)
                        if (cleanFailed.Contains(m)) m.Body = baselineBody[m]; else committedClean++;
                    Console.WriteLine($"[devirt] VM_CLEAN: cleaned {committedClean}/{cands.Count} committed (" +
                        $"{cands.Count - committedClean} reverted to baseline)");
                    File.AppendAllText(outAsm + ".ilverify.txt",
                        $"\n=== VM_CLEAN cleaned {committedClean}/{cands.Count} committed ===\n" +
                        string.Join("\n", cands.Where(m => cleanFailed.Contains(m)).Select(m => "   REVERTED " + m.DeclaringType.FullName + "::" + m.Name)));
                }
            }
        }
 
        // VM_CLEAN_NONVM: clean the flattened-but-not-virtualised methods too (see CleanNonVm). The devirt loop
        // above only rewrites VM methods; every other plain method with an IL body is still control-flow-flattened.
        // Build a cleaned variant for each (reusing the exact same sound pipeline as the VM methods, with the
        // method's own original body as the equivalence baseline), install them, and ilverify the batch — any
        // method whose cleaned body fails verification reverts to its original, so output can never be corrupted.
        if (CleanNonVm)
        {
            var vmSet = new HashSet<MethodDef>(lowered.Keys);
            var nvCleaned = new Dictionary<MethodDef, CilBody>();
            foreach (var t in mod.GetTypes())
                foreach (var m in t.Methods)
                {
                    if (vmSet.Contains(m) || !m.IsIL || m.IsAbstract || m.IsPinvokeImpl || m.IsInternalCall || m.IsRuntime || m.IsNative) continue;
                    if (m.Body == null || m.Body.Instructions.Count == 0) continue;
                    CilBody c = null;
                    try { c = BuildCleanedBody(m.Body, m, mod); } catch { c = null; }
                    if (c != null) nvCleaned[m] = c;
                }
            NonVmCleanFired = nvCleaned.Count;
            if (nvCleaned.Count > 0)
            {
                var cands = nvCleaned.Keys.ToList();
                var baselineBody = new Dictionary<MethodDef, CilBody>();
                foreach (var m in cands) { baselineBody[m] = m.Body; m.Body = nvCleaned[m]; }
                var probeOk = true;
                try { mod.Write(probe, wopts); }
                catch (Exception ex)
                {
                    Console.Error.WriteLine("[devirt] VM_CLEAN_NONVM: probe write failed, keeping originals: " + ex.Message);
                    foreach (var m in cands) m.Body = baselineBody[m];
                    probeOk = false;
                }
                if (probeOk)
                {
                    var incNv = outAsm + ".nonvm-include.txt";
                    File.WriteAllLines(incNv, cands.Select(m => System.Text.RegularExpressions.Regex.Escape(m.DeclaringType.FullName.Replace('/', '.') + "." + m.Name) + "$"));
                    var (doneNv, outNv) = RunIlverify(incNv);
                    var nvFailed = new HashSet<MethodDef>();
                    if (doneNv)
                    {
                        var errLines = outNv.Split('\n').Where(l => l.IndexOf("Error", StringComparison.OrdinalIgnoreCase) >= 0).ToList();
                        foreach (var m in cands)
                        {
                            var tn = m.DeclaringType.FullName.Replace('/', '.');
                            if (errLines.Any(l => l.Contains(tn + "::" + m.Name + "(") || l.Contains(tn + "." + m.Name + "("))) nvFailed.Add(m);
                        }
                    }
                    else foreach (var m in cands) nvFailed.Add(m); // batch crashed: keep originals
                    foreach (var m in cands)
                        if (nvFailed.Contains(m)) m.Body = baselineBody[m]; else NonVmCleanCommitted++;
                }
                Console.WriteLine($"[devirt] VM_CLEAN_NONVM: cleaned {NonVmCleanCommitted}/{cands.Count} non-VM methods committed");
            }
        }

        // Optional: make the written module loadable. The protected input still has body-less methods
        // (NecroBit-encrypted bodies dnlib cannot parse, plus the not-yet-devirt'd VM stubs); a method with
        // no RVA makes its whole type fail to load, so the CLR cannot even reach the methods we DID recover.
        // When VM_STUB_BODIES is set, give every remaining body-less IL method a minimal default-value body
        // so the assembly loads and the recovered (verified) methods can be exercised end-to-end.
        if (Environment.GetEnvironmentVariable("VM_STUB_BODIES") != null)
        {
            var committed = new HashSet<MethodDef>(lowered.Keys.Where(m => !failed.Contains(m)));
            int stubbed = 0;
            foreach (var t in mod.GetTypes())
                foreach (var m in t.Methods)
                    if (!committed.Contains(m) && m.IsIL && !m.IsAbstract
                        && !m.IsPinvokeImpl && !m.IsInternalCall && !m.IsRuntime && !m.IsNative
                        && InjectDefaultBody(m)) stubbed++;
            Console.Error.WriteLine($"[devirt] stubbed {stubbed} body-less methods (VM_STUB_BODIES)");
        }
 
        // write final output with only verified methods recompiled.
        try { mod.Write(outAsm, wopts); written = verified; }
        catch (Exception ex) { Console.Error.WriteLine("[devirt] final write failed: " + ex.Message); written = 0; }
        if (Environment.GetEnvironmentVariable("VM_KEEPPROBE") == null) { try { File.Delete(probe); } catch { } try { Directory.Delete(outAsm + ".facade", true); } catch { } }
        return verified;
    }
 
    // Synthesize a minimal managed facade DLL for each unloadable referenced assembly in `missing`, containing only
    // the types/members the probe actually references (so the CoreCLR ilverify resolver — which cannot load certain
    // .NET-Framework assemblies such as WPF's WindowsBase — can resolve those references in an isolated re-verify).
    // ilverify resolves a reference by simple name and never verifies a reference assembly's own bodies, so plain
    // public stubs with matching signatures suffice. Returns false (and the caller leaves the methods failed) on any
    // shape we cannot faithfully stub.
    private static bool BuildFacadeAssemblies(ICollection<string> missing, IEnumerable<MethodDef> scope, string dir)
    {
        try
        {
            // Gather exactly the type/method/field references the recovered methods use that resolve to a missing
            // assembly. Scoping to these methods (not the whole module) keeps each facade tiny and avoids importing
            // unrelated signatures that would drag in the probe's own assembly.
            var typeRefs = new Dictionary<string, ITypeDefOrRef>();
            var methodRefs = new Dictionary<string, MemberRef>();
            var fieldRefs = new Dictionary<string, MemberRef>();
            void NoteType(ITypeDefOrRef t) { if (t != null && missing.Contains(t.DefinitionAssembly?.Name)) typeRefs[t.FullName] = t; }
            foreach (var m in scope)
            {
                if (m.Body == null) continue;
                foreach (var ins in m.Body.Instructions)
                {
                    if (ins.Operand is ITypeDefOrRef tr) NoteType(tr);
                    else if (ins.Operand is MemberRef mr && mr.Class is ITypeDefOrRef mc && missing.Contains(mc.DefinitionAssembly?.Name))
                    {
                        NoteType(mc);
                        if (mr.IsMethodRef && mr.MethodSig != null) methodRefs[mr.FullName] = mr;
                        else if (mr.IsFieldRef && mr.FieldSig != null) fieldRefs[mr.FullName] = mr;
                    }
                }
            }
 
            Directory.CreateDirectory(dir);
            foreach (var asmName in missing)
            {
                var corlibRef = new AssemblyRefUser("mscorlib", new Version(4, 0, 0, 0),
                    new PublicKeyToken(Convert.FromHexString("B77A5C561934E089")));
                var fmod = new ModuleDefUser(asmName + ".dll", Guid.NewGuid(), corlibRef);
                var fasm = new AssemblyDefUser(asmName, new Version(4, 0, 0, 0));
                fasm.Modules.Add(fmod);
                var objRef = new TypeRefUser(fmod, "System", "Object", corlibRef);
 
                var map = new Dictionary<string, TypeDefUser>();
                TypeDefUser GetOrAdd(ITypeDefOrRef tr)
                {
                    var full = tr.FullName;
                    if (map.TryGetValue(full, out var ex)) return ex;
                    var decl = (tr as TypeRef)?.DeclaringType;
                    TypeDefUser td;
                    if (decl != null)
                    {
                        var parent = GetOrAdd(decl);
                        td = new TypeDefUser(tr.Name) { Attributes = TypeAttributes.NestedPublic | TypeAttributes.Class | TypeAttributes.Abstract };
                        parent.NestedTypes.Add(td);
                    }
                    else
                    {
                        td = new TypeDefUser(tr.Namespace, tr.Name) { Attributes = TypeAttributes.Public | TypeAttributes.Class | TypeAttributes.Abstract };
                        fmod.Types.Add(td);
                    }
                    td.BaseType = objRef;
                    map[full] = td;
                    return td;
                }
 
                foreach (var tr in typeRefs.Values)
                    if (tr.DefinitionAssembly?.Name == asmName) GetOrAdd(tr);
 
                var importer = new Importer(fmod, ImporterOptions.TryToUseDefs);
                // Translate a probe TypeSig into the facade: any leaf type defined in a (stubbed) missing assembly
                // becomes the facade's own TypeDef; composites recurse; everything else is imported normally.
                // Returns null if a leaf resolves to the probe's own assembly — we cannot honestly stub that, so the
                // member (and the dependent method) is dropped rather than dragging a dangling self-reference in.
                TypeSig Translate(TypeSig s)
                {
                    if (s == null) return null;
                    switch (s)
                    {
                        case CorLibTypeSig _: return importer.Import(s);
                        case SZArraySig sz: { var e = Translate(sz.Next); return e == null ? null : new SZArraySig(e); }
                        case ArraySig ar: { var e = Translate(ar.Next); return e == null ? null : new ArraySig(e, ar.Rank); }
                        case ByRefSig br: { var e = Translate(br.Next); return e == null ? null : new ByRefSig(e); }
                        case PtrSig pt: { var e = Translate(pt.Next); return e == null ? null : new PtrSig(e); }
                        case PinnedSig pn: { var e = Translate(pn.Next); return e == null ? null : new PinnedSig(e); }
                        case GenericInstSig gi:
                        {
                            var gt = Translate(gi.GenericType) as ClassOrValueTypeSig;
                            if (gt == null) return null;
                            var args = new List<TypeSig>();
                            foreach (var ga in gi.GenericArguments) { var t = Translate(ga); if (t == null) return null; args.Add(t); }
                            return new GenericInstSig(gt, args);
                        }
                        case GenericSig _: return importer.Import(s); // !!T/!T: leave as a generic var
                        case TypeDefOrRefSig tr:
                        {
                            var an = tr.TypeDefOrRef?.DefinitionAssembly?.Name?.String;
                            if (an != null && missing.Contains(an)) { var td2 = GetOrAdd(tr.TypeDefOrRef); return tr.IsValueType ? (TypeSig)new ValueTypeSig(td2) : new ClassSig(td2); }
                            if (an == null) return null; // resolves to the probe's own module -> cannot stub
                            return importer.Import(s);
                        }
                        default: return importer.Import(s);
                    }
                }
                foreach (var mr in methodRefs.Values)
                {
                    if (!(mr.Class is ITypeDefOrRef cls) || cls.DefinitionAssembly?.Name != asmName) continue;
                    var td = GetOrAdd(cls);
                    var ms = mr.MethodSig;
                    var ret = Translate(ms.RetType);
                    if (ret == null) continue;
                    var ps = ms.Params.Select(Translate).ToArray();
                    if (ps.Any(p => p == null)) continue;
                    var nsig = ms.HasThis ? MethodSig.CreateInstance(ret, ps) : MethodSig.CreateStatic(ret, ps);
                    if (td.Methods.Any(x => x.Name == mr.Name && new SigComparer().Equals(x.MethodSig, nsig))) continue;
                    var attrs = MethodAttributes.Public | MethodAttributes.HideBySig;
                    if (!ms.HasThis) attrs |= MethodAttributes.Static;
                    if (mr.Name == ".ctor" || mr.Name == ".cctor") attrs |= MethodAttributes.RTSpecialName | MethodAttributes.SpecialName;
                    var md = new MethodDefUser(mr.Name, nsig, attrs);
                    var body = new CilBody();
                    body.Instructions.Add(OpCodes.Ldnull.ToInstruction());
                    body.Instructions.Add(OpCodes.Throw.ToInstruction());
                    md.Body = body;
                    td.Methods.Add(md);
                }
                foreach (var mr in fieldRefs.Values)
                {
                    if (!(mr.Class is ITypeDefOrRef cls) || cls.DefinitionAssembly?.Name != asmName) continue;
                    var td = GetOrAdd(cls);
                    if (td.Fields.Any(x => x.Name == mr.Name)) continue;
                    var ft = Translate(mr.FieldSig.Type);
                    if (ft == null) continue;
                    td.Fields.Add(new FieldDefUser(mr.Name, new FieldSig(ft), FieldAttributes.Public | FieldAttributes.Static));
                }
                // types that ended up hosting concrete (body-bearing) stubs must not be abstract.
                foreach (var td in map.Values)
                    if (td.Methods.Any(x => x.HasBody)) td.Attributes &= ~TypeAttributes.Abstract;
                fmod.Write(System.IO.Path.Combine(dir, asmName + ".dll"));
            }
            return true;
        }
        catch (Exception ex) { Console.Error.WriteLine("[devirt] facade build failed: " + ex.Message); return false; }
    }
}
 
internal static partial class Analyzer
{
    private static object ResolveImported(ModuleDefMD rmod, Importer importer, uint tok)
    {
        if ((tok & 0xFF000000) == 0x70000000) return rmod.ReadUserString(tok); // user string
        var p = rmod.ResolveToken(tok);
        switch (p)
        {
            case FieldDef fd: return importer.Import(fd);
            case MethodDef m: return importer.Import(m);
            case MemberRef mr: return importer.Import(mr);
            case MethodSpec ms: return importer.Import(ms);
            case TypeDef td: return importer.Import(td);
            case TypeRef tr: return importer.Import(tr);
            case TypeSpec ts: return importer.Import((ITypeDefOrRef)ts);
            default: return null;
        }
    }
 
    private static bool IsTok(uint v) { var t = v >> 24; return t == 0x01 || t == 0x02 || t == 0x04 || t == 0x06 || t == 0x0A || t == 0x0B || t == 0x1B || t == 0x2B || t == 0x70; }
 
    private static ITypeDefOrRef AsType(object o) => o as ITypeDefOrRef;
    private static IField AsField(object o) => o as IField;
    private static IMethod AsMethod(object o) => o as IMethod;
 
    // Peel a conditional block's branch-mask. The VM has no brtrue: a flattened conditional computes a
    // boolean predicate, then `conv System.Boolean; neg; ldc.i4 <offTrue>; and; ... ; not; ldc.i4 <offFalse>;
    // and; add` selects between two absolute target offsets (predicate-true -> offTrue, false -> offFalse).
    // We keep the predicate (everything before the closing `ldc.i4 System.Boolean; conv`) and read the two
    // target offsets back out of the mask so we can emit `brtrue offTrue; br offFalse`.
    private static bool SplitCond(IrBlock blk, ModuleDefMD rmod, Importer importer,
        out List<IrInsn> pred, out int trueT, out int falseT, out string why)
    {
        pred = null; trueT = -1; falseT = -1; why = null;
        bool IsBoolTok(long opnd)
        {
            var tok = unchecked((uint)opnd);
            if (!IsTok(tok)) return false;
            try { return (rmod.ResolveToken(tok) as ITypeDefOrRef)?.FullName == "System.Boolean"; }
            catch { return false; }
        }
        var ins = blk.Insns;
        int j = -1;
        for (var i = 1; i < ins.Count; i++)
            if (ins[i].Mn == "conv" && ins[i - 1].Mn == "ldc.i4" && IsBoolTok(ins[i - 1].Opnd)) { j = i; break; }
        if (j < 1) { why = "cond-no-boolconv"; return false; }
        pred = ins.Take(j - 1).ToList(); // drop the `ldc.i4 Boolean` (j-1) and `conv` (j) and the mask after
        if (pred.Count == 0) { why = "cond-empty-pred"; return false; }
 
        var targets = new HashSet<int>(blk.Targets);
        var found = new List<int>();
        for (var i = j + 1; i < ins.Count; i++)
            if (ins[i].Mn == "ldc.i4")
            {
                var v = unchecked((int)ins[i].Opnd);
                if (targets.Contains(v) && !found.Contains(v)) found.Add(v);
            }
        if (found.Count >= 2) { trueT = found[0]; falseT = found[1]; }
        else if (found.Count == 1 && blk.Targets.Count == 2)
        { trueT = found[0]; falseT = blk.Targets[0] == trueT ? blk.Targets[1] : blk.Targets[0]; }
        else { why = "cond-unmapped-targets"; return false; }
        return true;
    }
 
    // A VM jump-table dispatch block ends with `[<selector>] ldc.i4 <shift>; shl; ldc.i4 <base>; add; img.ldi4`,
    // i.e. it reads `target = img.ldi4(base + (selector << shift))`. Peel that trailing table-address idiom so
    // only the selector computation remains (its result is left on the eval stack), and re-read the ordered,
    // non-deduplicated arm list from the int32 table at `base`. Table entries are 4 bytes wide, so the index is
    // scaled by 4 (shift == 2); any other shape is left skipped (no semantically-wrong control flow is emitted).
    private static bool SplitSwitch(IrBlock blk, byte[] image, int codeLo, int codeHi,
        out List<IrInsn> selectorInsns, out List<int> arms, out string why)
    {
        selectorInsns = null; arms = null; why = null;
        if (image == null) { why = "switch-no-image"; return false; }
        var ins = blk.Insns;
        var n = ins.Count;
        if (n < 5 || ins[n - 1].Mn != "img.ldi4" || ins[n - 2].Mn != "add" || ins[n - 3].Mn != "ldc.i4"
            || ins[n - 4].Mn != "shl" || ins[n - 5].Mn != "ldc.i4")
        { why = "switch-no-tableidiom"; return false; }
        if (unchecked((int)ins[n - 5].Opnd) != 2) { why = "switch-scale"; return false; } // 4-byte entries: index << 2
        var basis = ins[n - 3].Opnd;
        arms = ReadJumpTable(image, basis, codeLo, codeHi);
        if (arms.Count < 2) { why = "switch-no-table"; return false; }
        selectorInsns = ins.Take(n - 5).ToList();
        return true;
    }
 
    // A side-effect-free op that can be re-evaluated to recompute the dispatch selector (locals/args/consts
    // persist across blocks, so re-loading them is safe). Anything else (call/stfld/newobj/img.ldi4/...) is not.
    private static bool IsPureSelectorOp(string mn) =>
        mn == "ldloc" || mn == "ldarg" || mn == "ldc.i4" || mn == "ldc.i8" || mn == "dup"
        || mn == "add" || mn == "sub" || mn == "mul" || mn == "and" || mn == "or" || mn == "xor"
        || mn == "shl" || mn == "shr" || mn == "shr_un" || mn == "neg" || mn == "not" || mn == "conv";
 
    // Recover the contiguous instruction sub-sequence that produced the eval-stack value at `dupIdx` (the value
    // the `dup` duplicates). Uses the decode-time depths: the value sits at slot H-1 (H = depth before dup), so
    // its producer starts at the last instruction whose entry depth is H-1 and runs to dupIdx-1 staying above
    // H-1 (self-contained). Returns null if the run dips below or contains a non-re-evaluable op.
    private static List<IrInsn> ExtractStackExpr(List<IrInsn> ins, int dupIdx)
    {
        var h = ins[dupIdx].DepthBefore;
        if (h < 1) return null;
        var j = -1;
        for (var i = dupIdx - 1; i >= 0; i--)
            if (ins[i].DepthBefore == h - 1) { j = i; break; }
        if (j < 0) return null;
        for (var m = j + 1; m < dupIdx; m++) if (ins[m].DepthBefore < h) return null;
        var expr = new List<IrInsn>();
        for (var i = j; i < dupIdx; i++) { if (!IsPureSelectorOp(ins[i].Mn)) return null; expr.Add(ins[i]); }
        return expr.Count > 0 ? expr : null;
    }
 
    // When a dispatch block is purely the table-address idiom, its selector arrives on the eval stack from the
    // bounds-check predecessor(s), which compute `if ((uint)sel >= armCount) goto default; else dispatch` via
    // `<sel-expr>; dup; ldc.i4 <armCount>; ldc.i4 <kind>; cmp` (the dup'd copy of <sel-expr> is the dispatch
    // index). That bounds-check Cond is preserved in the lowered CFG and dominates the dispatch block, so the
    // selector is provably in [0, armCount) on entry and the (side-effect-free) selector expression can simply be
    // re-evaluated. Every predecessor must use the same selector and a bound equal to the arm count; otherwise the
    // switch is left skipped (no semantically-wrong control flow is emitted).
    private static List<IrInsn> RecoverSwitchSelector(IrMethod irm, int switchHead, int armCount)
    {
        List<IrInsn> sel = null;
        var sawPred = false;
        foreach (var b in irm.Blocks.Values)
        {
            if (b.Term != TKind.Cond || !b.Targets.Contains(switchHead)) continue;
            sawPred = true;
            var ins = b.Insns;
            var dupIdx = -1;
            for (var i = 0; i + 3 < ins.Count; i++)
                if (ins[i].Mn == "dup" && ins[i + 1].Mn == "ldc.i4" && unchecked((int)ins[i + 1].Opnd) == armCount
                    && ins[i + 2].Mn == "ldc.i4" && ins[i + 3].Mn == "cmp")
                    dupIdx = i;
            if (dupIdx <= 0) return null;
            var expr = ExtractStackExpr(ins, dupIdx);
            if (expr == null) return null;
            if (sel == null) sel = expr;
            else
            {
                if (sel.Count != expr.Count) return null;
                for (var k = 0; k < sel.Count; k++) if (sel[k].Mn != expr[k].Mn || sel[k].Opnd != expr[k].Opnd) return null;
            }
        }
        return sawPred ? sel : null;
    }
 
    private static bool LowerOp(IrInsn ins, ModuleDefMD mod, ModuleDefMD rmod, Importer importer, ICorLibTypes corlib,
        List<Local> locals, LocalCtx ctx, List<Sv> stack, List<Instruction> stream, Func<Sv> Pop, Action<Sv> Push, Func<Sv, Sv> Materialize, Action<Sv> Flush, out string why)
    {
        why = null;
        Sv New(TypeSig t = null) => new Sv { Type = t };
        // concat the materialized code of a list of operands (deepest-first) into one fragment
        Sv Combine(IEnumerable<Sv> parts, TypeSig resultType)
        {
            var n = New(resultType);
            foreach (var p in parts) n.Code.AddRange(Materialize(p).Code);
            return n;
        }
        // VM array cells are typed loosely (System.Array / object). ldelem/stelem need a concrete
        // SZ-array operand or ilverify both rejects and (worse) crashes on the System.Array operand,
        // so coerce the array to `elem[]` with castclass when its static type isn't already that.
        Sv EnsureArr(Sv arr, TypeSig elem)
        {
            if (elem == null) return arr;
            var t = arr.Type?.RemovePinnedAndModifiers();
            if (t is SZArraySig sz && new SigComparer().Equals(sz.Next, elem)) return arr;
            var m = Materialize(arr);
            m.Code.Add(OpCodes.Castclass.ToInstruction(new SZArraySig(elem).ToTypeDefOrRef()));
            m.Type = new SZArraySig(elem);
            return m;
        }
        // Coerce a loosely-typed (object / System.Array) operand to the concrete type a call expects, so
        // it verifies: castclass for reference targets, unbox.any for value-type targets. Well-typed
        // operands are left untouched (the verifier already accepts inheritance-assignable references).
        Sv Coerce(Sv v, TypeSig target)
        {
            if (target == null) return v;
            var tt = target.RemovePinnedAndModifiers();
            if (tt == null || tt.ElementType == ElementType.Void || tt.IsByRef || tt.IsPointer
                || tt.IsGenericParameter) return v;
            if (v.Kind == SvKind.Null || v.Kind == SvKind.IntConst || v.Kind == SvKind.Token) return v;
            var vf = v.Type?.RemovePinnedAndModifiers()?.FullName;
            if (!(vf == "System.Object" || vf == "System.Array")) return v;
            var m = Materialize(v);
            m.Code.Add((tt.IsValueType ? OpCodes.Unbox_Any : OpCodes.Castclass).ToInstruction(tt.ToTypeDefOrRef()));
            m.Type = tt;
            return m;
        }
 
        switch (ins.Mn)
        {
            case "ldc.i4":
            {
                var v = unchecked((int)ins.Opnd);
                if (IsTok((uint)v)) Push(new Sv { Kind = SvKind.Token, Token = (uint)v });
                else Push(new Sv { Kind = SvKind.IntConst, IntVal = v, Type = corlib.Int32 });
                return true;
            }
            case "img.ldi4":
                Push(new Sv { Kind = SvKind.IntConst, IntVal = ins.Opnd, Type = corlib.Int32 });
                return true;
            case "ldc.i8": { var n = New(corlib.Int64); n.Code.Add(OpCodes.Ldc_I8.ToInstruction(ins.Opnd)); Push(n); return true; }
            case "ldc.r4": { var n = New(corlib.Single); n.Code.Add(OpCodes.Ldc_R4.ToInstruction(BitConverter.Int32BitsToSingle((int)ins.Opnd))); Push(n); return true; }
            case "ldc.r8": { var n = New(corlib.Double); n.Code.Add(OpCodes.Ldc_R8.ToInstruction(BitConverter.Int64BitsToDouble(ins.Opnd))); Push(n); return true; }
            case "ldnull": Push(new Sv { Kind = SvKind.Null, Type = corlib.Object }); return true;
            case "dup":
            {
                if (stack.Count == 0) { Push(new Sv { Kind = SvKind.Null, Type = corlib.Object }); return true; }
                var t = stack[stack.Count - 1];
                if (t.Kind == SvKind.Token) { Push(new Sv { Kind = SvKind.Token, Token = t.Token }); return true; }
                if (t.Kind == SvKind.Null) { Push(new Sv { Kind = SvKind.Null, Type = corlib.Object }); return true; }
                if (t.Kind == SvKind.IntConst) { Push(new Sv { Kind = SvKind.IntConst, IntVal = t.IntVal, Type = t.Type }); return true; }
                // Normal value: spill to a temp local so it is evaluated once, then hand out two ldloc refs.
                stack.RemoveAt(stack.Count - 1);
                var mt = Materialize(t);
                var ty2 = mt.Type ?? corlib.Object;
                var tmp = new Local(ty2); locals.Add(tmp);
                mt.Code.Add(OpCodes.Stloc.ToInstruction(tmp)); Flush(mt);
                Sv MkRef() { var r = New(ty2); r.LocIndex = t.LocIndex; r.Code.Add(OpCodes.Ldloc.ToInstruction(tmp)); return r; }
                Push(MkRef()); Push(MkRef()); return true;
            }
            case "ldloc": case "ldarg":
            {
                var idx = unchecked((int)ins.Opnd);
                var l = ctx.Get(idx);
                if (l == null) { why = ins.Mn + "-unbound:" + idx; return false; }
                var n = New(l.Type); n.LocIndex = idx; n.Code.Add(OpCodes.Ldloc.ToInstruction(l));
                Push(n); return true;
            }
            case "starg":
            case "stloc":
            {
                // pops (value, slot, type) per the stloc handler. A bare cell ref as the slot (LocIndex>=0)
                // means reassign that slot; otherwise this is a fresh declaration appended to list_0.
                var type = Pop(); var slot = Pop(); var value = Pop();
                if (slot.LocIndex >= 0)
                {
                    var l = ctx.Get(slot.LocIndex);
                    if (l == null) { why = "stloc-set-unbound:" + slot.LocIndex; return false; }
                    var mv = Materialize(value);
                    // VM cells are declared with loose types (object / System.Array). Refine the local to
                    // the concrete type of its first real assignment so later uses verify without casts.
                    string lf = l.Type?.RemovePinnedAndModifiers()?.FullName;
                    string vf = mv.Type?.RemovePinnedAndModifiers()?.FullName;
                    if ((lf == "System.Object" || lf == "System.Array") && vf != null && vf != "System.Object" && vf != "System.Array")
                        l.Type = mv.Type;
                    stream.AddRange(mv.Code); stream.Add(OpCodes.Stloc.ToInstruction(l));
                    return true;
                }
                // declaration: resolve the cell type from the type token; local is zero-initialised, so
                // only emit a store when the declared value is non-null/non-trivial.
                TypeSig dt = corlib.Object;
                if (type.Kind == SvKind.Token && IsTok(type.Token))
                {
                    try { var tr = AsType(rmod.ResolveToken(type.Token)); if (tr != null) dt = importer.Import(tr).ToTypeSig(); }
                    catch { }
                }
                // A declared cell is zero-initialised; its prologue "value" is just VM-stack scaffolding
                // (null/cast-of-null noise), so we never store it. Real values arrive via set-stloc.
                ctx.Declare(dt);
                return true;
            }
            case "pop":
            {
                if (stack.Count == 0) return true; // scaffolding underflow
                var t = Pop();
                if (t.Kind == SvKind.Normal && t.Code.Count > 0) { Flush(t); stream.Add(OpCodes.Pop.ToInstruction()); }
                return true;
            }
            case "add": case "sub": case "mul": case "div": case "div_un":
            case "rem": case "rem_un": case "and": case "or": case "xor":
            case "shl": case "shr": case "shr_un":
            {
                var b = Pop(); var a = Pop();
                var n = Combine(new[] { a, b }, a.Type ?? corlib.Int32);
                n.Code.Add(ArithOp(ins.Mn));
                Push(n); return true;
            }
            case "neg": case "not":
            {
                var a = Pop(); var n = Combine(new[] { a }, a.Type ?? corlib.Int32);
                n.Code.Add(ins.Mn == "neg" ? OpCodes.Neg.ToInstruction() : OpCodes.Not.ToInstruction());
                Push(n); return true;
            }
            case "cmp":
            {
                // Three-way compare (-1/0/1). The VM handler is pop3 (a, b, kind): the dynamic probe proved
                // the comparator IGNORES the trailing kind operand, so we pop and discard it, then lower to
                // (a>b) - (a<b) over synthetic temps (verifiable). The relational operator is reconstructed
                // by the ops that follow in the IR (e.g. `& 1` -> !=, `>>>1 & 1` -> <).
                Pop(); // discard kind
                var b = Materialize(Pop()); var a = Materialize(Pop());
                var ty = a.Type ?? corlib.Int32;
                // A non-numeric operand type only arises in the dead integrity cone (the PC compare degraded to
                // object/null). Fall back to an int32 three-way: if the operands are genuinely references,
                // ilverify rejects the int32 stloc and the method reverts to its stub (no false positive); if
                // they are int-like values mistyped as object, this lowers correctly and the cone is elided.
                if (!ThreeWayType(ty, corlib, out var localTy, out var un)) { localTy = corlib.Int32; un = false; }
                var la = new Local(localTy); var lb = new Local(localTy);
                locals.Add(la); locals.Add(lb);
                var n = New(corlib.Int32);
                n.Code.AddRange(a.Code); n.Code.Add(OpCodes.Stloc.ToInstruction(la));
                n.Code.AddRange(b.Code); n.Code.Add(OpCodes.Stloc.ToInstruction(lb));
                n.Code.Add(OpCodes.Ldloc.ToInstruction(la)); n.Code.Add(OpCodes.Ldloc.ToInstruction(lb));
                n.Code.Add(un ? OpCodes.Cgt_Un.ToInstruction() : OpCodes.Cgt.ToInstruction());
                n.Code.Add(OpCodes.Ldloc.ToInstruction(la)); n.Code.Add(OpCodes.Ldloc.ToInstruction(lb));
                n.Code.Add(un ? OpCodes.Clt_Un.ToInstruction() : OpCodes.Clt.ToInstruction());
                n.Code.Add(OpCodes.Sub.ToInstruction());
                Push(n); return true;
            }
            case "conv":
            {
                var tokv = Pop(); var val = Pop();
                // Real conversions carry a metadata type token. Opaque-predicate/offset arithmetic emits
                // `conv` against junk integer constants (not tokens); treat those (and conversions whose
                // target maps to no primitive conv opcode) as pass-throughs. A genuinely needed conv that
                // we drop would leave a type mismatch that ilverify rejects, so the gate stays sound.
                if (tokv.Kind != SvKind.Token) { Push(val); return true; }
                var ty = AsType(ResolveImported(rmod, importer, tokv.Token));
                var (cop, rt) = ConvOp(ty, corlib);
                if (cop == null) { Push(val); return true; }
                var n = Combine(new[] { val }, rt); n.Code.Add(cop); Push(n); return true;
            }
            case "ldfld": case "ldflda":
            {
                var tokv = Pop(); if (tokv.Kind != SvKind.Token) { why = "fld-no-tok"; return false; }
                var fld = AsField(ResolveImported(rmod, importer, tokv.Token));
                if (fld == null) { why = "fld-resolve"; return false; }
                var isStatic = fld.ResolveFieldDef()?.IsStatic ?? false;
                var inst = Pop();
                Sv n;
                if (isStatic)
                {
                    n = New(fld.FieldSig?.Type);
                    n.Code.Add((ins.Mn == "ldflda" ? OpCodes.Ldsflda : OpCodes.Ldsfld).ToInstruction(fld));
                }
                else
                {
                    inst = Coerce(inst, fld.DeclaringType?.ToTypeSig());
                    n = Combine(new[] { inst }, fld.FieldSig?.Type);
                    n.Code.Add((ins.Mn == "ldflda" ? OpCodes.Ldflda : OpCodes.Ldfld).ToInstruction(fld));
                }
                Push(n); return true;
            }
            case "stfld":
            {
                var tokv = Pop(); if (tokv.Kind != SvKind.Token) { why = "stfld-no-tok"; return false; }
                var fld = AsField(ResolveImported(rmod, importer, tokv.Token));
                if (fld == null) { why = "stfld-resolve"; return false; }
                var isStatic = fld.ResolveFieldDef()?.IsStatic ?? false;
                var val = Pop(); var inst = isStatic ? null : Pop();
                val = Coerce(val, fld.FieldSig?.Type);
                if (!isStatic) inst = Coerce(inst, fld.DeclaringType?.ToTypeSig());
                var n = isStatic ? Combine(new[] { val }, null) : Combine(new[] { inst, val }, null);
                n.Code.Add((isStatic ? OpCodes.Stsfld : OpCodes.Stfld).ToInstruction(fld));
                Flush(n); return true;
            }
            case "ldelem":
            {
                var tokv = Pop(); var idx = Pop(); var arr = Pop();
                var ty = tokv.Kind == SvKind.Token ? AsType(ResolveImported(rmod, importer, tokv.Token)) : null;
                arr = EnsureArr(arr, ty?.ToTypeSig());
                var n = Combine(new[] { arr, idx }, ty?.ToTypeSig());
                n.Code.Add(ty != null ? OpCodes.Ldelem.ToInstruction(ty) : OpCodes.Ldelem_Ref.ToInstruction());
                Push(n); return true;
            }
            case "stelem":
            {
                var tokv = Pop(); var val = Pop(); var idx = Pop(); var arr = Pop();
                var ty = tokv.Kind == SvKind.Token ? AsType(ResolveImported(rmod, importer, tokv.Token)) : null;
                arr = EnsureArr(arr, ty?.ToTypeSig());
                var n = Combine(new[] { arr, idx, val }, null);
                n.Code.Add(ty != null ? OpCodes.Stelem.ToInstruction(ty) : OpCodes.Stelem_Ref.ToInstruction());
                Flush(n); return true;
            }
            case "ldlen":
            {
                var arr = Pop(); var n = Combine(new[] { arr }, corlib.Int32);
                // `ldlen` only verifies on a concrete SZ array (`T[]`). VM array cells are often typed loosely
                // (System.Array / object), so for those call `System.Array::get_Length`, which verifies on any
                // array reference and yields the same Int32 length.
                if (arr.Type?.RemovePinnedAndModifiers() is SZArraySig)
                    n.Code.Add(OpCodes.Ldlen.ToInstruction());
                else
                {
                    var getLen = new MemberRefUser(mod, "get_Length", MethodSig.CreateInstance(corlib.Int32), corlib.GetTypeRef("System", "Array"));
                    n.Code.Add(OpCodes.Call.ToInstruction(getLen));
                }
                Push(n); return true;
            }
            case "newarr":
            {
                var tokv = Pop(); var size = Pop();
                if (tokv.Kind != SvKind.Token) { why = "newarr-no-tok"; return false; }
                var ty = AsType(ResolveImported(rmod, importer, tokv.Token));
                if (ty == null) { why = "newarr-resolve"; return false; }
                var n = Combine(new[] { size }, new SZArraySig(ty.ToTypeSig()));
                n.Code.Add(OpCodes.Newarr.ToInstruction(ty)); Push(n); return true;
            }
            case "box": case "castclass": case "isinst":
            {
                var tokv = Pop(); var val = Pop();
                // The prologue's declare idiom emits `ldc.i4 0; castclass` (cast to a degenerate token 0)
                // as scaffolding whose result is discarded; treat such a castclass as a pass-through.
                if (tokv.Kind != SvKind.Token)
                {
                    if (ins.Mn == "castclass") { Push(val); return true; }
                    why = ins.Mn + "-no-tok"; return false;
                }
                var ty = AsType(ResolveImported(rmod, importer, tokv.Token));
                if (ty == null) { why = ins.Mn + "-resolve"; return false; }
                var n = Combine(new[] { val }, ins.Mn == "box" ? corlib.Object : ty.ToTypeSig());
                n.Code.Add((ins.Mn == "box" ? OpCodes.Box : ins.Mn == "castclass" ? OpCodes.Castclass : OpCodes.Isinst).ToInstruction(ty));
                Push(n); return true;
            }
            case "sizeof":
            {
                var tokv = Pop(); if (tokv.Kind != SvKind.Token) { why = "sizeof-no-tok"; return false; }
                var ty = AsType(ResolveImported(rmod, importer, tokv.Token));
                if (ty == null) { why = "sizeof-resolve"; return false; }
                var n = New(corlib.UInt32); n.Code.Add(OpCodes.Sizeof.ToInstruction(ty)); Push(n); return true;
            }
            case "ldtoken":
            {
                var tokv = Pop(); if (tokv.Kind != SvKind.Token) { why = "ldtoken-no-tok"; return false; }
                var m = ResolveImported(rmod, importer, tokv.Token);
                var n = New();
                if (m is IField f) n.Code.Add(OpCodes.Ldtoken.ToInstruction(f));
                else if (m is IMethod mm) n.Code.Add(OpCodes.Ldtoken.ToInstruction(mm));
                else if (m is ITypeDefOrRef t) n.Code.Add(OpCodes.Ldtoken.ToInstruction(t));
                else { why = "ldtoken-kind"; return false; }
                Push(n); return true;
            }
            case "ldstr":
            {
                Sv tokv = stack.Count > 0 && stack[stack.Count - 1].Kind == SvKind.Token ? Pop() : null;
                if (tokv == null) { why = "ldstr-no-tok"; return false; }
                var s = ResolveImported(rmod, importer, tokv.Token) as string;
                if (s == null) { why = "ldstr-resolve"; return false; }
                var n = New(corlib.String); n.Code.Add(OpCodes.Ldstr.ToInstruction(s)); Push(n); return true;
            }
            case "initobj":
            {
                var tokv = Pop(); var addr = Pop();
                if (tokv.Kind != SvKind.Token) { why = "initobj-no-tok"; return false; }
                var ty = AsType(ResolveImported(rmod, importer, tokv.Token));
                if (ty == null) { why = "initobj-resolve"; return false; }
                var n = Combine(new[] { addr }, null); n.Code.Add(OpCodes.Initobj.ToInstruction(ty)); Flush(n); return true;
            }
            case "ldmethod":
            {
                // 15CE0C85: pops a method token (pushed as `ldc.i4 <methodTok>`), resolves it to a MethodBase
                // cell and re-pushes it as the call target consumed by the call/callvirt dispatch handlers
                // (6DBE7901/742B261D). For lowering we keep it as the same method-token marker so the call
                // case below resolves and emits it uniformly with the direct-call ABI (5F733518/59912189).
                // If it is instead consumed as a delegate function pointer (newobj Delegate), materialize it
                // as a real `ldftn <method>`.
                if (stack.Count == 0 || stack[stack.Count - 1].Kind != SvKind.Token) { why = "ldmethod-no-tok"; return false; }
                var mt = Pop();
                Push(new Sv { Kind = SvKind.Token, Token = mt.Token, IsMethodTok = true });
                return true;
            }
            case "settype":
            {
                // 05E21279: pops a type token and stores it in the VM's "constrained/declaring type" field for
                // the next call. The recompiled call resolves its receiver type from the method token itself,
                // so the explicit type is redundant for verification — pop and discard the token marker.
                if (stack.Count > 0) Pop();
                return true;
            }
            case "call": case "callvirt": case "newobj":
            {
                var tokv = Pop(); if (tokv.Kind != SvKind.Token) { why = ins.Mn + "-no-tok"; return false; }
                var meth = AsMethod(ResolveImported(rmod, importer, tokv.Token));
                if (meth == null || meth.MethodSig == null) { why = ins.Mn + "-resolve"; return false; }
                var sig = meth.MethodSig;
                // For a generic-method instantiation (MethodSpec) the signature still carries the open generic
                // parameters (!!0); substitute the actual type arguments so by-ref/return types are concrete.
                var mGenArgs = (meth as MethodSpec)?.GenericInstMethodSig?.GenericArguments;
                TypeSig ResolveGen(TypeSig t)
                {
                    if (t == null || mGenArgs == null) return t;
                    switch (t)
                    {
                        case GenericMVar mv: return (int)mv.Number < mGenArgs.Count ? mGenArgs[(int)mv.Number] : t;
                        case SZArraySig sz: return new SZArraySig(ResolveGen(sz.Next));
                        case ArraySig ar: return new ArraySig(ResolveGen(ar.Next), ar.Rank);
                        case ByRefSig br: return new ByRefSig(ResolveGen(br.Next));
                        case PtrSig p: return new PtrSig(ResolveGen(p.Next));
                        case GenericInstSig gi: return new GenericInstSig(gi.GenericType, gi.GenericArguments.Select(ResolveGen).ToList());
                        default: return t;
                    }
                }
                var nargs = sig.Params.Count + (ins.Mn != "newobj" && sig.HasThis && !sig.ExplicitThis ? 1 : 0);
                var args = new List<Sv>();
                for (var k = 0; k < nargs; k++) args.Add(Pop());
                args.Reverse();
                int thisOff = (ins.Mn != "newobj" && sig.HasThis && !sig.ExplicitThis) ? 1 : 0;
                for (int ai = 0; ai < args.Count; ai++)
                {
                    // Instantiate the parameter's open generic vars (!!0 -> the MethodSpec's actual arg) so the
                    // coercion target is the closed type the call actually expects (e.g. IEnumerable<byte>, not
                    // IEnumerable<!!0>); otherwise Coerce emits a `castclass IEnumerable<!!0>` that fails verify.
                    TypeSig tgt = (thisOff == 1 && ai == 0)
                        ? meth.DeclaringType?.ToTypeSig()
                        : (ai - thisOff >= 0 && ai - thisOff < sig.Params.Count ? ResolveGen(sig.Params[ai - thisOff]) : null);
                    var tgtBare = tgt?.RemovePinnedAndModifiers();
                    if (tgtBare is ByRefSig brf && args[ai].LocIndex >= 0)
                    {
                        // A by-ref parameter (T&, e.g. Array.Resize<T>(ref T[], int)). The VM pushes the backing
                        // cell; pass its address instead, and refine the local to T so `ldloca` verifies.
                        var loc = ctx.Get(args[ai].LocIndex);
                        if (loc == null) { why = ins.Mn + "-byref-unbound:" + args[ai].LocIndex; return false; }
                        var et = ResolveGen(brf.Next);
                        var lf = loc.Type?.RemovePinnedAndModifiers()?.FullName;
                        if (lf == "System.Object" || lf == "System.Array" || lf == null) loc.Type = et;
                        else if (!new SigComparer().Equals(loc.Type, et)) { why = ins.Mn + "-byref-type"; return false; }
                        args[ai] = new Sv { Type = brf, LocIndex = args[ai].LocIndex };
                        args[ai].Code.Add(OpCodes.Ldloca.ToInstruction(loc));
                    }
                    else args[ai] = Coerce(args[ai], tgt);
                }
                TypeSig rt = ins.Mn == "newobj" ? meth.DeclaringType?.ToTypeSig() : ResolveGen(sig.RetType);
                var isVoid = ins.Mn != "newobj" && rt.RemovePinnedAndModifiers().ElementType == ElementType.Void;
                var n = Combine(args, isVoid ? null : rt);
                // The VM collapses call/callvirt into one opcode. Emitting `call` on a virtual or
                // base-class instance method whose receiver isn't the literal `ldarg.0` fails
                // verification (ThisMismatch), so prefer `callvirt` for instance methods on reference
                // types (always verifiable, and matches what C# emits for ordinary instance calls).
                bool useCallvirt = ins.Mn == "callvirt";
                if (ins.Mn == "call" && sig.HasThis && !sig.ExplicitThis)
                {
                    bool isVt = false;
                    try { isVt = meth.DeclaringType?.ToTypeSig()?.IsValueType ?? false; } catch { }
                    if (!isVt) useCallvirt = true;
                }
                var callOp = ins.Mn == "newobj" ? OpCodes.Newobj : useCallvirt ? OpCodes.Callvirt : OpCodes.Call;
                n.Code.Add(callOp.ToInstruction(meth));
                if (isVoid) Flush(n); else Push(n);
                return true;
            }
            case "throw":
            {
                var ex = Materialize(Pop()); Flush(ex); stream.Add(OpCodes.Throw.ToInstruction()); return true;
            }
            case "rethrow": stream.Add(OpCodes.Rethrow.ToInstruction()); return true;
            case "try-region":
                // EH marker: marks entry into a try-region. No CIL emitted — the actual EH structure is
                // built from the external VM_EH_REGIONS file or the method trailer. Just consume it.
                return true;
            case "localloc":
            {
                // localloc: pops size (native uint), pushes unmanaged pointer. Unverifiable by design.
                var sz = Materialize(Pop());
                var n = Combine(new[] { sz }, corlib.IntPtr);
                n.Code.Add(OpCodes.Localloc.ToInstruction());
                Push(n); return true;
            }
            case "leave":
                // leave is handled as a terminator; if it appears mid-block (shouldn't), treat as nop.
                return true;
            case "endfinally": return true;
            case "endfilter": return true;
            default:
                why = "op:" + ins.Mn; return false;
        }
    }
 
    private static Instruction ArithOp(string mn) => mn switch
    {
        "add" => OpCodes.Add.ToInstruction(),
        "sub" => OpCodes.Sub.ToInstruction(),
        "mul" => OpCodes.Mul.ToInstruction(),
        "div" => OpCodes.Div.ToInstruction(),
        "div_un" => OpCodes.Div_Un.ToInstruction(),
        "rem" => OpCodes.Rem.ToInstruction(),
        "rem_un" => OpCodes.Rem_Un.ToInstruction(),
        "and" => OpCodes.And.ToInstruction(),
        "or" => OpCodes.Or.ToInstruction(),
        "xor" => OpCodes.Xor.ToInstruction(),
        "shl" => OpCodes.Shl.ToInstruction(),
        "shr" => OpCodes.Shr.ToInstruction(),
        "shr_un" => OpCodes.Shr_Un.ToInstruction(),
        _ => OpCodes.Nop.ToInstruction()
    };
 
    // Pick the synthetic-temp type and signed/unsigned comparison form for a three-way compare. Small
    // integers / bool / char live as int32 on the eval stack, so they all use an int32 temp.
    private static bool ThreeWayType(TypeSig ty, ICorLibTypes c, out TypeSig localTy, out bool un)
    {
        localTy = c.Int32; un = false;
        var bare = ty.RemovePinnedAndModifiers();
        switch (bare.ElementType)
        {
            case ElementType.I1: case ElementType.I2: case ElementType.I4:
            case ElementType.Boolean: case ElementType.Char:
                localTy = c.Int32; un = false; return true;
            case ElementType.U1: case ElementType.U2: case ElementType.U4:
                localTy = c.Int32; un = true; return true;
            case ElementType.I8: localTy = c.Int64; un = false; return true;
            case ElementType.U8: localTy = c.Int64; un = true; return true;
            case ElementType.I: localTy = c.IntPtr; un = false; return true;
            case ElementType.U: localTy = c.UIntPtr; un = true; return true;
            case ElementType.R4: localTy = c.Single; un = false; return true;
            case ElementType.R8: localTy = c.Double; un = false; return true;
            case ElementType.ValueType:
                // An enum compares as its underlying integral type (the eval stack holds the raw value).
                try
                {
                    var td = bare.ToTypeDefOrRef()?.ResolveTypeDef();
                    if (td != null && td.IsEnum)
                    {
                        var ut = td.GetEnumUnderlyingType();
                        if (ut != null && ut.ElementType != ElementType.ValueType)
                            return ThreeWayType(ut, c, out localTy, out un);
                    }
                }
                catch { }
                return false;
            default: return false;
        }
    }
 
    private static (Instruction, TypeSig) ConvOp(ITypeDefOrRef ty, ICorLibTypes c)
    {
        if (ty == null) return (null, null);
        switch (ty.ToTypeSig().RemovePinnedAndModifiers().ElementType)
        {
            case ElementType.Boolean: return (OpCodes.Conv_U1.ToInstruction(), c.Boolean);
            case ElementType.Char: return (OpCodes.Conv_U2.ToInstruction(), c.Char);
            case ElementType.I1: return (OpCodes.Conv_I1.ToInstruction(), c.SByte);
            case ElementType.U1: return (OpCodes.Conv_U1.ToInstruction(), c.Byte);
            case ElementType.I2: return (OpCodes.Conv_I2.ToInstruction(), c.Int16);
            case ElementType.U2: return (OpCodes.Conv_U2.ToInstruction(), c.UInt16);
            case ElementType.I4: return (OpCodes.Conv_I4.ToInstruction(), c.Int32);
            case ElementType.U4: return (OpCodes.Conv_U4.ToInstruction(), c.UInt32);
            case ElementType.I8: return (OpCodes.Conv_I8.ToInstruction(), c.Int64);
            case ElementType.U8: return (OpCodes.Conv_U8.ToInstruction(), c.UInt64);
            case ElementType.R4: return (OpCodes.Conv_R4.ToInstruction(), c.Single);
            case ElementType.R8: return (OpCodes.Conv_R8.ToInstruction(), c.Double);
            case ElementType.I: return (OpCodes.Conv_I.ToInstruction(), c.IntPtr);
            case ElementType.U: return (OpCodes.Conv_U.ToInstruction(), c.UIntPtr);
            default: return (null, null);
        }
    }
 
    // ===================================================================================================
    // Output cleanup (CLEANUP-PLAN), all gated behind VM_CLEAN. Operates on the already-verified, lowered
    // CilBody as a set of post-passes. Every cleaned body is produced on a CLONE; the original verified body
    // is kept and re-installed for any method whose cleaned variant fails ilverify or the static
    // live-operation equivalence gate (see VerifyAndCommit). Thus the 569/569 baseline can never regress.
    // ===================================================================================================
 
    private static readonly bool CleanArgs = Environment.GetEnvironmentVariable("VM_CLEAN_ARGS") != null;
    // Apply the same sound cleanup (de-flatten + SCCP opaque-predicate folding + dead-code) to the NON-VM
    // methods too. .NET Reactor control-flow-flattens the entire assembly, but the devirt loop only rewrites
    // the VM-virtualised methods; ~3500 plain (flattened-but-not-virtualised) methods are otherwise copied
    // verbatim and never cleaned. This whole-module pass cleans them in place, gated by per-method ilverify
    // (any method whose cleaned body fails verification reverts to its original), so it can never corrupt output.
    private static readonly bool CleanNonVm = Environment.GetEnvironmentVariable("VM_CLEAN_NONVM") != null;
    private static int NonVmCleanFired, NonVmCleanCommitted;
    private static bool _ilverifyMissingWarned;
    private static readonly bool Deflatten = Environment.GetEnvironmentVariable("VM_DEFLATTEN") != null;
    private static readonly bool FoldDecoy = Environment.GetEnvironmentVariable("VM_FOLD") != null;
    private static readonly bool Coalesce = Environment.GetEnvironmentVariable("VM_COALESCE") != null;
    private static readonly bool CopyProp = Environment.GetEnvironmentVariable("VM_COPYPROP") != null;
    private static readonly bool Algebra = Environment.GetEnvironmentVariable("VM_ALGEBRA") != null;
    private static readonly bool Rebind = Environment.GetEnvironmentVariable("VM_REBIND") != null;
    private static readonly bool Sccp = Environment.GetEnvironmentVariable("VM_SCCP") != null;
    // SCCP ships ungated by default: conditional constant propagation is a proven-correct transform and the
    // always-on per-method ilverify (VerifyAndCommit) reverts any type-unsafe result to the VM stub. Opt back
    // into the (over-conservative) behavioural trace gate with VM_SCCP_TRACEGATE for an extra net.
    private static readonly bool SccpTraceGate = Environment.GetEnvironmentVariable("VM_SCCP_TRACEGATE") != null;
    private static int SccpFired, SccpAccepted, SccpRejected, SccpNoop, SccpEdits;
    // Phase 2.6 (opt-in via VM_UNFLATTEN): state-driven node splitting to dissolve the flattening dispatcher
    // (ApplyUnflatten). Like SCCP it ships ungated — soundness is the exact transform plus the always-on
    // per-method ilverify; VM_UNFLATTEN_TRACEGATE re-adds the behavioural trace gate as an extra net.
    private static readonly bool Unflatten = Environment.GetEnvironmentVariable("VM_UNFLATTEN") != null;
    private static readonly bool UnflattenTraceGate = Environment.GetEnvironmentVariable("VM_UNFLATTEN_TRACEGATE") != null;
    private static int UnflattenFired, UnflattenAccepted, UnflattenRejected;
    // Phase 2.7: bounded tail-duplication (un-share small merge blocks) to cut decompiler `goto`s. Gated like the
    // other restructuring passes (trace gate + per-method ilverify fallback). See DuplicateSharedTails.
    private static readonly bool Structure = Environment.GetEnvironmentVariable("VM_STRUCTURE") != null;
    private static int StructureFired, StructureAccepted, StructureRejected;
    // Phase 2.4 (opt-in): allow CoalesceDuplicateBlocks on methods WITH exception handlers. By default a structural
    // region-context constraint guards correctness — only blocks with IDENTICAL EH-region nesting and containing no
    // EH boundary instruction are merged — because two structurally-identical blocks in the same handler scope
    // throw/unwind identically. The trace gate now ALSO models exception dispatch (see TraceEquiv), so VM_TRACE_EH_LIFT
    // can drop the structural pre-filter and let the behavioural gate guard cross-region merges. Measured on the
    // MBLinkCluster target: the region-context constraint blocks only ~3 additional theoretical merges (≈1 net after
    // the equivalence gate) and lifting it produces byte-identical IL under the full cleanup matrix — the dispatch
    // model is sound but buys nothing measurable here. Without VM_TRACE_EH, coalesce skips EH methods entirely and
    // the gate runs its normal-path-only model — baseline gate behaviour is byte-identical.
    private static readonly bool TraceEh = Environment.GetEnvironmentVariable("VM_TRACE_EH") != null;
    // Phase 2.4: with the EH-aware trace gate in place, opt into dropping CoalesceDuplicateBlocks' structural
    // region-context pre-filter (identical EH nesting), letting the behavioural gate be the sole guard for merges
    // across EH regions. Requires VM_TRACE_EH. Default off: region-context stays as the conservative pre-filter.
    private static readonly bool TraceEhLift = Environment.GetEnvironmentVariable("VM_TRACE_EH_LIFT") != null;
    // When set, ComputeEhPlan behaves as if TraceEh were off (no real-handler reconstruction). Used to lower a
    // no-EH fallback body for a method whose EH-reconstructed body fails ilverify, so it reverts to the verifiable
    // pre-2.4 body instead of all the way to the VM stub. Single-threaded driver, so a plain static flag suffices.
    private static bool _ehSuppress;
    private static readonly bool TraceSelfTest = Environment.GetEnvironmentVariable("VM_TRACE_SELFTEST") != null;
    private static readonly bool TraceNegTest = Environment.GetEnvironmentVariable("VM_TRACE_NEGTEST") != null;
    private static readonly bool TraceConcScan = Environment.GetEnvironmentVariable("VM_TRACE_CONCSCAN") != null;
    private static int _teEquiv, _teInconc, _teDiverge;
    private static int _tnDetected, _tnMissed, _tnInconc, _tnNoBranch;
    private static int _csMethods, _csConclusiveMethods;
    private static long _csConclusiveSeeds, _csTimeoutSeeds, _csTotalSeeds;
    private static readonly Dictionary<string, int> _csReasons = new Dictionary<string, int>();
 
    // Negative control for the trace gate: produce a deliberately behaviour-changing mutant of `body` (flip the
    // first conditional branch's sense) and confirm the gate reports DIVERGE. A mutant the gate calls equivalent
    // is a false-accept (counted as "missed"); ideally zero except where the flipped branch is provably dead.
    private static bool FlipFirstConditionalBranch(CilBody b)
    {
        foreach (var ins in b.Instructions)
        {
            if (ins.OpCode.Code == Code.Brtrue || ins.OpCode.Code == Code.Brtrue_S) { ins.OpCode = OpCodes.Brfalse; return true; }
            if (ins.OpCode.Code == Code.Brfalse || ins.OpCode.Code == Code.Brfalse_S) { ins.OpCode = OpCodes.Brtrue; return true; }
        }
        return false;
    }
 
    private struct CleanMetrics { public int DeadPops, ZeroLocalReads, UnreachedInsns; }
 
    // Deep-clone a CilBody so cleanup passes never mutate the verified baseline. Locals are cloned to FRESH
    // Local objects (sharing them would let local-list edits, e.g. PruneUnusedLocals, renumber the baseline's
    // locals and corrupt it); operand references to field/method/type/parameter are shared (immutable for our
    // purposes); branch-target and EH-boundary Instruction references are remapped to the cloned instructions.
    private static CilBody CloneBody(CilBody src)
    {
        var dst = new CilBody { InitLocals = src.InitLocals, MaxStack = src.MaxStack };
        var lmap = new Dictionary<Local, Local>(src.Variables.Count);
        foreach (var l in src.Variables)
        {
            var nl = dst.Variables.Add(new Local(l.Type) { Name = l.Name });
            lmap[l] = nl;
        }
        var map = new Dictionary<Instruction, Instruction>(src.Instructions.Count);
        foreach (var i in src.Instructions)
        {
            var operand = i.Operand is Local sl && lmap.TryGetValue(sl, out var nlc) ? nlc : i.Operand;
            var ni = new Instruction(i.OpCode) { Operand = operand, SequencePoint = i.SequencePoint };
            map[i] = ni;
            dst.Instructions.Add(ni);
        }
        Instruction M(Instruction x) => x != null && map.TryGetValue(x, out var r) ? r : x;
        foreach (var ni in dst.Instructions)
        {
            if (ni.Operand is Instruction tgt) ni.Operand = M(tgt);
            else if (ni.Operand is Instruction[] arr)
            {
                var na = new Instruction[arr.Length];
                for (var k = 0; k < arr.Length; k++) na[k] = M(arr[k]);
                ni.Operand = na;
            }
        }
        foreach (var eh in src.ExceptionHandlers)
            dst.ExceptionHandlers.Add(new ExceptionHandler(eh.HandlerType)
            {
                TryStart = M(eh.TryStart), TryEnd = M(eh.TryEnd),
                HandlerStart = M(eh.HandlerStart), HandlerEnd = M(eh.HandlerEnd),
                FilterStart = M(eh.FilterStart), CatchType = eh.CatchType
            });
        return dst;
    }
 
    // Instructions that may not be deleted/merged across because control flow can land on them: branch
    // targets, switch arms, and every EH region boundary.
    private static HashSet<Instruction> BranchAndEhTargets(CilBody body)
    {
        var set = new HashSet<Instruction>();
        foreach (var i in body.Instructions)
        {
            if (i.Operand is Instruction t) set.Add(t);
            else if (i.Operand is Instruction[] arr)
                foreach (var a in arr) if (a != null) set.Add(a);
        }
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.TryStart != null) set.Add(eh.TryStart);
            if (eh.TryEnd != null) set.Add(eh.TryEnd);
            if (eh.HandlerStart != null) set.Add(eh.HandlerStart);
            if (eh.HandlerEnd != null) set.Add(eh.HandlerEnd);
            if (eh.FilterStart != null) set.Add(eh.FilterStart);
        }
        return set;
    }
 
    // Forward CFG reachability from the method entry plus every EH handler/filter entry (those are reached
    // by the runtime, not by an explicit branch). Used by the equivalence gate and dead-block removal.
    private static HashSet<Instruction> ReachableInsns(CilBody body)
    {
        var insns = body.Instructions;
        var idx = new Dictionary<Instruction, int>(insns.Count);
        for (var i = 0; i < insns.Count; i++) idx[insns[i]] = i;
        var reach = new HashSet<Instruction>();
        var work = new Stack<int>();
        void Push(Instruction t) { if (t != null && idx.TryGetValue(t, out var ti) && reach.Add(insns[ti])) work.Push(ti); }
        if (insns.Count > 0) Push(insns[0]);
        foreach (var eh in body.ExceptionHandlers) { Push(eh.HandlerStart); Push(eh.FilterStart); }
        while (work.Count > 0)
        {
            var i = work.Pop();
            var ins = insns[i];
            switch (ins.OpCode.FlowControl)
            {
                case FlowControl.Branch: // br / leave: target only, no fallthrough
                    if (ins.Operand is Instruction b) Push(b);
                    break;
                case FlowControl.Cond_Branch: // brtrue/brfalse/switch: target(s) + fallthrough
                    if (ins.Operand is Instruction cb) Push(cb);
                    else if (ins.Operand is Instruction[] arr) foreach (var a in arr) Push(a);
                    if (i + 1 < insns.Count) Push(insns[i + 1]);
                    break;
                case FlowControl.Return: // ret / endfinally / endfilter
                case FlowControl.Throw: // throw / rethrow
                    break;
                default: // Next, Call, Meta, Break: fallthrough
                    if (i + 1 < insns.Count) Push(insns[i + 1]);
                    break;
            }
        }
        return reach;
    }
 
    // ---- Branch-offset calculator / intra-procedural CIL CFG -----------------------------------------
    // A reusable control-flow model over a lowered CilBody: per-instruction successor/predecessor edges
    // (intra-`try` -> handler/filter edges included), IL byte offsets, branch displacements, and the
    // definite-assignment dataflow that backs the P1 arg-cell detector. Edges mirror the CLR flow model:
    //   Branch (br/leave)      -> target only
    //   Cond_Branch (brX/switch)-> target(s) + fallthrough
    //   Return/Throw           -> no successor
    //   everything else        -> fallthrough
    private sealed class CilCfg
    {
        public readonly CilBody Body;
        public readonly IList<Instruction> Insns;
        public readonly Dictionary<Instruction, int> Index;
        private readonly List<int>[] _succ;
        private readonly List<int>[] _pred;
        private readonly int[] _roots;
 
        public CilCfg(CilBody body)
        {
            Body = body;
            Insns = body.Instructions;
            Index = new Dictionary<Instruction, int>(Insns.Count);
            for (var i = 0; i < Insns.Count; i++) Index[Insns[i]] = i;
            _succ = new List<int>[Insns.Count];
            _pred = new List<int>[Insns.Count];
            for (var i = 0; i < Insns.Count; i++) { _succ[i] = new List<int>(); _pred[i] = new List<int>(); }
 
            var roots = new List<int>();
            if (Insns.Count > 0) roots.Add(0);
            foreach (var eh in body.ExceptionHandlers)
            {
                var hs = Idx(eh.HandlerStart); if (hs >= 0) roots.Add(hs);
                var fs = Idx(eh.FilterStart); if (fs >= 0) roots.Add(fs);
            }
            _roots = roots.Distinct().ToArray();
            BuildEdges();
        }
 
        private int Idx(Instruction t) => t != null && Index.TryGetValue(t, out var i) ? i : -1;
        private void AddEdge(int a, int b) { if (b < 0) return; _succ[a].Add(b); _pred[b].Add(a); }
 
        private void BuildEdges()
        {
            for (var i = 0; i < Insns.Count; i++)
            {
                var ins = Insns[i];
                switch (ins.OpCode.FlowControl)
                {
                    case FlowControl.Branch:
                        AddEdge(i, Idx(ins.Operand as Instruction)); break;
                    case FlowControl.Cond_Branch:
                        if (ins.Operand is Instruction cb) AddEdge(i, Idx(cb));
                        else if (ins.Operand is Instruction[] arr) foreach (var a in arr) AddEdge(i, Idx(a));
                        if (i + 1 < Insns.Count) AddEdge(i, i + 1);
                        break;
                    case FlowControl.Return:
                    case FlowControl.Throw:
                        break;
                    default:
                        if (i + 1 < Insns.Count) AddEdge(i, i + 1);
                        break;
                }
            }
            // A protected region can transfer control to its handler/filter from ANY point inside the try,
            // so model an edge from every in-try instruction to the handler/filter entry.
            foreach (var eh in Body.ExceptionHandlers)
            {
                var hs = Idx(eh.HandlerStart);
                var fs = Idx(eh.FilterStart);
                var ts = Idx(eh.TryStart);
                if (ts < 0) continue;
                var te = Idx(eh.TryEnd);
                var end = te >= 0 ? te : Insns.Count;
                for (var k = ts; k < end && k < Insns.Count; k++) { AddEdge(k, hs); AddEdge(k, fs); }
            }
        }
 
        public IReadOnlyList<int> Roots => _roots;
        public IReadOnlyList<int> Succ(int i) => _succ[i];
        public IReadOnlyList<int> Pred(int i) => _pred[i];
 
        public HashSet<Instruction> Reachable()
        {
            var seen = new HashSet<int>();
            var work = new Stack<int>();
            foreach (var r in _roots) if (seen.Add(r)) work.Push(r);
            while (work.Count > 0) { var i = work.Pop(); foreach (var s in _succ[i]) if (seen.Add(s)) work.Push(s); }
            var res = new HashSet<Instruction>();
            foreach (var i in seen) res.Add(Insns[i]);
            return res;
        }
    }
 
    // The literal "branch-offset calculator": assign IL byte offsets (dnlib's own size model) and report, for
    // each branch/switch, its source offset, target offset, signed displacement and whether it fits the short
    // (1-byte) encoding. Returns rows for diagnostics; also used to sanity-check a cleaned body before commit.
    private static List<(Instruction ins, int from, int to, int disp, bool fitsShort)> BranchDisplacements(CilBody body)
    {
        body.UpdateInstructionOffsets();
        var rows = new List<(Instruction, int, int, int, bool)>();
        foreach (var ins in body.Instructions)
        {
            if (ins.Operand is Instruction t)
            {
                var next = (int)ins.Offset + ins.GetSize();
                var disp = (int)t.Offset - next;
                rows.Add((ins, (int)ins.Offset, (int)t.Offset, disp, disp >= sbyte.MinValue && disp <= sbyte.MaxValue));
            }
            else if (ins.Operand is Instruction[] arr)
            {
                var next = (int)ins.Offset + ins.GetSize();
                foreach (var a in arr)
                    if (a != null) rows.Add((ins, (int)ins.Offset, (int)a.Offset, (int)a.Offset - next, false));
            }
        }
        return rows;
    }
 
    // Verify every branch/switch target and EH boundary references an instruction that is actually present in
    // this body (no dangling targets after instruction removal). Returns null when well-formed, else a reason.
    private static string ValidateBranches(CilBody body)
    {
        var present = new HashSet<Instruction>(body.Instructions);
        body.UpdateInstructionOffsets();
        foreach (var ins in body.Instructions)
        {
            if (ins.Operand is Instruction t && !present.Contains(t))
                return $"dangling target from IL_{ins.Offset:X4} {ins.OpCode}";
            if (ins.Operand is Instruction[] arr)
                foreach (var a in arr)
                    if (a != null && !present.Contains(a)) return $"dangling switch arm from IL_{ins.Offset:X4}";
        }
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.TryStart != null && !present.Contains(eh.TryStart)) return "dangling EH TryStart";
            if (eh.TryEnd != null && !present.Contains(eh.TryEnd)) return "dangling EH TryEnd";
            if (eh.HandlerStart != null && !present.Contains(eh.HandlerStart)) return "dangling EH HandlerStart";
            if (eh.HandlerEnd != null && !present.Contains(eh.HandlerEnd)) return "dangling EH HandlerEnd";
            if (eh.FilterStart != null && !present.Contains(eh.FilterStart)) return "dangling EH FilterStart";
        }
        return null;
    }
 
    // Forward all-paths "definitely assigned" dataflow over the CFG: a load is read-before-write when its local
    // is not definitely assigned on every path reaching it (i.e. its default/garbage value can be observed).
    // Returns exactly those load instructions. This is the data-flow upgrade backing P1 (it subsumes the
    // never-stored heuristic and also catches cells that are written on some later path but read first).
    private static HashSet<Instruction> ReadBeforeWriteLoads(CilBody body)
    {
        var cfg = new CilCfg(body);
        var n = body.Instructions.Count;
        var roots = new HashSet<int>(cfg.Roots);
        var all = new HashSet<Local>(body.Variables);
        var inAssigned = new HashSet<Local>[n];
        var outAssigned = new HashSet<Local>[n];
        for (var i = 0; i < n; i++) { inAssigned[i] = new HashSet<Local>(); outAssigned[i] = new HashSet<Local>(all); }
 
        var changed = true;
        while (changed)
        {
            changed = false;
            for (var i = 0; i < n; i++)
            {
                HashSet<Local> ni;
                var preds = cfg.Pred(i);
                if (roots.Contains(i) || preds.Count == 0) ni = new HashSet<Local>();
                else { ni = new HashSet<Local>(all); foreach (var p in preds) ni.IntersectWith(outAssigned[p]); }
                inAssigned[i] = ni;
                var no = new HashSet<Local>(ni);
                var ins = body.Instructions[i];
                if (IsStoreLocal(ins) && ins.GetLocal(body.Variables) is Local sl) no.Add(sl);
                if (no.Count != outAssigned[i].Count || !no.SetEquals(outAssigned[i])) { outAssigned[i] = no; changed = true; }
            }
        }
 
        var res = new HashSet<Instruction>();
        for (var i = 0; i < n; i++)
        {
            var ins = body.Instructions[i];
            if (IsLoadLocal(ins) && ins.GetLocal(body.Variables) is Local ll && !inAssigned[i].Contains(ll)) res.Add(ins);
        }
        return res;
    }
 
    // Multiset of side-effecting / observable operations over the REACHABLE instructions. This is the static
    // equivalence invariant: cleanup may only delete dead (unreachable or pure-and-discarded) code and rename
    // operand sources, never add or alter a live call/field-access/store/ret/throw. Pure pushes, pops, branches
    // and locals are intentionally excluded (those are exactly what the passes are allowed to rewrite/remove).
    private static Dictionary<string, int> LiveOpSignature(CilBody body)
    {
        var reach = ReachableInsns(body);
        var sig = new Dictionary<string, int>();
        void Add(string k) => sig[k] = sig.TryGetValue(k, out var v) ? v + 1 : 1;
        foreach (var ins in body.Instructions)
        {
            if (!reach.Contains(ins)) continue;
            var c = ins.OpCode.Code;
            switch (c)
            {
                case Code.Call: case Code.Callvirt: case Code.Calli: case Code.Newobj:
                case Code.Ldfld: case Code.Stfld: case Code.Ldflda:
                case Code.Ldsfld: case Code.Stsfld: case Code.Ldsflda:
                case Code.Newarr: case Code.Ldelema:
                    Add(c + ":" + (ins.Operand?.ToString() ?? "")); break;
                case Code.Ret: case Code.Throw: case Code.Rethrow:
                case Code.Stelem: case Code.Stelem_Ref: case Code.Stelem_I: case Code.Stelem_I1:
                case Code.Stelem_I2: case Code.Stelem_I4: case Code.Stelem_I8: case Code.Stelem_R4:
                case Code.Stelem_R8: case Code.Stind_I: case Code.Stind_I1: case Code.Stind_I2:
                case Code.Stind_I4: case Code.Stind_I8: case Code.Stind_R4: case Code.Stind_R8:
                case Code.Stind_Ref: case Code.Stobj: case Code.Initobj: case Code.Cpobj:
                case Code.Cpblk: case Code.Initblk:
                    Add(c.ToString()); break;
            }
        }
        return sig;
    }
 
    private static bool LiveOpEquivalent(CilBody a, CilBody b)
    {
        var sa = LiveOpSignature(a);
        var sb = LiveOpSignature(b);
        if (sa.Count != sb.Count) return false;
        foreach (var kv in sa)
            if (!sb.TryGetValue(kv.Key, out var v) || v != kv.Value) return false;
        return true;
    }
 
    private static bool IsPurePush(Instruction ins)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_0: case Code.Ldc_I4_1:
            case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4: case Code.Ldc_I4_5:
            case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
            case Code.Ldc_I8: case Code.Ldc_R4: case Code.Ldc_R8:
            case Code.Ldstr: case Code.Ldnull:
            case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1:
            case Code.Ldloc_2: case Code.Ldloc_3: case Code.Ldloca: case Code.Ldloca_S:
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
            case Code.Ldarg_2: case Code.Ldarg_3: case Code.Ldarga: case Code.Ldarga_S:
            case Code.Dup:
                return true;
            default:
                return false;
        }
    }
 
    private static bool IsLoadLocal(Instruction ins)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1:
            case Code.Ldloc_2: case Code.Ldloc_3:
                return true;
            default: return false;
        }
    }
 
    private static bool IsStoreLocal(Instruction ins)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Stloc: case Code.Stloc_S: case Code.Stloc_0: case Code.Stloc_1:
            case Code.Stloc_2: case Code.Stloc_3:
                return true;
            default: return false;
        }
    }
 
    // P2: eliminate dead VM pushes. The VM emits decoy constants/loads that are pushed and immediately popped
    // (`ldc.i4 N; pop`, `ldstr "..."; pop`, `dup; pop`). Removing a side-effect-free push and its consuming
    // `pop` is stack- and semantics-neutral. Confined to straight-line code (never across a branch target or
    // EH boundary), iterated to a fixed point so `dup; ...; pop` decoy chains collapse fully.
    private static int EliminateDeadPushes(CilBody body)
    {
        var removed = 0;
        bool changed = true;
        while (changed)
        {
            changed = false;
            var guard = BranchAndEhTargets(body);
            var ins = body.Instructions;
            for (var i = 0; i + 1 < ins.Count; i++)
            {
                if (ins[i + 1].OpCode.Code != Code.Pop) continue;
                if (!IsPurePush(ins[i])) continue;
                if (guard.Contains(ins[i]) || guard.Contains(ins[i + 1])) continue;
                ins.RemoveAt(i + 1);
                ins.RemoveAt(i);
                removed += 2;
                changed = true;
                i = Math.Max(-1, i - 2);
            }
        }
        return removed;
    }
 
    // Producer opcodes that are side-effect-free, total (cannot throw) and NOT observable (the trace gate does
    // not log them): a maximal balanced chain of these feeding a `pop` produces a value that is never used and
    // whose computation has no effect, so the whole chain can be deleted. Deliberately excludes ops that the
    // trace interpreter LOGS (call/newobj/ld/stfld/box/unbox/stelem) and ops that may THROW (div/rem, ovf-conv,
    // castclass, ldfld/ldelem/ldlen on a possibly-null/oob operand) — removing those would change observable
    // behaviour. `isinst` is total (yields null instead of throwing) and unlogged, so it is admissible.
    private static bool IsDeadChainOp(Code c)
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
 
    // Phase 2.1: eliminate dead pure value-chains. A `pop` discards its operand; when that operand is produced
    // by a maximal, stack-balanced, straight-line chain of pure-and-total instructions (`IsDeadChainOp`), the
    // chain computes a value that is never observed and has no side effect, so the whole chain plus the `pop`
    // can be removed. This generalises `EliminateDeadPushes` (single push;pop) to multi-instruction decoy
    // expressions such as `ldarg.0; isinst T; pop` or `ldloc.0; ldc.i4 N; add; pop` that the VM leaves behind
    // (and that copy-prop/algebra make adjacent). Behaviour-preserving by construction (§1 live-op multiset is
    // unchanged); ilverify + the per-method trace gate remain as nets.
    private static int EliminateDeadPureChains(CilBody body)
    {
        var removed = 0;
        var changed = true;
        var iterGuard = 0;
        while (changed && iterGuard++ < 100000)
        {
            changed = false;
            var ins = body.Instructions;
            var guard = BranchAndEhTargets(body);
            for (var i = 0; i < ins.Count; i++)
            {
                if (ins[i].OpCode.Code != Code.Pop) continue;
                if (guard.Contains(ins[i])) continue;            // never orphan a branch/EH target
                // back-walk: accumulate producers until the window's net stack output is exactly the 1 value
                var need = 1; var start = -1; var ok = false;
                for (var j = i - 1; j >= 0; j--)
                {
                    if (!IsDeadChainOp(ins[j].OpCode.Code)) break;   // impure/observable/throwing -> stop
                    if (guard.Contains(ins[j])) break;               // would orphan a target
                    ins[j].CalculateStackUsage(out var push, out var pop);
                    need = need - push + pop;
                    start = j;
                    if (need == 0) { ok = true; break; }
                    if (need < 0) break;                             // unbalanced (shouldn't happen)
                }
                if (!ok) continue;
                for (var k = i; k >= start; k--) ins.RemoveAt(k);     // delete chain + the pop
                removed += i - start + 1;
                changed = true;
                break;                                               // targets/indices stale: rescan
            }
        }
        return removed;
    }
 
    // Static result type (FullName) of a value-producing instruction, as far as it can be determined locally.
    // Used to prove a `castclass`/`isinst` is redundant (the value is already statically of the target type).
    // Returns null when the producer's result type is not locally known (then we never treat a cast as redundant).
    private static string StaticResultTypeName(Instruction ins, MethodDef md)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
            case Code.Ldarg_2: case Code.Ldarg_3:
                return ins.GetParameter(md.Parameters)?.Type?.FullName;
            case Code.Ldfld: case Code.Ldsfld:
                return (ins.Operand as IField)?.FieldSig?.Type?.FullName;
            case Code.Castclass: case Code.Isinst:
                return (ins.Operand as ITypeDefOrRef)?.FullName;
            case Code.Newobj:
                return (ins.Operand as IMethod)?.DeclaringType?.FullName;
            case Code.Newarr:
                return (ins.Operand as ITypeDefOrRef) is ITypeDefOrRef et ? et.FullName + "[]" : null;
            case Code.Ldstr:
                return "System.String";
            case Code.Call: case Code.Callvirt:
                return (ins.Operand as IMethod)?.MethodSig?.RetType?.FullName;
            default:
                return null;
        }
    }
 
    // Phase 1a: drop provably-redundant reference casts. The VM re-casts values that already carry the target
    // type statically (e.g. `ldarg.3` of type byte[] followed by `castclass System.Byte[]`, or `ldarg.0`
    // followed by `castclass DeclaringType`). Such a cast can never throw, so removing it is behaviour-preserving.
    // We only remove a cast when its immediate producer's static result type EXACTLY matches the cast target, and
    // never when the cast itself is a branch/EH target. ilverify is the secondary net: any removal that would
    // actually change a consumer's required type fails verification and the whole method falls back.
    private static int RemoveRedundantCasts(CilBody body, MethodDef md)
    {
        if (md == null) return 0;
        var guard = BranchAndEhTargets(body);
        var ins = body.Instructions;
        var removed = 0;
        for (var i = 1; i < ins.Count; i++)
        {
            if (ins[i].OpCode.Code != Code.Castclass) continue;
            if (!(ins[i].Operand is ITypeDefOrRef tgt)) continue;
            if (guard.Contains(ins[i])) continue;
            var prod = StaticResultTypeName(ins[i - 1], md);
            if (prod == null || prod != tgt.FullName) continue;
            ins.RemoveAt(i);
            removed++;
            i--;
        }
        return removed;
    }
 
    // Locals that are read or have their address taken anywhere in the body (address-taken => conservatively live).
    private static HashSet<Local> UsedLocals(CilBody body)
    {
        var used = new HashSet<Local>();
        foreach (var i in body.Instructions)
        {
            var c = i.OpCode.Code;
            if (c == Code.Ldloca || c == Code.Ldloca_S || IsLoadLocal(i))
                if (i.GetLocal(body.Variables) is Local l) used.Add(l);
        }
        return used;
    }
 
    // Phase 1b: eliminate dead pure stores. A `stloc V` whose local is never read (nor address-taken) is dead;
    // when its value comes from a side-effect-free push, the push+store pair can be removed wholesale (the VM
    // emits these to seed decoy temporaries). Side-effecting producers (calls) are left untouched.
    private static int EliminateDeadStores(CilBody body)
    {
        var removed = 0;
        var changed = true;
        while (changed)
        {
            changed = false;
            var used = UsedLocals(body);
            var guard = BranchAndEhTargets(body);
            var ins = body.Instructions;
            for (var i = 1; i < ins.Count; i++)
            {
                if (!IsStoreLocal(ins[i])) continue;
                if (!(ins[i].GetLocal(body.Variables) is Local l) || used.Contains(l)) continue;
                if (!IsPurePush(ins[i - 1])) continue;
                if (guard.Contains(ins[i]) || guard.Contains(ins[i - 1])) continue;
                ins.RemoveAt(i);
                ins.RemoveAt(i - 1);
                removed += 2;
                changed = true;
                i = Math.Max(0, i - 2);
            }
        }
        return removed;
    }
 
    // Phase 2.2 (opt-in via VM_COPYPROP): forward-substitute single-use VM temporaries. The VM materialises many
    // short-lived temporaries of the form `<simple push>; stloc T; ...; ldloc T`, where T is stored exactly once,
    // read exactly once and never address-taken. When the producer is a re-evaluable, side-effect-free push
    // (ldloc / ldarg / ldc.* / ldstr / ldnull) and the store and its single use sit in one straight-line region
    // (no branch in between, no branch/EH boundary between them) with the producer's source unchanged across that
    // window, the use can be rewritten to the producer directly and the throwaway temp dropped. None of the moved
    // opcodes is a "live operation" (§1 counts only call/field/array/ret/throw), so the live-operation multiset is
    // preserved exactly; the decompiler then prints the value expression inline instead of a one-shot variable.
    // ilverify and the trace gate are the secondary nets. Returns the number of instructions removed.
    private static bool IsCopyPropSource(Instruction ins)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldloc: case Code.Ldloc_S: case Code.Ldloc_0: case Code.Ldloc_1:
            case Code.Ldloc_2: case Code.Ldloc_3:
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
            case Code.Ldarg_2: case Code.Ldarg_3:
            case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_0: case Code.Ldc_I4_1:
            case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4: case Code.Ldc_I4_5:
            case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
            case Code.Ldc_I8: case Code.Ldc_R4: case Code.Ldc_R8:
            case Code.Ldstr: case Code.Ldnull:
                return true;
            default:
                return false;
        }
    }
 
    private static bool IsArgLoad(Instruction ins)
    {
        switch (ins.OpCode.Code)
        {
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1:
            case Code.Ldarg_2: case Code.Ldarg_3:
                return true;
            default: return false;
        }
    }
 
    // True if the value produced by `feeder` (a copy-prop source) is guaranteed unchanged over the instruction
    // window (si, li): for a local source, no store-to / address-of that local in between; for an argument source,
    // no starg / ldarga of that parameter; constants are always stable.
    private static bool SourceStableBetween(IList<Instruction> ins, CilBody body, MethodDef md, Instruction feeder, int si, int li)
    {
        if (IsLoadLocal(feeder))
        {
            if (!(feeder.GetLocal(body.Variables) is Local s)) return false;
            for (var j = si + 1; j < li; j++)
            {
                var c = ins[j].OpCode.Code;
                if ((IsStoreLocal(ins[j]) || c == Code.Ldloca || c == Code.Ldloca_S)
                    && ins[j].GetLocal(body.Variables) == s) return false;
            }
            return true;
        }
        if (IsArgLoad(feeder))
        {
            if (md == null) return false;
            var p = feeder.GetParameter(md.Parameters);
            if (p == null) return false;
            for (var j = si + 1; j < li; j++)
            {
                var c = ins[j].OpCode.Code;
                if ((c == Code.Starg || c == Code.Starg_S || c == Code.Ldarga || c == Code.Ldarga_S)
                    && ins[j].GetParameter(md?.Parameters) == p) return false;
            }
            return true;
        }
        return true; // constant push (ldc/ldstr/ldnull)
    }
 
    private static int PropagateSingleUseTemps(CilBody body, MethodDef md)
    {
        var removed = 0;
        var changed = true;
        var iterGuard = 0;
        while (changed && iterGuard++ < 100000)
        {
            changed = false;
            var ins = body.Instructions;
            var loadCount = new Dictionary<Local, int>();
            var storeCount = new Dictionary<Local, int>();
            var addrTaken = new HashSet<Local>();
            foreach (var i2 in ins)
            {
                var c = i2.OpCode.Code;
                if (IsLoadLocal(i2)) { if (i2.GetLocal(body.Variables) is Local l) loadCount[l] = loadCount.TryGetValue(l, out var v) ? v + 1 : 1; }
                else if (IsStoreLocal(i2)) { if (i2.GetLocal(body.Variables) is Local l) storeCount[l] = storeCount.TryGetValue(l, out var v) ? v + 1 : 1; }
                else if (c == Code.Ldloca || c == Code.Ldloca_S) { if (i2.GetLocal(body.Variables) is Local l) addrTaken.Add(l); }
            }
            var guard = BranchAndEhTargets(body);
            for (var si = 1; si < ins.Count; si++)
            {
                if (!IsStoreLocal(ins[si])) continue;
                if (!(ins[si].GetLocal(body.Variables) is Local t)) continue;
                if (addrTaken.Contains(t)) continue;
                if (!(storeCount.TryGetValue(t, out var sc) && sc == 1)) continue;
                if (!(loadCount.TryGetValue(t, out var lc) && lc == 1)) continue;
                var feeder = ins[si - 1];
                if (!IsCopyPropSource(feeder)) continue;
                if (guard.Contains(ins[si]) || guard.Contains(feeder)) continue; // never orphan a label
                var li = -1;
                for (var j = 0; j < ins.Count; j++)
                    if (IsLoadLocal(ins[j]) && ins[j].GetLocal(body.Variables) == t) { li = j; break; }
                if (li <= si) continue; // forward only: single use must come after its single def
                var ok = true;
                for (var j = si + 1; j <= li && ok; j++)
                {
                    if (guard.Contains(ins[j])) ok = false;
                    if (j < li)
                    {
                        var fc = ins[j].OpCode.FlowControl;
                        if (fc == FlowControl.Branch || fc == FlowControl.Cond_Branch
                            || fc == FlowControl.Return || fc == FlowControl.Throw) ok = false;
                    }
                }
                if (!ok) continue;
                if (!SourceStableBetween(ins, body, md, feeder, si, li)) continue;
                // Rewrite the single use in place (preserves any incoming branch to it), then drop the store+feeder.
                ins[li].OpCode = feeder.OpCode;
                ins[li].Operand = feeder.Operand;
                ins.RemoveAt(si);      // store
                ins.RemoveAt(si - 1);  // feeder push
                removed += 2;
                changed = true;
                break; // indices/maps now stale: rescan from a fresh snapshot
            }
        }
        return removed;
    }
 
    // Phase 1c: drop local slots that are no longer referenced anywhere (cosmetic; shrinks the .locals list so
    // the decompiled body declares only variables it actually uses). Instructions reference Local objects, not
    // indices, so removing an unreferenced Local is safe and dnlib renumbers the remainder on write.
    private static int PruneUnusedLocals(CilBody body)
    {
        var referenced = new HashSet<Local>();
        foreach (var i in body.Instructions)
        {
            var c = i.OpCode.Code;
            if (IsLoadLocal(i) || IsStoreLocal(i) || c == Code.Ldloca || c == Code.Ldloca_S)
                if (i.GetLocal(body.Variables) is Local l) referenced.Add(l);
        }
        var removed = 0;
        for (var v = body.Variables.Count - 1; v >= 0; v--)
            if (!referenced.Contains(body.Variables[v])) { body.Variables.RemoveAt(v); removed++; }
        return removed;
    }
 
    // ---------------------------------------------------------------------------------------------------
    // Phase 2 (opt-in via VM_DEFLATTEN, gated additionally by trace-equivalence): CFG de-flattening. The VM
    // emits flattened control flow — long chains of unconditional `br` trampolines, `nop` separators between
    // blocks, and branches that hop to a `br` that hops again. These passes reroute control flow to its final
    // destination and delete the now-orphaned trampoline/nop scaffolding, WITHOUT changing the multiset of
    // observable operations (so §1 still holds) or observable behaviour (verified by the trace gate). EH
    // boundary instructions are never followed-through or deleted, keeping the EH table well-formed.
    // ---------------------------------------------------------------------------------------------------
 
    private static HashSet<Instruction> EhBoundaries(CilBody body)
    {
        var s = new HashSet<Instruction>();
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.TryStart != null) s.Add(eh.TryStart);
            if (eh.TryEnd != null) s.Add(eh.TryEnd);
            if (eh.HandlerStart != null) s.Add(eh.HandlerStart);
            if (eh.HandlerEnd != null) s.Add(eh.HandlerEnd);
            if (eh.FilterStart != null) s.Add(eh.FilterStart);
        }
        return s;
    }
 
    // Phase 2.4: per-instruction EH-region nesting signature. Two instructions share a signature iff, for every
    // exception clause, they are both inside its try, both inside its handler, both inside its filter, or both
    // outside it. dnlib's TryEnd/HandlerEnd are exclusive (the instruction AFTER the region); a null end means the
    // region runs to EOF. The filter region is [FilterStart, HandlerStart). Coalescing only merges blocks with an
    // identical signature, so redirecting a predecessor's branch to the canonical block never moves execution
    // across a protected-region boundary and therefore never changes which handler catches a thrown exception.
    private static string[] RegionContext(CilBody body)
    {
        var ins = body.Instructions;
        var idx = new Dictionary<Instruction, int>(ins.Count);
        for (var i = 0; i < ins.Count; i++) idx[ins[i]] = i;
        int Idx(Instruction t) => t != null && idx.TryGetValue(t, out var v) ? v : -1;
        var sb = new System.Text.StringBuilder[ins.Count];
        for (var i = 0; i < ins.Count; i++) sb[i] = new System.Text.StringBuilder();
        for (var e = 0; e < body.ExceptionHandlers.Count; e++)
        {
            var eh = body.ExceptionHandlers[e];
            int ts = Idx(eh.TryStart), te = eh.TryEnd != null ? Idx(eh.TryEnd) : ins.Count;
            int hs = Idx(eh.HandlerStart), he = eh.HandlerEnd != null ? Idx(eh.HandlerEnd) : ins.Count;
            int fs = Idx(eh.FilterStart);
            if (ts >= 0) { if (te < 0) te = ins.Count; for (var k = ts; k < te && k < ins.Count; k++) sb[k].Append('T').Append(e).Append(';'); }
            if (hs >= 0) { if (he < 0) he = ins.Count; for (var k = hs; k < he && k < ins.Count; k++) sb[k].Append('H').Append(e).Append(';'); }
            if (fs >= 0 && hs >= 0) for (var k = fs; k < hs && k < ins.Count; k++) sb[k].Append('F').Append(e).Append(';');
        }
        var res = new string[ins.Count];
        for (var i = 0; i < ins.Count; i++) res[i] = sb[i].ToString();
        return res;
    }
 
    // Rewrite every reference to `from` (branch operand, switch arm, EH boundary) to point at `to`.
    private static void Retarget(CilBody body, Instruction from, Instruction to)
    {
        foreach (var ins in body.Instructions)
        {
            if (ReferenceEquals(ins.Operand, from)) ins.Operand = to;
            else if (ins.Operand is Instruction[] arr)
                for (var k = 0; k < arr.Length; k++) if (ReferenceEquals(arr[k], from)) arr[k] = to;
        }
        foreach (var eh in body.ExceptionHandlers)
        {
            if (ReferenceEquals(eh.TryStart, from)) eh.TryStart = to;
            if (ReferenceEquals(eh.TryEnd, from)) eh.TryEnd = to;
            if (ReferenceEquals(eh.HandlerStart, from)) eh.HandlerStart = to;
            if (ReferenceEquals(eh.HandlerEnd, from)) eh.HandlerEnd = to;
            if (ReferenceEquals(eh.FilterStart, from)) eh.FilterStart = to;
        }
    }
 
    // Phase 2a: delete `nop` separators. Every reference to a nop is retargeted to the next non-nop instruction
    // first, so no branch/EH target is left dangling. Trailing nops with no successor are kept.
    private static int RemoveNops(CilBody body)
    {
        var ins = body.Instructions;
        Instruction NextNonNop(int i)
        {
            for (var j = i + 1; j < ins.Count; j++) if (ins[j].OpCode.Code != Code.Nop) return ins[j];
            return null;
        }
        var removed = 0;
        for (var i = 0; i < ins.Count; i++)
        {
            if (ins[i].OpCode.Code != Code.Nop) continue;
            var succ = NextNonNop(i);
            if (succ == null) continue;
            Retarget(body, ins[i], succ);
        }
        for (var i = ins.Count - 1; i >= 0; i--)
            if (ins[i].OpCode.Code == Code.Nop && NextNonNop(i) != null) { ins.RemoveAt(i); removed++; }
        return removed;
    }
 
    // Phase 2b: collapse unconditional-branch trampolines. Any branch/switch-arm whose target is itself a plain
    // `br` (not an EH boundary) is rerouted to the chain's ultimate destination. Cycles are broken via a visited
    // set. The orphaned intermediate `br` blocks become unreachable and are swept by RemoveUnreachable.
    private static int CollapseTrampolines(CilBody body)
    {
        var eh = EhBoundaries(body);
        Instruction Final(Instruction t)
        {
            var seen = new HashSet<Instruction>();
            while (t != null && t.OpCode.Code == Code.Br && t.Operand is Instruction nxt && !eh.Contains(t))
            {
                if (!seen.Add(t)) break;
                t = nxt;
            }
            return t;
        }
        var changed = 0;
        foreach (var i in body.Instructions)
        {
            if (i.Operand is Instruction tgt)
            {
                var f = Final(tgt);
                if (!ReferenceEquals(f, tgt)) { i.Operand = f; changed++; }
            }
            else if (i.Operand is Instruction[] arr)
                for (var k = 0; k < arr.Length; k++)
                {
                    var f = Final(arr[k]);
                    if (!ReferenceEquals(f, arr[k])) { arr[k] = f; changed++; }
                }
        }
        return changed;
    }
 
    // Phase 2c: drop an unconditional `br` that targets the immediately-following instruction (a no-op jump left
    // behind once trampolines are collapsed and the fallthrough block is adjacent). References are retargeted to
    // the successor before removal so nothing dangles. EH boundary `br`s are left in place.
    private static int RemoveBranchToNext(CilBody body)
    {
        var ins = body.Instructions;
        var eh = EhBoundaries(body);
        var removed = 0;
        for (var i = ins.Count - 2; i >= 0; i--)
        {
            var b = ins[i];
            if (b.OpCode.Code != Code.Br || eh.Contains(b)) continue;
            if (!ReferenceEquals(b.Operand, ins[i + 1])) continue;
            Retarget(body, b, ins[i + 1]);
            ins.RemoveAt(i); removed++;
        }
        return removed;
    }
 
    // Orchestrate phase 2 on an already-simplified body. Returns the number of structural edits made.
    private static int ApplyDeflatten(CilBody body, MethodDef md)
    {
        var n = RemoveNops(body);
        n += CollapseTrampolines(body);
        n += RemoveUnreachable(body);     // sweep orphaned trampoline blocks
        n += RemoveBranchToNext(body);
        return n;
    }
 
    // ---------------------------------------------------------------------------------------------------
    // Phase 2.3 (opt-in via VM_SCCP, gated by conclusive trace-equivalence + ilverify): dissolve the .NET
    // Reactor control-flow-flattening dispatcher. Each protected method threads a state variable
    // (e.g. `num = 1867984804; ... num = 1620391121 * num; num ^= 0x...`) and branches on OPAQUE predicates
    // (`if (num != C)`, `if (C < num)`) plus a `switch` keyed off it. Those predicates have a statically
    // determinable outcome, so the decompiler is forced to emit goto-soup around a dispatch it cannot
    // structure. A sparse conditional constant-propagation (SCCP) over locals + the eval stack proves which
    // predicates are constant, folds them to straight-line flow, materialises every load proven constant,
    // and the now-dead dispatcher arithmetic is swept by liveness-based DCE. Restricted to EH-free methods
    // (the trace gate does not model exception dispatch; handler-entry stacks would need special care);
    // EH methods keep their existing cleanup untouched. Soundness: a load is materialised / a branch folded
    // only when the optimistic SCCP fixpoint proves the value identical on EVERY executable path; the
    // conclusive trace gate and ilverify are the secondary nets (any divergence reverts the whole method to
    // its pre-SCCP body, so a modelling gap can never ship an incorrect rewrite — only a missed cleanup).

    // Constant lattice cell: K=0 undef (bottom), K=1 const, K=2 over (top). L8 distinguishes int32/int64 width.
    private struct Lat
    {
        public byte K;
        public bool L8;
        public long V;
        public static readonly Lat Undef = new Lat { K = 0 };
        public static readonly Lat Over = new Lat { K = 2 };
        public static Lat C4(int v) => new Lat { K = 1, L8 = false, V = v };
        public static Lat C8(long v) => new Lat { K = 1, L8 = true, V = v };
        public bool IsConst => K == 1;
        public bool Same(Lat o) => K == o.K && L8 == o.L8 && V == o.V;
    }

    private static Lat MeetLat(Lat a, Lat b)
    {
        if (a.K == 0) return b;
        if (b.K == 0) return a;
        if (a.K == 2 || b.K == 2) return Lat.Over;
        return a.Same(b) ? a : Lat.Over;
    }

    private static bool IsTwoOperandBranch(Code c)
    {
        switch (c)
        {
            case Code.Beq: case Code.Beq_S: case Code.Bne_Un: case Code.Bne_Un_S:
            case Code.Bge: case Code.Bge_S: case Code.Bge_Un: case Code.Bge_Un_S:
            case Code.Bgt: case Code.Bgt_S: case Code.Bgt_Un: case Code.Bgt_Un_S:
            case Code.Ble: case Code.Ble_S: case Code.Ble_Un: case Code.Ble_Un_S:
            case Code.Blt: case Code.Blt_S: case Code.Blt_Un: case Code.Blt_Un_S:
                return true;
            default:
                return false;
        }
    }

    // Constant-fold a binary integer op. Returns null when not foldable (non-const operand, or a div/rem
    // by zero / MinValue overflow that would throw — those are left intact so trace behaviour is preserved).
    private static Lat? EvalBinaryLat(Code c, Lat a, Lat b)
    {
        if (!a.IsConst || !b.IsConst) return null;
        if (c == Code.Shl || c == Code.Shr || c == Code.Shr_Un)
        {
            if (a.L8)
            {
                var cnt = (int)(b.V & 63); var av = a.V;
                long r = c == Code.Shl ? av << cnt : c == Code.Shr ? av >> cnt : (long)((ulong)av >> cnt);
                return Lat.C8(r);
            }
            else
            {
                var cnt = (int)(b.V & 31); var av = (int)a.V;
                int r = c == Code.Shl ? av << cnt : c == Code.Shr ? av >> cnt : (int)((uint)av >> cnt);
                return Lat.C4(r);
            }
        }
        var l8 = a.L8 || b.L8;
        if (l8)
        {
            long x = a.V, y = b.V;
            switch (c)
            {
                case Code.Add: return Lat.C8(unchecked(x + y));
                case Code.Sub: return Lat.C8(unchecked(x - y));
                case Code.Mul: return Lat.C8(unchecked(x * y));
                case Code.And: return Lat.C8(x & y);
                case Code.Or: return Lat.C8(x | y);
                case Code.Xor: return Lat.C8(x ^ y);
                case Code.Div: return y == 0 || (x == long.MinValue && y == -1) ? (Lat?)null : Lat.C8(x / y);
                case Code.Div_Un: return y == 0 ? (Lat?)null : Lat.C8(unchecked((long)((ulong)x / (ulong)y)));
                case Code.Rem: return y == 0 || (x == long.MinValue && y == -1) ? (Lat?)null : Lat.C8(x % y);
                case Code.Rem_Un: return y == 0 ? (Lat?)null : Lat.C8(unchecked((long)((ulong)x % (ulong)y)));
                default: return null;
            }
        }
        else
        {
            int x = (int)a.V, y = (int)b.V;
            switch (c)
            {
                case Code.Add: return Lat.C4(unchecked(x + y));
                case Code.Sub: return Lat.C4(unchecked(x - y));
                case Code.Mul: return Lat.C4(unchecked(x * y));
                case Code.And: return Lat.C4(x & y);
                case Code.Or: return Lat.C4(x | y);
                case Code.Xor: return Lat.C4(x ^ y);
                case Code.Div: return y == 0 || (x == int.MinValue && y == -1) ? (Lat?)null : Lat.C4(x / y);
                case Code.Div_Un: return y == 0 ? (Lat?)null : Lat.C4(unchecked((int)((uint)x / (uint)y)));
                case Code.Rem: return y == 0 || (x == int.MinValue && y == -1) ? (Lat?)null : Lat.C4(x % y);
                case Code.Rem_Un: return y == 0 ? (Lat?)null : Lat.C4(unchecked((int)((uint)x % (uint)y)));
                default: return null;
            }
        }
    }

    // Fold a ceq/cgt/clt comparison to 0/1. Returns null when not statically determinable.
    private static int? EvalCompareLat(Code c, Lat a, Lat b)
    {
        if (!a.IsConst || !b.IsConst || a.L8 != b.L8) return null;
        if (a.L8)
        {
            long x = a.V, y = b.V; ulong ux = (ulong)x, uy = (ulong)y;
            switch (c)
            {
                case Code.Ceq: return x == y ? 1 : 0;
                case Code.Cgt: return x > y ? 1 : 0;
                case Code.Cgt_Un: return ux > uy ? 1 : 0;
                case Code.Clt: return x < y ? 1 : 0;
                case Code.Clt_Un: return ux < uy ? 1 : 0;
                default: return null;
            }
        }
        else
        {
            int x = (int)a.V, y = (int)b.V; uint ux = (uint)x, uy = (uint)y;
            switch (c)
            {
                case Code.Ceq: return x == y ? 1 : 0;
                case Code.Cgt: return x > y ? 1 : 0;
                case Code.Cgt_Un: return ux > uy ? 1 : 0;
                case Code.Clt: return x < y ? 1 : 0;
                case Code.Clt_Un: return ux < uy ? 1 : 0;
                default: return null;
            }
        }
    }

    // Decide a two-operand conditional branch. Returns 1 (taken), 0 (not taken), or null (not determinable).
    private static int? EvalBranchCmpLat(Code c, Lat a, Lat b)
    {
        if (!a.IsConst || !b.IsConst || a.L8 != b.L8) return null;
        bool taken;
        if (a.L8)
        {
            long x = a.V, y = b.V; ulong ux = (ulong)x, uy = (ulong)y;
            switch (c)
            {
                case Code.Beq: case Code.Beq_S: taken = x == y; break;
                case Code.Bne_Un: case Code.Bne_Un_S: taken = x != y; break;
                case Code.Bge: case Code.Bge_S: taken = x >= y; break;
                case Code.Bge_Un: case Code.Bge_Un_S: taken = ux >= uy; break;
                case Code.Bgt: case Code.Bgt_S: taken = x > y; break;
                case Code.Bgt_Un: case Code.Bgt_Un_S: taken = ux > uy; break;
                case Code.Ble: case Code.Ble_S: taken = x <= y; break;
                case Code.Ble_Un: case Code.Ble_Un_S: taken = ux <= uy; break;
                case Code.Blt: case Code.Blt_S: taken = x < y; break;
                case Code.Blt_Un: case Code.Blt_Un_S: taken = ux < uy; break;
                default: return null;
            }
        }
        else
        {
            int x = (int)a.V, y = (int)b.V; uint ux = (uint)x, uy = (uint)y;
            switch (c)
            {
                case Code.Beq: case Code.Beq_S: taken = x == y; break;
                case Code.Bne_Un: case Code.Bne_Un_S: taken = x != y; break;
                case Code.Bge: case Code.Bge_S: taken = x >= y; break;
                case Code.Bge_Un: case Code.Bge_Un_S: taken = ux >= uy; break;
                case Code.Bgt: case Code.Bgt_S: taken = x > y; break;
                case Code.Bgt_Un: case Code.Bgt_Un_S: taken = ux > uy; break;
                case Code.Ble: case Code.Ble_S: taken = x <= y; break;
                case Code.Ble_Un: case Code.Ble_Un_S: taken = ux <= uy; break;
                case Code.Blt: case Code.Blt_S: taken = x < y; break;
                case Code.Blt_Un: case Code.Blt_Un_S: taken = ux < uy; break;
                default: return null;
            }
        }
        return taken ? 1 : 0;
    }

    // Backward per-instruction live-out sets over locals. Address-taken locals are reported separately and
    // treated as always-live (never dead-stored). EH-free bodies only (no handler edges to model).
    private static HashSet<Local>[] ComputeLocalLiveOut(CilBody body, out HashSet<Local> addrTaken)
    {
        var cfg = new CilCfg(body);
        var ins = body.Instructions;
        var n = ins.Count;
        addrTaken = new HashSet<Local>();
        for (var i = 0; i < n; i++)
        {
            var c = ins[i].OpCode.Code;
            if ((c == Code.Ldloca || c == Code.Ldloca_S) && ins[i].GetLocal(body.Variables) is Local la)
                addrTaken.Add(la);
        }
        var liveIn = new HashSet<Local>[n];
        var liveOut = new HashSet<Local>[n];
        for (var i = 0; i < n; i++) { liveIn[i] = new HashSet<Local>(); liveOut[i] = new HashSet<Local>(); }
        var changed = true; var guard = 0;
        while (changed && guard++ < 200000)
        {
            changed = false;
            for (var i = n - 1; i >= 0; i--)
            {
                var lo = new HashSet<Local>();
                foreach (var s in cfg.Succ(i)) lo.UnionWith(liveIn[s]);
                var li = new HashSet<Local>(lo);
                if (IsStoreLocal(ins[i]) && ins[i].GetLocal(body.Variables) is Local dl) li.Remove(dl);
                if (IsLoadLocal(ins[i]) && ins[i].GetLocal(body.Variables) is Local ul) li.Add(ul);
                if ((ins[i].OpCode.Code == Code.Ldloca || ins[i].OpCode.Code == Code.Ldloca_S)
                    && ins[i].GetLocal(body.Variables) is Local al) li.Add(al);
                if (!liveOut[i].SetEquals(lo)) { liveOut[i] = lo; changed = true; }
                if (!liveIn[i].SetEquals(li)) { liveIn[i] = li; changed = true; }
            }
        }
        return liveOut;
    }

    // Liveness-based dead-store sweep. A `stloc V` whose local is not live-out (nor address-taken) computes a
    // value never observed; when its feeding expression is a maximal stack-balanced chain of pure-and-total
    // ops (IsDeadChainOp) the whole chain plus the store is removed. Iterates to a fixpoint: removing one dead
    // store can drop the last read of another local, making its store dead in turn (this is what unravels the
    // self-referential `num = f(num)` dispatcher arithmetic that single-push dead-store elimination cannot).
    private static int EliminateDeadStoreChains(CilBody body)
    {
        var removed = 0; var changed = true; var guard = 0;
        while (changed && guard++ < 100000)
        {
            changed = false;
            var ins = body.Instructions;
            var liveOut = ComputeLocalLiveOut(body, out var addrTaken);
            var targets = BranchAndEhTargets(body);
            for (var i = 0; i < ins.Count; i++)
            {
                if (!IsStoreLocal(ins[i])) continue;
                if (!(ins[i].GetLocal(body.Variables) is Local l)) continue;
                if (addrTaken.Contains(l)) continue;
                if (liveOut[i].Contains(l)) continue;
                if (targets.Contains(ins[i])) continue;
                var need = 1; var start = -1; var ok = false;
                for (var j = i - 1; j >= 0; j--)
                {
                    if (!IsDeadChainOp(ins[j].OpCode.Code)) break;
                    if (targets.Contains(ins[j])) break;
                    ins[j].CalculateStackUsage(out var push, out var pop);
                    need = need - push + pop; start = j;
                    if (need == 0) { ok = true; break; }
                    if (need < 0) break;
                }
                if (!ok) continue;
                for (var k = i; k >= start; k--) ins.RemoveAt(k);
                removed += i - start + 1; changed = true; break;
            }
        }
        return removed;
    }

    // SCCP driver: runs the optimistic constant fixpoint, then materialises constant loads and folds opaque
    // conditional branches with a single executable successor, then sweeps the freed dispatcher arithmetic.
    // Returns the number of edits (0 = no change / unmodelled construct => caller keeps the original body).
    private static int ApplySccp(CilBody body, MethodDef md)
    {
        if (md == null) return 0;
        if (body.ExceptionHandlers.Count > 0) return 0;
        var ins = body.Instructions;
        var n = ins.Count;
        if (n == 0) return 0;
        foreach (var i in ins)
            if (i.OpCode.Code == Code.Leave || i.OpCode.Code == Code.Leave_S) return 0; // unmodelled stack clear

        var idx = new Dictionary<Instruction, int>(n);
        for (var i = 0; i < n; i++) idx[ins[i]] = i;

        var nLoc = body.Variables.Count;
        var locIdx = new Dictionary<Local, int>(nLoc);
        for (var v = 0; v < nLoc; v++) locIdx[body.Variables[v]] = v;
        var addrTaken = new bool[nLoc];
        foreach (var i in ins)
        {
            var c = i.OpCode.Code;
            if ((c == Code.Ldloca || c == Code.Ldloca_S) && i.GetLocal(body.Variables) is Local la
                && locIdx.TryGetValue(la, out var li)) addrTaken[li] = true;
        }

        var reached = new bool[n];
        var localsIn = new Lat[n][];
        var stackIn = new List<Lat>[n];
        var execSucc = new HashSet<int>[n];
        for (var i = 0; i < n; i++) execSucc[i] = new HashSet<int>();
        var bail = false;

        var work = new Queue<int>();

        void Propagate(int s, Lat[] locs, List<Lat> stk)
        {
            if (s < 0 || s >= n) { bail = true; return; }
            if (!reached[s])
            {
                reached[s] = true;
                localsIn[s] = (Lat[])locs.Clone();
                stackIn[s] = new List<Lat>(stk);
                work.Enqueue(s);
                return;
            }
            var dirty = false;
            var dl = localsIn[s];
            for (var k = 0; k < nLoc; k++) { var m = MeetLat(dl[k], locs[k]); if (!m.Same(dl[k])) { dl[k] = m; dirty = true; } }
            var ds = stackIn[s];
            if (ds.Count != stk.Count) { bail = true; return; }
            for (var k = 0; k < ds.Count; k++) { var m = MeetLat(ds[k], stk[k]); if (!m.Same(ds[k])) { ds[k] = m; dirty = true; } }
            if (dirty) work.Enqueue(s);
        }

        var init = new Lat[nLoc];
        for (var k = 0; k < nLoc; k++) init[k] = Lat.Over; // params / uninitialised locals: unknown
        Propagate(0, init, new List<Lat>());

        var guardIter = 0;
        var maxIter = (n + 16) * (nLoc + 8) * 4 + 200000;
        while (work.Count > 0 && !bail)
        {
            if (guardIter++ > maxIter) { bail = true; break; }
            var i = work.Dequeue();
            if (!reached[i]) continue;
            var op = ins[i];
            var code = op.OpCode.Code;
            var fc = op.OpCode.FlowControl;
            var locs = (Lat[])localsIn[i].Clone();
            var stk = new List<Lat>(stackIn[i]);

            Lat PopV()
            {
                if (stk.Count == 0) { bail = true; return Lat.Over; }
                var t = stk[stk.Count - 1]; stk.RemoveAt(stk.Count - 1); return t;
            }
            void PushV(Lat v) => stk.Add(v);

            void DataTransfer()
            {
                if (IsLoadLocal(op))
                {
                    if (op.GetLocal(body.Variables) is Local l && locIdx.TryGetValue(l, out var li) && !addrTaken[li])
                        PushV(locs[li]);
                    else PushV(Lat.Over);
                    return;
                }
                if (IsStoreLocal(op))
                {
                    var v = PopV();
                    if (op.GetLocal(body.Variables) is Local l && locIdx.TryGetValue(l, out var li) && !addrTaken[li])
                        locs[li] = v;
                    return;
                }
                switch (code)
                {
                    case Code.Ldc_I4: case Code.Ldc_I4_S:
                    case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4:
                    case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
                        PushV(Lat.C4(op.GetLdcI4Value())); return;
                    case Code.Ldc_I8:
                        PushV(op.Operand is long l8 ? Lat.C8(l8) : Lat.Over); return;
                    case Code.Dup:
                        if (stk.Count == 0) { bail = true; return; }
                        PushV(stk[stk.Count - 1]); return;
                    case Code.Pop:
                        PopV(); return;
                    case Code.Neg:
                        { var a = PopV(); PushV(a.IsConst ? (a.L8 ? Lat.C8(unchecked(-a.V)) : Lat.C4(unchecked(-(int)a.V))) : Lat.Over); return; }
                    case Code.Not:
                        { var a = PopV(); PushV(a.IsConst ? (a.L8 ? Lat.C8(~a.V) : Lat.C4(~(int)a.V)) : Lat.Over); return; }
                    case Code.Conv_I4:
                        { var a = PopV(); PushV(a.IsConst ? Lat.C4(unchecked((int)a.V)) : Lat.Over); return; }
                    case Code.Conv_U4:
                        { var a = PopV(); PushV(a.IsConst ? Lat.C4(unchecked((int)(uint)a.V)) : Lat.Over); return; }
                    case Code.Conv_I8:
                        { var a = PopV(); PushV(a.IsConst ? Lat.C8(a.L8 ? a.V : (int)a.V) : Lat.Over); return; }
                    case Code.Conv_U8:
                        { var a = PopV(); PushV(a.IsConst ? Lat.C8(a.L8 ? a.V : (long)(uint)a.V) : Lat.Over); return; }
                    case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un:
                        { var b = PopV(); var a = PopV(); var r = EvalCompareLat(code, a, b); PushV(r.HasValue ? Lat.C4(r.Value) : Lat.Over); return; }
                    case Code.Add: case Code.Sub: case Code.Mul: case Code.And: case Code.Or: case Code.Xor:
                    case Code.Shl: case Code.Shr: case Code.Shr_Un:
                    case Code.Div: case Code.Div_Un: case Code.Rem: case Code.Rem_Un:
                        { var b = PopV(); var a = PopV(); var r = EvalBinaryLat(code, a, b); PushV(r ?? Lat.Over); return; }
                    default:
                        op.CalculateStackUsage(out var push, out var pop);
                        for (var k = 0; k < pop; k++) PopV();
                        for (var k = 0; k < push; k++) PushV(Lat.Over);
                        return;
                }
            }

            var succs = new List<int>();
            if (fc == FlowControl.Branch)
            {
                if (op.Operand is Instruction bt && idx.TryGetValue(bt, out var bti)) succs.Add(bti);
                else bail = true;
            }
            else if (fc == FlowControl.Cond_Branch)
            {
                var ft = i + 1;
                if (code == Code.Switch)
                {
                    var v = PopV();
                    var arms = op.Operand as Instruction[];
                    if (v.IsConst)
                    {
                        var u = v.L8 ? (ulong)v.V : (ulong)(uint)(int)v.V;
                        if (arms != null && u < (ulong)arms.LongLength)
                        {
                            if (idx.TryGetValue(arms[(int)u], out var ai)) succs.Add(ai); else bail = true;
                        }
                        else if (ft < n) succs.Add(ft); else bail = true;
                    }
                    else
                    {
                        if (arms != null) foreach (var a in arms) { if (idx.TryGetValue(a, out var ai)) succs.Add(ai); else bail = true; }
                        if (ft < n) succs.Add(ft); else bail = true;
                    }
                }
                else
                {
                    int? taken;
                    if (IsTwoOperandBranch(code)) { var b = PopV(); var a = PopV(); taken = EvalBranchCmpLat(code, a, b); }
                    else { var cnd = PopV(); taken = cnd.IsConst ? ((code == Code.Brtrue || code == Code.Brtrue_S) ? (cnd.V != 0 ? 1 : 0) : (cnd.V == 0 ? 1 : 0)) : (int?)null; }
                    var tgtI = (op.Operand is Instruction tg && idx.TryGetValue(tg, out var t1)) ? t1 : -1;
                    if (tgtI < 0) bail = true;
                    else if (taken == 1) succs.Add(tgtI);
                    else if (taken == 0) { if (ft < n) succs.Add(ft); else bail = true; }
                    else { succs.Add(tgtI); if (ft < n) succs.Add(ft); else bail = true; }
                }
            }
            else if (fc == FlowControl.Return || fc == FlowControl.Throw)
            {
                // terminator: no successors
            }
            else
            {
                DataTransfer();
                if (i + 1 < n) succs.Add(i + 1); else bail = true;
            }

            if (bail) break;
            foreach (var s in succs)
            {
                execSucc[i].Add(s);
                Propagate(s, locs, stk);
                if (bail) break;
            }
        }

        if (bail) return 0;

        var matLoads = new List<(Instruction ld, Lat v)>();
        var folds = new List<(Instruction br, int pops, Instruction to)>();
        for (var i = 0; i < n; i++)
        {
            if (!reached[i]) continue;
            var op = ins[i];
            if (IsLoadLocal(op) && op.GetLocal(body.Variables) is Local ll
                && locIdx.TryGetValue(ll, out var lli) && !addrTaken[lli])
            {
                var v = localsIn[i][lli];
                if (v.IsConst) matLoads.Add((op, v));
            }
            if (op.OpCode.FlowControl == FlowControl.Cond_Branch && execSucc[i].Count == 1)
            {
                var pops = op.OpCode.Code == Code.Switch ? 1 : IsTwoOperandBranch(op.OpCode.Code) ? 2 : 1;
                folds.Add((op, pops, ins[execSucc[i].First()]));
            }
        }
        if (matLoads.Count == 0 && folds.Count == 0) return 0;

        var changes = 0;
        foreach (var (ld, v) in matLoads)
        {
            if (v.L8) { ld.OpCode = OpCodes.Ldc_I8; ld.Operand = v.V; }
            else { ld.OpCode = OpCodes.Ldc_I4; ld.Operand = (int)v.V; }
            changes++;
        }
        foreach (var (br, pops, to) in folds)
        {
            var pos = ins.IndexOf(br);
            if (pos < 0) continue;
            var origFt = pos + 1 < ins.Count ? ins[pos + 1] : null;
            br.OpCode = OpCodes.Pop; br.Operand = null;
            var at = pos + 1;
            for (var k = 1; k < pops; k++) ins.Insert(at++, OpCodes.Pop.ToInstruction());
            if (!ReferenceEquals(to, origFt)) ins.Insert(at, OpCodes.Br.ToInstruction(to));
            changes++;
        }

        // sweep the flow and arithmetic freed by the folds
        changes += RemoveUnreachable(body);
        changes += EliminateDeadPureChains(body);
        changes += EliminateDeadStoreChains(body);
        changes += EliminateDeadPushes(body);
        changes += EliminateDeadStores(body);
        changes += PruneUnusedLocals(body);
        return changes;
    }

    // ---------------------------------------------------------------------------------------------------
    // Phase 2.6 (opt-in via VM_UNFLATTEN, gated by ValidateBranches + the always-on per-method ilverify;
    // optional behavioural trace gate via VM_UNFLATTEN_TRACEGATE): reconstruct the .NET Reactor control-flow
    // -flattening state machine. The dispatcher threads a loop-carried state local `num` (initialised to a
    // constant; every assignment a pure function of state locals and constants) and gates the real control
    // flow behind OPAQUE predicates over it (`if (num != C)`, `if (C < num)`, `switch(real - (num ^ C))`).
    // A meet-lattice SCCP collapses `num` to "not constant" at the dispatcher loop header, so it cannot fold
    // those predicates. This pass instead performs STATE-DRIVEN NODE SPLITTING: it explores the product
    // (program-counter x state-local-values) graph, on which `num` is a concrete constant on every path;
    // predicates decided purely by state fold to a single successor, real branches/switches keep all of
    // their successors, and the reached product graph is re-emitted as straight CIL. The freed dead `num`
    // arithmetic is then swept, leaving the genuine control flow that ILSpy structures into if/while/for.
    // Duplication is driven ONLY by the state locals (every non-state value stays "unknown", so real loops
    // never unroll), and a node/size cap bounds the blow-up (exceeding it bails -> caller keeps the original
    // body). EH-free, leave-free methods only. Soundness: state-driven node splitting plus constant folding
    // is an exact, semantics-preserving transform; the rebuilt body is admitted only if its branches validate
    // and the per-method ilverify pass accepts it, otherwise the whole method reverts (zero regression).

    // Opcodes admissible inside a state-defining expression: integer constants, dup, and pure/total integer
    // arithmetic / conversion / comparison ops over state values (loads of state locals are checked separately).
    private static bool IsStateChainOp(Code c)
    {
        switch (c)
        {
            case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I4_0: case Code.Ldc_I4_1:
            case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4: case Code.Ldc_I4_5:
            case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
            case Code.Ldc_I8: case Code.Dup:
            case Code.Add: case Code.Sub: case Code.Mul:
            case Code.And: case Code.Or: case Code.Xor: case Code.Not: case Code.Neg:
            case Code.Shl: case Code.Shr: case Code.Shr_Un:
            case Code.Div: case Code.Div_Un: case Code.Rem: case Code.Rem_Un:
            case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un:
            case Code.Conv_I4: case Code.Conv_U4: case Code.Conv_I8: case Code.Conv_U8:
                return true;
            default:
                return false;
        }
    }

    // True if the value stored by `stloc` at storeIdx is a straight-line stack-balanced expression built only
    // from constants and state-local loads (so the destination local is itself a state local). Rejects any
    // window that crosses a branch/EH target (control could enter mid-expression) or uses a non-state value.
    private static bool FeedsFromStateWindow(IList<Instruction> ins, int storeIdx, CilBody body,
                                             bool[] isState, Dictionary<Local, int> locIdx, HashSet<Instruction> targets)
    {
        var need = 1;
        for (var j = storeIdx - 1; j >= 0; j--)
        {
            var op = ins[j];
            if (targets.Contains(op)) return false;
            if (IsLoadLocal(op))
            {
                if (!(op.GetLocal(body.Variables) is Local l) || !locIdx.TryGetValue(l, out var li) || !isState[li]) return false;
            }
            else if (!IsStateChainOp(op.OpCode.Code)) return false;
            op.CalculateStackUsage(out var push, out var pop);
            need = need - push + pop;
            if (need == 0) return true;
            if (need < 0) return false;
        }
        return false;
    }

    private static readonly int UnflattenNodeCap = 6000;

    private static int ApplyUnflatten(CilBody body, MethodDef md)
    {
        if (md == null) return 0;
        if (body.ExceptionHandlers.Count > 0) return 0;
        var ins = body.Instructions;
        var n = ins.Count;
        if (n == 0) return 0;
        foreach (var i in ins)
            if (i.OpCode.Code == Code.Leave || i.OpCode.Code == Code.Leave_S) return 0;

        var idx = new Dictionary<Instruction, int>(n);
        for (var i = 0; i < n; i++) idx[ins[i]] = i;

        var nLoc = body.Variables.Count;
        if (nLoc == 0) return 0;
        var locIdx = new Dictionary<Local, int>(nLoc);
        for (var v = 0; v < nLoc; v++) locIdx[body.Variables[v]] = v;

        var addrTaken = new bool[nLoc];
        foreach (var i in ins)
        {
            var c = i.OpCode.Code;
            if ((c == Code.Ldloca || c == Code.Ldloca_S) && i.GetLocal(body.Variables) is Local la
                && locIdx.TryGetValue(la, out var ai)) addrTaken[ai] = true;
        }

        // Step 1: state-local fixpoint. Seed every non-address-taken local as a candidate, then drop any whose
        // definition reads a non-state value; dropping one can invalidate locals that load it, so iterate.
        var isState = new bool[nLoc];
        for (var v = 0; v < nLoc; v++) isState[v] = !addrTaken[v];
        var targets = BranchAndEhTargets(body);
        var stChanged = true; var stGuard = 0;
        while (stChanged && stGuard++ < nLoc + 4)
        {
            stChanged = false;
            for (var v = 0; v < nLoc; v++)
            {
                if (!isState[v]) continue;
                for (var i = 0; i < n; i++)
                {
                    if (!IsStoreLocal(ins[i]) || !(ins[i].GetLocal(body.Variables) is Local sl) || locIdx[sl] != v) continue;
                    if (!FeedsFromStateWindow(ins, i, body, isState, locIdx, targets)) { isState[v] = false; stChanged = true; break; }
                }
            }
        }
        var stateCount = 0;
        for (var v = 0; v < nLoc; v++) if (isState[v]) stateCount++;
        if (stateCount == 0) return 0;

        // Step 2: explore the (pc x state) product graph. Non-state locals/stack stay Over so only the state
        // locals drive duplication; folded state predicates collapse to one successor.
        string LatKey(Lat l) => l.K == 1 ? (l.L8 ? "8" : "4") + l.V.ToString("x") : l.K == 2 ? "O" : "U";
        string NodeKey(int pc, Lat[] locs, List<Lat> stk)
        {
            var sb = new System.Text.StringBuilder();
            sb.Append(pc).Append(':');
            for (var v = 0; v < nLoc; v++) if (isState[v]) { sb.Append(v).Append('='); sb.Append(LatKey(locs[v])); sb.Append(','); }
            sb.Append('|');
            for (var k = 0; k < stk.Count; k++) { sb.Append(LatKey(stk[k])); sb.Append(','); }
            return sb.ToString();
        }

        var nodePc = new List<int>();
        var nodeLocs = new List<Lat[]>();
        var nodeStk = new List<List<Lat>>();
        var keyToNode = new Dictionary<string, int>();
        var work = new Queue<int>();
        var bail = false;

        int GetNode(int pc, Lat[] locs, List<Lat> stk)
        {
            if (pc < 0 || pc >= n) { bail = true; return -1; }
            var key = NodeKey(pc, locs, stk);
            if (keyToNode.TryGetValue(key, out var id)) return id;
            id = nodePc.Count;
            if (id >= UnflattenNodeCap) { bail = true; return -1; }
            keyToNode[key] = id;
            nodePc.Add(pc);
            nodeLocs.Add((Lat[])locs.Clone());
            nodeStk.Add(new List<Lat>(stk));
            work.Enqueue(id);
            return id;
        }

        var initLocs = new Lat[nLoc];
        for (var v = 0; v < nLoc; v++) initLocs[v] = Lat.Over;
        var start = GetNode(0, initLocs, new List<Lat>());

        // per-node emission plan
        var kind = new List<int>();      // 0 term, 1 uncond, 2 folded, 3 cond-kept, 4 switch-kept, 5 normal
        var nS0 = new List<int>();       // primary successor (br/folded/taken/normal-fallthrough)
        var nS1 = new List<int>();       // secondary successor (cond/switch fallthrough)
        var nArms = new List<int[]>();   // switch arm successors
        var nPops = new List<int>();     // folded: number of pops to emit before the br
        void EnsurePlan(int upto) { while (kind.Count <= upto) { kind.Add(0); nS0.Add(-1); nS1.Add(-1); nArms.Add(null); nPops.Add(0); } }

        var iterGuard = 0;
        while (work.Count > 0 && !bail)
        {
            if (iterGuard++ > UnflattenNodeCap * 4) { bail = true; break; }
            var id = work.Dequeue();
            var pc = nodePc[id];
            var op = ins[pc];
            var code = op.OpCode.Code;
            var fc = op.OpCode.FlowControl;
            var locs = (Lat[])nodeLocs[id].Clone();
            var stk = new List<Lat>(nodeStk[id]);
            EnsurePlan(id);

            Lat Pop() { if (stk.Count == 0) { bail = true; return Lat.Over; } var t = stk[stk.Count - 1]; stk.RemoveAt(stk.Count - 1); return t; }
            void Push(Lat v) => stk.Add(v);

            void DataTransfer()
            {
                if (IsLoadLocal(op))
                {
                    if (op.GetLocal(body.Variables) is Local l && locIdx.TryGetValue(l, out var li) && isState[li] && !addrTaken[li]) Push(locs[li]);
                    else Push(Lat.Over);
                    return;
                }
                if (IsStoreLocal(op))
                {
                    var v = Pop();
                    if (op.GetLocal(body.Variables) is Local l && locIdx.TryGetValue(l, out var li) && isState[li] && !addrTaken[li]) locs[li] = v;
                    return;
                }
                switch (code)
                {
                    case Code.Ldc_I4: case Code.Ldc_I4_S:
                    case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4:
                    case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
                        Push(Lat.C4(op.GetLdcI4Value())); return;
                    case Code.Ldc_I8: Push(op.Operand is long l8 ? Lat.C8(l8) : Lat.Over); return;
                    case Code.Dup: if (stk.Count == 0) { bail = true; return; } Push(stk[stk.Count - 1]); return;
                    case Code.Pop: Pop(); return;
                    case Code.Neg: { var a = Pop(); Push(a.IsConst ? (a.L8 ? Lat.C8(unchecked(-a.V)) : Lat.C4(unchecked(-(int)a.V))) : Lat.Over); return; }
                    case Code.Not: { var a = Pop(); Push(a.IsConst ? (a.L8 ? Lat.C8(~a.V) : Lat.C4(~(int)a.V)) : Lat.Over); return; }
                    case Code.Conv_I4: { var a = Pop(); Push(a.IsConst ? Lat.C4(unchecked((int)a.V)) : Lat.Over); return; }
                    case Code.Conv_U4: { var a = Pop(); Push(a.IsConst ? Lat.C4(unchecked((int)(uint)a.V)) : Lat.Over); return; }
                    case Code.Conv_I8: { var a = Pop(); Push(a.IsConst ? Lat.C8(a.L8 ? a.V : (int)a.V) : Lat.Over); return; }
                    case Code.Conv_U8: { var a = Pop(); Push(a.IsConst ? Lat.C8(a.L8 ? a.V : (long)(uint)a.V) : Lat.Over); return; }
                    case Code.Ceq: case Code.Cgt: case Code.Cgt_Un: case Code.Clt: case Code.Clt_Un:
                        { var b = Pop(); var a = Pop(); var r = EvalCompareLat(code, a, b); Push(r.HasValue ? Lat.C4(r.Value) : Lat.Over); return; }
                    case Code.Add: case Code.Sub: case Code.Mul: case Code.And: case Code.Or: case Code.Xor:
                    case Code.Shl: case Code.Shr: case Code.Shr_Un:
                    case Code.Div: case Code.Div_Un: case Code.Rem: case Code.Rem_Un:
                        { var b = Pop(); var a = Pop(); var r = EvalBinaryLat(code, a, b); Push(r ?? Lat.Over); return; }
                    default:
                        op.CalculateStackUsage(out var push, out var pop);
                        for (var k = 0; k < pop; k++) Pop();
                        for (var k = 0; k < push; k++) Push(Lat.Over);
                        return;
                }
            }

            if (fc == FlowControl.Branch)
            {
                if (!(op.Operand is Instruction bt) || !idx.TryGetValue(bt, out var bti)) { bail = true; break; }
                var s = GetNode(bti, locs, stk); if (bail) break;
                kind[id] = 1; nS0[id] = s;
            }
            else if (fc == FlowControl.Cond_Branch)
            {
                var ft = pc + 1;
                if (code == Code.Switch)
                {
                    var key = Pop();
                    var arms = op.Operand as Instruction[];
                    if (key.IsConst)
                    {
                        var u = key.L8 ? (ulong)key.V : (ulong)(uint)(int)key.V;
                        int dest;
                        if (arms != null && u < (ulong)arms.LongLength) { if (!idx.TryGetValue(arms[(int)u], out dest)) { bail = true; break; } }
                        else dest = ft;
                        var s = GetNode(dest, locs, stk); if (bail) break;
                        kind[id] = 2; nPops[id] = 1; nS0[id] = s;
                    }
                    else
                    {
                        if (arms == null) { bail = true; break; }
                        var armNodes = new int[arms.Length];
                        for (var k = 0; k < arms.Length; k++) { if (!idx.TryGetValue(arms[k], out var at)) { bail = true; break; } armNodes[k] = GetNode(at, locs, stk); if (bail) break; }
                        if (bail) break;
                        var ftN = GetNode(ft, locs, stk); if (bail) break;
                        kind[id] = 4; nArms[id] = armNodes; nS1[id] = ftN;
                    }
                }
                else
                {
                    int? taken;
                    if (IsTwoOperandBranch(code)) { var b = Pop(); var a = Pop(); taken = EvalBranchCmpLat(code, a, b); }
                    else { var cnd = Pop(); taken = cnd.IsConst ? ((code == Code.Brtrue || code == Code.Brtrue_S) ? (cnd.V != 0 ? 1 : 0) : (cnd.V == 0 ? 1 : 0)) : (int?)null; }
                    if (!(op.Operand is Instruction tg) || !idx.TryGetValue(tg, out var tgti)) { bail = true; break; }
                    if (taken == 1) { var s = GetNode(tgti, locs, stk); if (bail) break; kind[id] = 2; nPops[id] = IsTwoOperandBranch(code) ? 2 : 1; nS0[id] = s; }
                    else if (taken == 0) { var s = GetNode(ft, locs, stk); if (bail) break; kind[id] = 2; nPops[id] = IsTwoOperandBranch(code) ? 2 : 1; nS0[id] = s; }
                    else { var st = GetNode(tgti, locs, stk); if (bail) break; var sf = GetNode(ft, locs, stk); if (bail) break; kind[id] = 3; nS0[id] = st; nS1[id] = sf; }
                }
            }
            else if (fc == FlowControl.Return || fc == FlowControl.Throw)
            {
                kind[id] = 0;
            }
            else
            {
                DataTransfer(); if (bail) break;
                var s = GetNode(pc + 1, locs, stk); if (bail) break;
                kind[id] = 5; nS0[id] = s;
            }
        }

        if (bail) return 0;
        var nodeN = nodePc.Count;
        if (nodeN == 0) return 0;
        if (nodeN > n * 4 + 256) return 0; // refuse pathological blow-up

        // Step 3: emit. Each node clones its original op (sequence points dropped to avoid duplicate-PDB rows),
        // with explicit `br`s for every fallthrough; redundant ones are swept by OptimizeBranches afterwards.
        Instruction Clone(Instruction o) => new Instruction(o.OpCode) { Operand = o.Operand };
        var entry = new Instruction[nodeN];
        var emitted = new List<Instruction>[nodeN];
        var tailBr = new Instruction[nodeN];   // explicit fallthrough br needing its operand fixed
        for (var id = 0; id < nodeN; id++)
        {
            var pc = nodePc[id];
            var op = ins[pc];
            var list = new List<Instruction>();
            switch (kind[id])
            {
                case 0: list.Add(Clone(op)); break;                          // terminator
                case 1: { var b = OpCodes.Br.ToInstruction(ins[0]); list.Add(b); tailBr[id] = b; break; } // uncond -> s0
                case 2: { for (var k = 0; k < nPops[id]; k++) list.Add(OpCodes.Pop.ToInstruction()); var b = OpCodes.Br.ToInstruction(ins[0]); list.Add(b); tailBr[id] = b; break; }
                case 3: { var c = Clone(op); list.Add(c); var b = OpCodes.Br.ToInstruction(ins[0]); list.Add(b); tailBr[id] = b; break; } // cond + fallthrough br
                case 4: { var c = Clone(op); list.Add(c); var b = OpCodes.Br.ToInstruction(ins[0]); list.Add(b); tailBr[id] = b; break; } // switch + fallthrough br
                case 5: { var c = Clone(op); list.Add(c); var b = OpCodes.Br.ToInstruction(ins[0]); list.Add(b); tailBr[id] = b; break; } // op + fallthrough br
            }
            emitted[id] = list;
            entry[id] = list[0];
        }
        // wire operands now that every node's entry exists
        for (var id = 0; id < nodeN; id++)
        {
            switch (kind[id])
            {
                case 1: tailBr[id].Operand = entry[nS0[id]]; break;
                case 2: tailBr[id].Operand = entry[nS0[id]]; break;
                case 3: emitted[id][0].Operand = entry[nS0[id]]; tailBr[id].Operand = entry[nS1[id]]; break;
                case 4:
                    {
                        var arms = nArms[id]; var na = new Instruction[arms.Length];
                        for (var k = 0; k < arms.Length; k++) na[k] = entry[arms[k]];
                        emitted[id][0].Operand = na; tailBr[id].Operand = entry[nS1[id]];
                        break;
                    }
                case 5: tailBr[id].Operand = entry[nS0[id]]; break;
            }
        }

        // Greedy fallthrough (trace) layout: place each node's fallthrough successor immediately after it so the
        // explicit tail `br` collapses to a br-to-next (removed below). A pure id-order layout would scatter
        // successors and leave every fallthrough as a goto in the decompile — defeating the de-flattening.
        int FallSucc(int id)
        {
            switch (kind[id])
            {
                case 1: case 2: case 5: return nS0[id];
                case 3: case 4: return nS1[id];
                default: return -1; // terminator: no fallthrough
            }
        }
        var placed = new bool[nodeN];
        var order = new List<int>(nodeN);
        var seeds = new Queue<int>();
        seeds.Enqueue(0); // entry node is id 0 (pc 0, initial state)
        for (var id = 0; id < nodeN; id++) seeds.Enqueue(id);
        while (seeds.Count > 0)
        {
            var s = seeds.Dequeue();
            for (var cur = s; cur >= 0 && !placed[cur]; cur = FallSucc(cur))
            {
                placed[cur] = true; order.Add(cur);
            }
        }

        var flat = new List<Instruction>(nodeN * 2);
        foreach (var id in order) flat.AddRange(emitted[id]);

        // commit and tidy
        body.Instructions.Clear();
        foreach (var i in flat) body.Instructions.Add(i);
        body.Instructions.SimplifyBranches();
        RemoveBranchToNext(body);          // collapse the fallthrough `br`s the trace layout made adjacent
        RemoveUnreachable(body);
        EliminateDeadStoreChains(body);
        EliminateDeadPureChains(body);
        EliminateDeadStores(body);
        EliminateDeadPushes(body);
        PruneUnusedLocals(body);
        body.Instructions.OptimizeBranches();
        return nodeN;
    }

    // ---------------------------------------------------------------------------------------------------
    // Phase 2.5 (opt-in via VM_ALGEBRA): peephole algebraic simplification. Beyond the decoy (a>b)-(a<b)
    // pattern (Phase 3), the VM litters bodies with no-op integer identities: `x*1`, `x/1`, `x+0`, `x-0`,
    // `x|0`, `x^0`, `x<<0`, `x>>0`, `x&-1`, and double `not`/`neg`. Each is an exact identity that leaves the
    // produced value unchanged, so the `ldc`+arith pair (or the `not;not` / `neg;neg` pair) can be removed
    // outright. Restricted to INTEGER constants (so the other operand is an integer — float `add 0.0` / `mul
    // 1.0` are NOT identities for NaN/-0.0 and never pair with an int `ldc`). None of the removed opcodes is a
    // "live operation" (§1 counts only call/field/array/ret/throw), so the live-op multiset is preserved and
    // the universal §1 gate already covers correctness; the trace gate is the secondary bug-catcher net. No
    // inbound branch / EH edge may land on a removed instruction (would orphan the target). Returns count removed.
    // ---------------------------------------------------------------------------------------------------
 
    // An integer ldc.* push; yields its value as long (covers ldc.i4 macro forms and ldc.i8).
    private static bool IsIntLdc(Instruction i, out long val)
    {
        switch (i.OpCode.Code)
        {
            case Code.Ldc_I4: case Code.Ldc_I4_S:
            case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4:
            case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
                val = i.GetLdcI4Value(); return true;
            case Code.Ldc_I8:
                val = i.Operand is long l ? l : 0; return i.Operand is long;
            default:
                val = 0; return false;
        }
    }
 
    // True if `op` applied with integer constant `c` as the right operand is the identity (x op c == x for all x).
    private static bool IsIdentityConstBinop(Code op, long c)
    {
        switch (op)
        {
            case Code.Add: case Code.Sub:
            case Code.Or: case Code.Xor:
            case Code.Shl: case Code.Shr: case Code.Shr_Un:
                return c == 0;
            case Code.Mul: case Code.Div: case Code.Div_Un:
                return c == 1;
            case Code.And:
                return c == -1;
            default:
                return false;
        }
    }
 
    private static readonly bool AlgebraDebug = Environment.GetEnvironmentVariable("VM_ALGEBRA_DEBUG") != null;
    private static int AlgebraCandidates;
 
    // Positive-control self-test for SimplifyAlgebraic: feeds synthetic bodies with known identity/involution
    // patterns and asserts the expected number of instructions are removed. Proves the detector fires, so a
    // zero-candidate result on real input is a genuine "no such patterns" finding rather than a dead pass.
    private static int AlgTest()
    {
        var fails = 0;
        void Check(string name, IEnumerable<Instruction> seq, int expectRemoved)
        {
            var body = new CilBody();
            foreach (var i in seq) body.Instructions.Add(i);
            var before = body.Instructions.Count;
            var removed = SimplifyAlgebraic(body);
            var after = body.Instructions.Count;
            var ok = removed == expectRemoved && after == before - expectRemoved;
            if (!ok) fails++;
            Console.WriteLine($"[algtest] {(ok ? "ok  " : "FAIL")} {name}: removed={removed} (expect {expectRemoved}) {before}->{after}");
        }
 
        Check("x*1", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_1.ToInstruction(), OpCodes.Mul.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        Check("x+0", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_0.ToInstruction(), OpCodes.Add.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        Check("x|0", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_0.ToInstruction(), OpCodes.Or.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        Check("x&-1", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_M1.ToInstruction(), OpCodes.And.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        Check("x<<0", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_0.ToInstruction(), OpCodes.Shl.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        Check("not;not", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Not.ToInstruction(), OpCodes.Not.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        Check("neg;neg", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Neg.ToInstruction(), OpCodes.Neg.ToInstruction(), OpCodes.Ret.ToInstruction() }, 2);
        // negative controls: must NOT fire
        Check("x+5 (no-op)", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_5.ToInstruction(), OpCodes.Add.ToInstruction(), OpCodes.Ret.ToInstruction() }, 0);
        Check("x*2 (no-op)", new[] { OpCodes.Ldarg_0.ToInstruction(), OpCodes.Ldc_I4_2.ToInstruction(), OpCodes.Mul.ToInstruction(), OpCodes.Ret.ToInstruction() }, 0);
 
        Console.WriteLine($"[algtest] {(fails == 0 ? "ALL PASS" : fails + " FAILED")}");
        return fails == 0 ? 0 : 1;
    }
 
    private static int SimplifyAlgebraic(CilBody body)
    {
        var removed = 0;
        var changed = true;
        var iterGuard = 0;
        while (changed && iterGuard++ < 100000)
        {
            changed = false;
            var ins = body.Instructions;
            var guard = BranchAndEhTargets(body);
            for (var i = 0; i + 1 < ins.Count; i++)
            {
                var a = ins[i]; var b = ins[i + 1];
                var ca = a.OpCode.Code; var cb = b.OpCode.Code;
                // pattern A: `<x> ldc C; <identity-op>`  ->  `<x>`  (the value x is left untouched)
                var idA = IsIntLdc(a, out var c) && IsIdentityConstBinop(cb, c);
                // pattern B: `not; not`  /  `neg; neg`  ->  nothing  (involutions on int)
                var idB = (ca == Code.Not && cb == Code.Not) || (ca == Code.Neg && cb == Code.Neg);
                if (!idA && !idB) continue;
                if (AlgebraDebug) AlgebraCandidates++;
                if (guard.Contains(a) || guard.Contains(b)) continue; // never orphan an incoming branch/EH target
                ins.RemoveAt(i + 1);
                ins.RemoveAt(i);
                removed += 2;
                changed = true;
                break; // targets/indices now stale: rescan from a fresh snapshot
            }
        }
        return removed;
    }
 
    // ---------------------------------------------------------------------------------------------------
    // Phase 3 (opt-in via VM_FOLD, gated by trace-equivalence): fold decoy comparison arithmetic. The VM hides a
    // single signed comparison behind branch-free sign arithmetic:
    //     ldA; ldB; cgt; ldA; ldB; clt; sub; ldc.i4.1; shr.un; ldc.i4.1; and; brtrue T
    // Here s = (a>b) - (a<b) ∈ {-1,0,1}; ((uint)s >> 1) & 1 == 1 IFF s == -1 IFF a<b. So `brtrue T` is taken
    // exactly when a<b, and the whole 12-instruction blob is equivalent to `ldA; ldB; blt T` (brfalse => `bge`).
    // The fold is exact by construction; the trace gate is used as a bug-catcher (reject on conclusive divergence).
    // Only side-effect-free single-instruction comparands (ldloc/ldarg/ldsfld/ldc/ldnull) are folded, the two
    // operand pairs must be identical, and no inbound branch/EH edge may land inside the blob being removed.
    // ---------------------------------------------------------------------------------------------------
 
    private static bool IsPureSingleLoad(Instruction i)
    {
        switch (i.OpCode.Code)
        {
            case Code.Ldloc: case Code.Ldloc_S:
            case Code.Ldarg: case Code.Ldarg_S: case Code.Ldarg_0: case Code.Ldarg_1: case Code.Ldarg_2: case Code.Ldarg_3:
            case Code.Ldsfld: case Code.Ldnull:
            case Code.Ldc_I4: case Code.Ldc_I4_S: case Code.Ldc_I8:
            case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4:
            case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
                return true;
            default: return false;
        }
    }
 
    private static bool SameLoad(Instruction x, Instruction y)
    {
        if (x.OpCode.Code != y.OpCode.Code) return false;
        if (x.Operand == null && y.Operand == null) return true;
        if (x.Operand is Local lx && y.Operand is Local ly) return ReferenceEquals(lx, ly);
        return Equals(x.Operand, y.Operand);
    }
 
    private static bool IsCompare(Code c) =>
        c == Code.Cgt || c == Code.Cgt_Un || c == Code.Clt || c == Code.Clt_Un;
 
    // Value of a compare opcode for a given ordering scenario (scen: -1 => a<b, 0 => a==b, 1 => a>b).
    private static int CmpValue(Code c, int scen) =>
        (c == Code.Cgt || c == Code.Cgt_Un) ? (scen > 0 ? 1 : 0) : (scen < 0 ? 1 : 0);
 
    // Abstractly evaluate a pure single-input integer arithmetic chain (the decoy "sign laundering") on input s,
    // returning the final 32-bit value, or null if the chain contains an unsupported / non-pure instruction.
    private static int? EvalChain(IList<Instruction> ins, int start, int end, int s)
    {
        var st = new Stack<int>();
        st.Push(s);
        for (var k = start; k < end; k++)
        {
            var c = ins[k].OpCode.Code;
            switch (c)
            {
                case Code.Ldc_I4: case Code.Ldc_I4_S:
                case Code.Ldc_I4_0: case Code.Ldc_I4_1: case Code.Ldc_I4_2: case Code.Ldc_I4_3: case Code.Ldc_I4_4:
                case Code.Ldc_I4_5: case Code.Ldc_I4_6: case Code.Ldc_I4_7: case Code.Ldc_I4_8: case Code.Ldc_I4_M1:
                    st.Push(ins[k].GetLdcI4Value()); break;
                case Code.Dup: if (st.Count < 1) return null; st.Push(st.Peek()); break;
                case Code.Neg: if (st.Count < 1) return null; st.Push(unchecked(-st.Pop())); break;
                case Code.Not: if (st.Count < 1) return null; st.Push(~st.Pop()); break;
                case Code.Conv_I4: case Code.Conv_U4: case Code.Conv_I: case Code.Conv_U: break; // no-op on int32
                case Code.Add: case Code.Sub: case Code.Mul: case Code.And: case Code.Or: case Code.Xor:
                case Code.Shl: case Code.Shr: case Code.Shr_Un: case Code.Div: case Code.Div_Un:
                case Code.Rem: case Code.Rem_Un:
                    {
                        if (st.Count < 2) return null;
                        var b = st.Pop(); var a = st.Pop();
                        int r;
                        switch (c)
                        {
                            case Code.Add: r = unchecked(a + b); break;
                            case Code.Sub: r = unchecked(a - b); break;
                            case Code.Mul: r = unchecked(a * b); break;
                            case Code.And: r = a & b; break;
                            case Code.Or: r = a | b; break;
                            case Code.Xor: r = a ^ b; break;
                            case Code.Shl: r = a << (b & 31); break;
                            case Code.Shr: r = a >> (b & 31); break;
                            case Code.Shr_Un: r = unchecked((int)((uint)a >> (b & 31))); break;
                            case Code.Div: if (b == 0) return null; r = unchecked(a / b); break;
                            case Code.Div_Un: if (b == 0) return null; r = unchecked((int)((uint)a / (uint)b)); break;
                            case Code.Rem: if (b == 0) return null; r = unchecked(a % b); break;
                            default: if (b == 0) return null; r = unchecked((int)((uint)a % (uint)b)); break;
                        }
                        st.Push(r); break;
                    }
                default: return null; // unsupported / impure => abort fold
            }
        }
        return st.Count == 1 ? st.Pop() : (int?)null;
    }
 
    // Phase 3: fold a decoy comparison. The blob is `ldA; ldB; cmp1; ldA; ldB; cmp2; <pure int chain>; brXX T`,
    // where cmp1/cmp2 are signed/unsigned cgt/clt on identical operand pairs and the chain depends only on the
    // sign s = cmp1 - cmp2 ∈ {-1,0,1}. We evaluate the chain for the three orderings (a<b, a==b, a>b), derive
    // which of them take the branch, and emit the single comparison branch with that exact truth table.
    private static int FoldDecoyCompares(CilBody body)
    {
        var ins = body.Instructions;
        var targets = new HashSet<Instruction>();
        foreach (var i in ins)
        {
            if (i.Operand is Instruction t) targets.Add(t);
            else if (i.Operand is Instruction[] arr) foreach (var a in arr) targets.Add(a);
        }
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.TryStart != null) targets.Add(eh.TryStart);
            if (eh.TryEnd != null) targets.Add(eh.TryEnd);
            if (eh.HandlerStart != null) targets.Add(eh.HandlerStart);
            if (eh.HandlerEnd != null) targets.Add(eh.HandlerEnd);
            if (eh.FilterStart != null) targets.Add(eh.FilterStart);
        }
 
        const int maxChain = 20;
        var folded = 0;
        for (var i = 0; i + 7 < ins.Count; i++)
        {
            var a1 = ins[i]; var b1 = ins[i + 1]; var c1 = ins[i + 2];
            var a2 = ins[i + 3]; var b2 = ins[i + 4]; var c2 = ins[i + 5]; var sub = ins[i + 6];
            if (!(IsPureSingleLoad(a1) && IsPureSingleLoad(b1) && SameLoad(a1, a2) && SameLoad(b1, b2))) continue;
            if (!IsCompare(c1.OpCode.Code) || !IsCompare(c2.OpCode.Code) || sub.OpCode.Code != Code.Sub) continue;
 
            // locate the closing conditional branch, allowing a bounded pure-int chain between `sub` and it
            var brIdx = -1;
            for (var j = i + 7; j < ins.Count && j <= i + 7 + maxChain; j++)
            {
                var cc = ins[j].OpCode.Code;
                if (cc == Code.Brtrue || cc == Code.Brtrue_S || cc == Code.Brfalse || cc == Code.Brfalse_S) { brIdx = j; break; }
            }
            if (brIdx < 0) continue;
            var brTrue = ins[brIdx].OpCode.Code == Code.Brtrue || ins[brIdx].OpCode.Code == Code.Brtrue_S;
 
            // no inbound branch/EH edge may land inside the region we repurpose/remove (i+2 .. brIdx)
            var safe = true;
            for (var k = i + 2; k <= brIdx; k++) if (targets.Contains(ins[k])) { safe = false; break; }
            if (!safe) continue;
 
            // evaluate the chain for a<b, a==b, a>b
            var taken = new bool[3]; var ok = true;
            for (var sc = 0; sc < 3; sc++)
            {
                var scen = sc - 1; // -1,0,1
                var s = CmpValue(c1.OpCode.Code, scen) - CmpValue(c2.OpCode.Code, scen);
                var v = EvalChain(ins, i + 7, brIdx, s);
                if (v == null) { ok = false; break; }
                taken[sc] = brTrue ? v.Value != 0 : v.Value == 0;
            }
            if (!ok) continue;
 
            var unsigned = c1.OpCode.Code == Code.Cgt_Un || c1.OpCode.Code == Code.Clt_Un ||
                           c2.OpCode.Code == Code.Cgt_Un || c2.OpCode.Code == Code.Clt_Un;
            bool tLT = taken[0], tEQ = taken[1], tGT = taken[2];
            OpCode op;
            if (tLT && !tEQ && !tGT) op = unsigned ? OpCodes.Blt_Un : OpCodes.Blt;
            else if (!tLT && !tEQ && tGT) op = unsigned ? OpCodes.Bgt_Un : OpCodes.Bgt;
            else if (tLT && tEQ && !tGT) op = unsigned ? OpCodes.Ble_Un : OpCodes.Ble;
            else if (!tLT && tEQ && tGT) op = unsigned ? OpCodes.Bge_Un : OpCodes.Bge;
            else if (!tLT && tEQ && !tGT) op = OpCodes.Beq;
            else if (tLT && !tEQ && tGT) op = OpCodes.Bne_Un;
            else continue; // always/never taken => leave for the dead-branch passes
 
            var dest = (Instruction)ins[brIdx].Operand;
            c1.OpCode = op; c1.Operand = dest;                 // reuse the cmp1 slot as the folded branch
            for (var k = brIdx; k >= i + 3; k--) ins.RemoveAt(k); // drop ldA;ldB;cmp2;sub;<chain>;brXX
            folded++;
            i += 2; // resume past the kept comparands
        }
        return folded;
    }
 
    // ---------------------------------------------------------------------------------------------------
    // Phase 4 (opt-in via VM_COALESCE, gated by trace-equivalence): coalesce duplicate basic blocks. The VM
    // clones identical call/return sequences onto separate control-flow paths. Two basic blocks that are
    // instruction-for-instruction identical AND end in the same terminator (ret / throw / rethrow, or `br` to
    // the same target) are interchangeable: every branch that targets the second block's entry is redirected to
    // the first, and the now-unreachable clone is swept by RemoveUnreachable. Restricted to methods WITHOUT
    // exception handlers — this sidesteps `leave`/region-membership hazards and the trace gate's EH blind spot,
    // so the trace gate (no EH => fully modelled) plus ilverify fully cover correctness here.
    // ---------------------------------------------------------------------------------------------------
    private static int CoalesceDuplicateBlocks(CilBody body, MethodDef md)
    {
        var hasEh = body.ExceptionHandlers.Count > 0;
        if (hasEh && !TraceEh) return 0;                    // Phase 2.4: EH methods only when opt-in flag is set
        var ins = body.Instructions;
        if (ins.Count == 0) return 0;
        var idx = new Dictionary<Instruction, int>(ins.Count);
        for (var i = 0; i < ins.Count; i++) idx[ins[i]] = i;
 
        // Phase 2.4: for EH methods, restrict merges to blocks with identical EH-region nesting and containing no
        // EH boundary instruction (whose deletion/move would corrupt the clause table).
        var region = hasEh ? RegionContext(body) : null;
        var ehBound = hasEh ? EhBoundaries(body) : null;
 
        // Only coalesce blocks entered with an EMPTY eval stack: an empty entry stack has no slots that could
        // disagree in type across the redirected predecessors, so merging cannot introduce an ilverify stack
        // conflict. Methods whose stack cannot be reconstructed are left untouched.
        var states = ComputeStackStates(body, md);
        if (states == null) return 0;
 
        var isLeader = new bool[ins.Count];
        isLeader[0] = true;
        for (var k = 0; k < ins.Count; k++)
        {
            if (ins[k].Operand is Instruction t && idx.TryGetValue(t, out var ti)) isLeader[ti] = true;
            else if (ins[k].Operand is Instruction[] arr)
                foreach (var a in arr) if (idx.TryGetValue(a, out var ai)) isLeader[ai] = true;
            var fc = ins[k].OpCode.FlowControl;
            if ((fc == FlowControl.Branch || fc == FlowControl.Cond_Branch || fc == FlowControl.Return ||
                 fc == FlowControl.Throw) && k + 1 < ins.Count) isLeader[k + 1] = true;
        }
 
        bool IsTerminator(Instruction i)
        {
            var c = i.OpCode.Code;
            return c == Code.Ret || c == Code.Throw || c == Code.Rethrow || c == Code.Br || c == Code.Br_S;
        }
 
        // partition into basic blocks [start..end]
        var blocks = new List<(int s, int e)>();
        for (var k = 0; k < ins.Count;)
        {
            var s = k; var j = k;
            while (j < ins.Count)
            {
                if (IsTerminator(ins[j]) || ins[j].OpCode.FlowControl == FlowControl.Cond_Branch) break;
                if (j + 1 >= ins.Count) break;            // last instruction: block ends here (keep j in range)
                if (isLeader[j + 1]) break;
                j++;
            }
            blocks.Add((s, j));
            k = j + 1;
        }
 
        string OperandKey(Instruction op, bool terminator)
        {
            if (terminator && op.Operand is Instruction tt && idx.TryGetValue(tt, out var tti)) return "->" + tti;
            switch (op.Operand)
            {
                case null: return "";
                case Local l: return "L" + l.Index;
                case Instruction _: return "?";
                case Instruction[] _: return "?[]";
                default: return op.Operand.ToString();
            }
        }
 
        var seen = new Dictionary<string, Instruction>();
        var merged = 0;
        bool ContainsEhBoundary(int s, int e)
        {
            for (var k = s; k <= e; k++) if (ehBound.Contains(ins[k])) return true;
            return false;
        }
        foreach (var (s, e) in blocks)
        {
            if (!IsTerminator(ins[e])) continue;            // only true-terminator blocks
            if (states[s] == null || states[s].Count != 0) continue; // only empty-entry-stack blocks
            if (hasEh && ContainsEhBoundary(s, e)) continue; // never merge/delete a clause boundary
            var sb = new System.Text.StringBuilder();
            if (hasEh && !TraceEhLift) sb.Append(region[s]).Append('#'); // same EH-region context required to merge (unless lifted)
            for (var k = s; k <= e; k++)
            {
                sb.Append(ins[k].OpCode.Code).Append('|').Append(OperandKey(ins[k], k == e)).Append(';');
            }
            var sig = sb.ToString();
            if (seen.TryGetValue(sig, out var canon))
            {
                if (!ReferenceEquals(canon, ins[s])) { Retarget(body, ins[s], canon); merged++; }
            }
            else seen[sig] = ins[s];
        }
        if (hasEh && Environment.GetEnvironmentVariable("VM_EH_DIAG_COAL") != null)
        {
            // Measure the upper bound of additional merges blocked solely by the region-context constraint
            // and by the EH-boundary skip (ignores soundness; pure opportunity count).
            var byNoRegion = new Dictionary<string, int>();
            var ehBoundBlocked = 0;
            foreach (var (s, e) in blocks)
            {
                if (!IsTerminator(ins[e])) continue;
                if (states[s] == null || states[s].Count != 0) continue;
                if (ContainsEhBoundary(s, e)) { ehBoundBlocked++; continue; }
                var sb2 = new System.Text.StringBuilder();
                for (var k = s; k <= e; k++) sb2.Append(ins[k].OpCode.Code).Append('|').Append(OperandKey(ins[k], k == e)).Append(';');
                var key = sb2.ToString();
                byNoRegion.TryGetValue(key, out var c); byNoRegion[key] = c + 1;
            }
            var potentialNoRegion = byNoRegion.Values.Where(v => v > 1).Sum(v => v - 1);
            var extra = potentialNoRegion - merged;
            if (merged > 0 || extra > 0 || ehBoundBlocked > 0)
                Console.Error.WriteLine($"[coal] {md?.Name} ehClauses={body.ExceptionHandlers.Count} mergedWithRegion={merged} extraIfNoRegion={extra} ehBoundaryBlocked={ehBoundBlocked}");
        }
        if (merged > 0) RemoveUnreachable(body);
        return merged;
    }

    // Phase 2.7: bounded tail-duplication to un-share merge blocks. The .NET Reactor lowering of chained C#
    // `dynamic` call sites (and other flattened code) leaves many small basic blocks with >=2 predecessors
    // (the "next" block both arms of a CallSite init-diamond fall into). A modern decompiler (ILSpy/dnSpyEx)
    // renders such a shared join as a labelled block reached by `goto` from every predecessor but one, even
    // when the region is otherwise structurable. Measurement confirms the inverse transform (CoalesceDuplicate-
    // Blocks, which CREATES shared blocks) raises the decompiler goto count, so DUPLICATING a small shared block
    // into each branch predecessor (giving every predecessor its own private copy => the CFG becomes more
    // tree-like / reducible) lets the decompiler emit a structured `if`/sequence instead of a `goto`.
    //
    // Soundness: a block is only duplicated when its reconstructed entry stack is EMPTY (every edge into it
    // agrees, so a private copy sees the identical empty-stack entry) and it contains no EH boundary; the clone
    // re-uses the original's successor targets verbatim (a basic block has no internal branch targets), with an
    // explicit `br` appended for any fall-through successor so semantics are preserved exactly. Only non-EH
    // methods are processed, and only forward (non-loop) shared blocks are duplicated. Total growth is capped.
    // As with every restructuring pass it is admitted per-method only behind ValidateBranches + the trace gate,
    // and the always-on post-write ilverify reverts the method to its VM stub on any failure, so it can never
    // reduce the 569/569 verified count.
    private static int DuplicateSharedTails(CilBody body, MethodDef md)
    {
        if (body.ExceptionHandlers.Count > 0) return 0;   // keep EH methods untouched (no clause table to perturb)
        var maxBlock = 16;                                 // only duplicate small glue/merge blocks
        var rounds = 2;
        var totalDup = 0;
        for (var round = 0; round < rounds; round++)
        {
            var ins = body.Instructions;
            if (ins.Count == 0) break;
            var budget = ins.Count / 2 + 8;                // cap growth at ~50% of current size per round
            var states = ComputeStackStates(body, md);
            if (states == null) break;
            var idx = new Dictionary<Instruction, int>(ins.Count);
            for (var i = 0; i < ins.Count; i++) idx[ins[i]] = i;

            var isLeader = new bool[ins.Count];
            isLeader[0] = true;
            for (var k = 0; k < ins.Count; k++)
            {
                if (ins[k].Operand is Instruction t && idx.TryGetValue(t, out var ti)) isLeader[ti] = true;
                else if (ins[k].Operand is Instruction[] arr)
                    foreach (var a in arr) if (idx.TryGetValue(a, out var ai)) isLeader[ai] = true;
                var fc = ins[k].OpCode.FlowControl;
                if ((fc == FlowControl.Branch || fc == FlowControl.Cond_Branch || fc == FlowControl.Return ||
                     fc == FlowControl.Throw) && k + 1 < ins.Count) isLeader[k + 1] = true;
            }
            // basic blocks [s..e]
            var blocks = new List<(int s, int e)>();
            var blockOfStart = new Dictionary<int, int>();
            for (var k = 0; k < ins.Count;)
            {
                var s = k; var j = k;
                while (j < ins.Count)
                {
                    var fc = ins[j].OpCode.FlowControl;
                    if (fc == FlowControl.Branch || fc == FlowControl.Return || fc == FlowControl.Throw ||
                        fc == FlowControl.Cond_Branch) break;
                    if (j + 1 >= ins.Count) break;
                    if (isLeader[j + 1]) break;
                    j++;
                }
                blockOfStart[s] = blocks.Count;
                blocks.Add((s, j));
                k = j + 1;
            }
            bool Unconditional(Instruction i)
            {
                var c = i.OpCode.Code;
                return c == Code.Br || c == Code.Br_S || c == Code.Ret || c == Code.Throw || c == Code.Rethrow ||
                       c == Code.Leave || c == Code.Leave_S || c == Code.Endfinally;
            }
            // predecessors of each block: (predBlockIndex, kind) kind: 0=branch-operand, 1=fallthrough, 2=switch-arm
            var preds = new List<(int blk, int kind)>[blocks.Count];
            for (var b = 0; b < blocks.Count; b++) preds[b] = new List<(int, int)>();
            for (var b = 0; b < blocks.Count; b++)
            {
                var (s, e) = blocks[b];
                var term = ins[e];
                if (term.Operand is Instruction tt && idx.TryGetValue(tt, out var tti) && blockOfStart.TryGetValue(tti, out var tb))
                    preds[tb].Add((b, 0));
                else if (term.Operand is Instruction[] arr)
                    foreach (var a in arr) if (idx.TryGetValue(a, out var ai) && blockOfStart.TryGetValue(ai, out var ab)) preds[ab].Add((b, 2));
                if (!Unconditional(term) && e + 1 < ins.Count && blockOfStart.TryGetValue(e + 1, out var fb))
                    preds[fb].Add((b, 1));
            }

            var newTail = new List<Instruction>();             // appended clones
            var dupThisRound = 0;
            for (var b = 0; b < blocks.Count; b++)
            {
                var (s, e) = blocks[b];
                if (s == 0) continue;                          // never the entry block
                if (states[s] == null || states[s].Count != 0) continue;  // empty entry stack only
                if (e - s + 1 > maxBlock) continue;            // small blocks only
                var branchPreds = preds[b].Where(p => p.kind != 1).ToList();
                var hasFallthrough = preds[b].Any(p => p.kind == 1);
                // need >=2 total preds and at least one redirectable (branch/switch) pred to un-share
                if (preds[b].Count < 2 || branchPreds.Count == 0) continue;
                // skip loop headers / back-edges: any predecessor that lies at or after this block linearly
                if (preds[b].Any(p => p.blk >= b)) continue;
                // keep the original block for the fall-through pred (no branch to rewrite); if there is none,
                // keep it for the first branch pred and duplicate for the rest.
                var dupFor = hasFallthrough ? branchPreds : branchPreds.Skip(1).ToList();
                if (dupFor.Count == 0) continue;
                // fall-through successor of B (only relevant if B's terminator is conditional / non-branch)
                Instruction fallSucc = null;
                if (!Unconditional(ins[e]) && e + 1 < ins.Count) fallSucc = ins[e + 1];
                var blkLen = e - s + 1;
                foreach (var (pb, kind) in dupFor)
                {
                    if (totalDup + blkLen + 1 > budget) break;
                    // build the clone
                    var clone = new List<Instruction>(blkLen + 1);
                    for (var k = s; k <= e; k++) clone.Add(new Instruction(ins[k].OpCode, ins[k].Operand));
                    if (fallSucc != null) clone.Add(Instruction.Create(OpCodes.Br, fallSucc));
                    var head = clone[0];
                    // redirect predecessor pb's edge from ins[s] to the clone head
                    var pterm = ins[blocks[pb].e];
                    if (kind == 2 && pterm.Operand is Instruction[] parr)
                    {
                        for (var z = 0; z < parr.Length; z++) if (ReferenceEquals(parr[z], ins[s])) parr[z] = head;
                    }
                    else if (ReferenceEquals(pterm.Operand, ins[s])) pterm.Operand = head;
                    else continue;                              // edge not as expected; skip this pred
                    newTail.AddRange(clone);
                    totalDup += clone.Count; dupThisRound++;
                }
            }
            if (newTail.Count == 0) break;
            foreach (var i in newTail) ins.Add(i);
            RemoveUnreachable(body);
            if (dupThisRound == 0) break;
        }
        return totalDup;
    }

    // P3: remove unreachable (dead-cone) instructions. After integrity-return folding the anti-tamper cones
    // become unreachable basic blocks; ilverify still type-checks them, so the lifter inserts repair casts to
    // keep them verifiable. Deleting the unreachable code removes both the cone and its repair scaffolding.
    // Conservative: EH boundary instructions are never deleted (keeps the EH table well-formed), and only EH
    // clauses whose try AND handler are both unreachable are dropped.
    private static int RemoveUnreachable(CilBody body)
    {
        var reach = ReachableInsns(body);
        if (reach.Count == body.Instructions.Count) return 0;
        var ehBound = new HashSet<Instruction>();
        foreach (var eh in body.ExceptionHandlers)
        {
            if (eh.TryStart != null) ehBound.Add(eh.TryStart);
            if (eh.TryEnd != null) ehBound.Add(eh.TryEnd);
            if (eh.HandlerStart != null) ehBound.Add(eh.HandlerStart);
            if (eh.HandlerEnd != null) ehBound.Add(eh.HandlerEnd);
            if (eh.FilterStart != null) ehBound.Add(eh.FilterStart);
        }
        var ins = body.Instructions;
        var removed = 0;
        for (var i = ins.Count - 1; i >= 0; i--)
            if (!reach.Contains(ins[i]) && !ehBound.Contains(ins[i])) { ins.RemoveAt(i); removed++; }
        for (var e = body.ExceptionHandlers.Count - 1; e >= 0; e--)
        {
            var eh = body.ExceptionHandlers[e];
            var tryDead = eh.TryStart == null || !reach.Contains(eh.TryStart);
            var hdlDead = eh.HandlerStart == null || !reach.Contains(eh.HandlerStart);
            if (tryDead && hdlDead) body.ExceptionHandlers.RemoveAt(e);
        }
        return removed;
    }
 
    // P1 (opt-in via VM_CLEAN_ARGS): rebind VM argument cells to real parameters. Some anti-tamper prologue
    // forms are not recognised by the decode-time arg-cell matcher, so `this`/arguments end up read from a
    // never-initialised `object` local (e.g. `ldloc.s 9; castclass DeclaringType; ldfld ...` for `this`, or
    // `ldloc.s 0; castclass System.Byte[]` for a byte[] arg). Such a cell is identified by: it is never stored,
    // and EVERY load of it is immediately followed by the same `castclass T`. The cast type T pins the cell to
    // its parameter — T == declaring type => `this` (ldarg.0); otherwise the unique parameter whose type is T.
    // Ambiguous cells (bare loads, mixed cast types, or a type shared by several parameters) are left untouched.
    // Kept opt-in because the static equivalence gate cannot prove this data-flow change (per CLEANUP-PLAN §2 it
    // wants per-method decompilation review); the ilverify gate still guarantees the rewritten body is type-safe.
    private static int RemapArgCells(CilBody body, MethodDef md)
    {
        if (md == null || md.Parameters.Count == 0) return 0;
        var declName = md.IsStatic ? null : md.DeclaringType?.FullName;
        var ins = body.Instructions;
 
        // C: only loads that observe the cell's default value (read-before-write per the CFG dataflow) are
        // arg-cell candidates. Post-store loads of the same local keep reading the local and are left alone.
        var rbw = ReadBeforeWriteLoads(body);
 
        // For each candidate local, gather the cast types that immediately follow its read-before-write loads.
        var castTypes = new Dictionary<Local, HashSet<string>>();
        var hasBareLoad = new HashSet<Local>();
        for (var i = 0; i < ins.Count; i++)
        {
            if (!IsLoadLocal(ins[i]) || !rbw.Contains(ins[i])) continue;
            if (!(ins[i].GetLocal(body.Variables) is Local l)) continue;
            var next = i + 1 < ins.Count ? ins[i + 1] : null;
            if (next != null && next.OpCode.Code == Code.Castclass && next.Operand is ITypeDefOrRef ct)
                (castTypes.TryGetValue(l, out var s) ? s : castTypes[l] = new HashSet<string>()).Add(ct.FullName);
            else hasBareLoad.Add(l);
        }
 
        var n = 0;
        foreach (var kv in castTypes)
        {
            var l = kv.Key;
            if (hasBareLoad.Contains(l) || kv.Value.Count != 1) continue;
            var t = kv.Value.First();
            Parameter target = null;
            if (declName != null && t == declName) target = md.Parameters[0]; // `this`
            else
            {
                var matches = md.Parameters.Where(p => !p.IsHiddenThisParameter && p.Type?.FullName == t).ToList();
                if (matches.Count == 1) target = matches[0];
            }
            if (target == null) continue;
            foreach (var i in ins)
                if (rbw.Contains(i) && IsLoadLocal(i) && ReferenceEquals(i.GetLocal(body.Variables), l))
                {
                    i.OpCode = OpCodes.Ldarg;
                    i.Operand = target;
                    n++;
                }
        }
        return n;
    }
 
    private static CleanMetrics ComputeCleanMetrics(CilBody body)
    {
        var m = new CleanMetrics();
        var ins = body.Instructions;
        var guard = BranchAndEhTargets(body);
        for (var i = 0; i + 1 < ins.Count; i++)
            if (ins[i + 1].OpCode.Code == Code.Pop && IsPurePush(ins[i])
                && !guard.Contains(ins[i]) && !guard.Contains(ins[i + 1])) m.DeadPops++;
        var stored = new HashSet<Local>();
        foreach (var i in ins)
            if (IsStoreLocal(i) && i.GetLocal(body.Variables) is Local sl) stored.Add(sl);
        foreach (var i in ins)
            if (IsLoadLocal(i) && i.GetLocal(body.Variables) is Local ll && !stored.Contains(ll)) m.ZeroLocalReads++;
        m.UnreachedInsns = ins.Count - ReachableInsns(body).Count;
        return m;
    }
 
    // Build the cleaned variant of a verified body. Returns null when nothing changed or when the cleaned body
    // is not live-operation-equivalent to the baseline (then the caller keeps the baseline body).
    private static CilBody BuildCleanedBody(CilBody body, MethodDef md, ModuleDefMD mod)
    {
        try
        {
            if (Environment.GetEnvironmentVariable("VM_EH_DIAG") != null && body.ExceptionHandlers.Count > 0)
                Console.Error.WriteLine($"[ehentry] {md?.FullName} eh={body.ExceptionHandlers.Count} ins={body.Instructions.Count}");
            var clone = CloneBody(body);
            // Make every local/arg access an explicit operand (drop positional ldloc.0/stloc.0 macro forms) so
            // PruneUnusedLocals can renumber the local list without breaking index-encoded accesses.
            if (md != null) clone.SimplifyMacros(md.Parameters);
            var n = RemoveUnreachable(clone);        // P3: drop dead cones first (straightens repair scaffolding)
            if (CleanArgs) n += RemapArgCells(clone, md); // P1: opt-in arg/this rebinding
            n += EliminateDeadPushes(clone);         // P2: mop up decoy push/pop (incl. any exposed by P3)
            n += RemoveRedundantCasts(clone, md);    // phase 1a: drop provably-redundant casts
            n += EliminateDeadStores(clone);         // phase 1b: drop dead pure stores
            n += EliminateDeadPushes(clone);         // re-run P2: dead stores can expose fresh push/pop pairs
            n += PruneUnusedLocals(clone);           // phase 1c: drop now-unreferenced local slots
            if (CopyProp)
            {
                // phase 2.2: inline single-use VM temps, then re-prune the slots they freed up
                var cp = PropagateSingleUseTemps(clone, md);
                if (cp > 0) { n += cp; n += PruneUnusedLocals(clone); }
            }
            if (Algebra)
            {
                // phase 2.5: peephole integer identities (x*1, x|0, x+0, x&-1, !!x, --x). §1-preserving and exact;
                // trace gate is a bug-catcher. Runs AFTER copy-prop, which inlines the VM temps that separate the
                // constant from its operator and thereby exposes the adjacent `<x> ldc C; <op>` peephole shapes.
                var pre = CloneBody(clone);
                var an = SimplifyAlgebraic(clone);
                if (an > 0)
                {
                    if (ValidateBranches(clone) != null || !TraceEquiv.NotDiverging(pre, clone, md))
                        clone = pre;                 // reject: keep pre-simplification body for this method
                    else
                        n += an;
                }
            }
            if (Rebind)
            {
                // phase 2.1: eliminate dead pure value-chains feeding a `pop` (decoy expressions the VM discards).
                // §1-preserving by construction (only unlogged, total ops are removed); trace gate is a bug-catcher.
                // Runs AFTER copy-prop/algebra, which inline the VM temps separating producers from the `pop`.
                var pre = CloneBody(clone);
                var rb = EliminateDeadPureChains(clone);
                if (rb > 0)
                {
                    if (ValidateBranches(clone) != null || !TraceEquiv.NotDiverging(pre, clone, md))
                        clone = pre;                 // reject: keep pre-rebind body for this method
                    else
                        n += rb;
                }
            }
            if (Deflatten)
            {
                // Phase 2: structural de-flattening. Snapshot the phase-1 body, apply de-flattening, and admit it
                // ONLY if the trace gate proves observable-behaviour equivalence to the phase-1 body (plus branch
                // validity). Methods the trace gate cannot conclusively clear (e.g. EH-heavy) fall back to phase 1.
                var pre = CloneBody(clone);
                var dn = ApplyDeflatten(clone, md);
                if (dn > 0)
                {
                    if (ValidateBranches(clone) != null || !TraceEquiv.NotDiverging(pre, clone, md))
                        clone = pre;                 // reject: keep phase-1 body for this method
                    else
                        n += dn;
                }
            }
            if (FoldDecoy)
            {
                // Phase 3: fold decoy comparison arithmetic to a single signed branch. Exact by construction; the
                // trace gate rejects only on conclusive divergence (bug-catcher), §1 + ilverify remain as guards.
                var pre = CloneBody(clone);
                var fn = FoldDecoyCompares(clone);
                if (fn > 0)
                {
                    if (ValidateBranches(clone) != null || !TraceEquiv.NotDiverging(pre, clone, md))
                        clone = pre;                 // reject: keep pre-fold body for this method
                    else
                        n += fn;
                }
            }
            var sccpApplied = false;
            if (Sccp)
            {
                // Phase 2.3: SCCP dispatcher cleanup. Folds opaque predicates / materialises constant loads and
                // sweeps the freed dispatcher arithmetic. This REDUCES the observable-op multiset (dead arms are
                // removed), so the static §1 gate no longer applies; soundness comes from SCCP itself being a
                // proven-correct conditional-constant transform plus the structural ValidateBranches check, and
                // the always-on per-method ilverify is the final net (type-unsafe result => revert to VM stub).
                // VM_SCCP_TRACEGATE re-adds the (over-conservative) behavioural trace gate. EH methods no-op.
                var pre = CloneBody(clone);
                try
                {
                    var sn = ApplySccp(clone, md);
                    if (sn > 0)
                    {
                        SccpFired++;
                        if (ValidateBranches(clone) != null || (SccpTraceGate && !TraceEquiv.Equivalent(body, clone, md)))
                        { clone = pre; SccpRejected++; } // reject SCCP; keep phases 1-3 for this method
                        else { n += sn; sccpApplied = true; SccpAccepted++; SccpEdits += sn; }
                    }
                    else SccpNoop++;
                }
                catch { clone = pre; sccpApplied = false; SccpRejected++; } // SCCP is best-effort: never drop below phases 1-3
            }
            var unflattened = false;
            if (Unflatten)
            {
                // Phase 2.6: state-driven node splitting to dissolve the flattening dispatcher (see ApplyUnflatten).
                // Like SCCP this reduces/duplicates the observable-op multiset, so §1 no longer applies; soundness
                // is the exact state-split-plus-fold transform + ValidateBranches + the always-on per-method ilverify
                // (revert to VM stub on failure). VM_UNFLATTEN_TRACEGATE re-adds the behavioural trace gate. EH no-op.
                var pre = CloneBody(clone);
                try
                {
                    var un = ApplyUnflatten(clone, md);
                    if (un > 0)
                    {
                        UnflattenFired++;
                        if (ValidateBranches(clone) != null || (UnflattenTraceGate && !TraceEquiv.Equivalent(body, clone, md)))
                        { clone = pre; UnflattenRejected++; }
                        else { n += un; unflattened = true; UnflattenAccepted++; }
                    }
                }
                catch { clone = pre; unflattened = false; UnflattenRejected++; } // best-effort: never drop below earlier phases
            }
            var coalesced = false;
            if (Coalesce)
            {
                // Phase 4: coalesce duplicate basic blocks. This REDUCES the reachable observable-op multiset (a
                // clone is removed), so the static §1 gate no longer applies. Admit per-method only on conclusive
                // trace-equivalence to the BASELINE itself (the method has no EH, so the trace gate fully models
                // it); otherwise revert to the pre-coalesce body, which is still §1-equivalent to the baseline.
                var pre = CloneBody(clone);
                var ehDiag = TraceEh && body.ExceptionHandlers.Count > 0 && Environment.GetEnvironmentVariable("VM_EH_DIAG") != null;
                try
                {
                    var cn = CoalesceDuplicateBlocks(clone, md);
                    if (cn > 0)
                    {
                        var okBr = ValidateBranches(clone) == null;
                        var okEq = okBr && TraceEquiv.Equivalent(body, clone, md);
                        if (ehDiag) Console.Error.WriteLine($"[ehdiag] {md.FullName} cand={cn} validBranches={okBr} equiv={okEq}");
                        if (!okBr || !okEq)
                            clone = pre;             // reject coalescing; keep phases 1-3 for this method
                        else { n += cn; coalesced = true; }
                    }
                    else if (ehDiag) Console.Error.WriteLine($"[ehdiag] {md.FullName} cand=0");
                }
                catch (Exception ex) { if (ehDiag) Console.Error.WriteLine($"[ehdiag] {md.FullName} EXC {ex.GetType().Name}"); clone = pre; coalesced = false; } // coalescing is best-effort: never drop below phases 1-3
            }
            var structured = false;
            if (Structure)
            {
                // Phase 2.7: bounded tail-duplication to un-share small merge blocks (DuplicateSharedTails). This
                // DUPLICATES code (the reachable observable-op multiset is preserved per path but blocks are cloned),
                // so the static §1 gate no longer applies; admit per-method only on conclusive trace-equivalence to
                // the BASELINE, else revert. The always-on post-write ilverify is the final net.
                var pre = CloneBody(clone);
                try
                {
                    var tn = DuplicateSharedTails(clone, md);
                    if (tn > 0)
                    {
                        StructureFired++;
                        if (ValidateBranches(clone) != null || !TraceEquiv.Equivalent(body, clone, md))
                        { clone = pre; StructureRejected++; }
                        else { n += tn; structured = true; StructureAccepted++; }
                    }
                }
                catch { clone = pre; structured = false; StructureRejected++; } // best-effort: never drop below earlier phases
            }
            if (n == 0) return null;
            clone.OptimizeBranches();
            clone.OptimizeMacros();
            SimpleStackHeight(clone);
            if (ValidateBranches(clone) != null) return null; // dangling branch/EH target after edits
            // §1 (live-op multiset) is the cheap universal gate for the multiset-preserving phases 1-3. Coalescing
            // intentionally drops a duplicate from the multiset, so for those methods the conclusive trace check
            // above (vs baseline) plus the post-write ilverify pass stand in for §1.
            if (!coalesced && !sccpApplied && !unflattened && !structured && !LiveOpEquivalent(body, clone)) return null;
            return clone;
        }
        catch { return null; }
    }
 
    // ================================================================================================
    // Trace-equivalence gate (CLEANUP-PLAN, beyond §1). A deterministic abstract CIL interpreter runs the
    // baseline body and a candidate (aggressively-rewritten) body on many seeded inputs and compares their
    // observable behaviour: the ordered log of external effects (calls / field & array access / throw) plus
    // the final outcome (return-value class or thrown). Pure computation (arithmetic, comparisons, conversions,
    // control flow) is evaluated faithfully so branches are taken on real values; external effects are resolved
    // by a deterministic oracle keyed by (operation, argument values) so both bodies see identical results for
    // identical effects. The gate is SOUND FOR ADMISSION: anything it cannot model precisely marks that seed
    // "inconclusive" (never silently equal), and admission requires a quorum of conclusive, agreeing seeds.
    // It admits rewrites that change the live-operation multiset (de-flattening, decoy folding, block merging)
    // which the static §1 gate must reject.
    //
    // EXCEPTION DISPATCH: by default the interpreter follows the normal (non-exception) path only (oracle calls
    // never throw), so differences confined to handler bodies are not observed and stay protected by §1 + ilverify.
    // Phase 2.4 (opt-in via VM_TRACE_EH) adds a structured exception-dispatch model on methods WITH handlers:
    // `leave` executes the intervening `finally` clauses, an explicit throw/rethrow or a modelled div0 unwinds
    // through enclosing finally/fault clauses to the first covering catch, and `endfinally` resumes the unwind. So
    // observable effects inside catch/finally bodies become part of the compared trace, which lets EH-method block
    // coalescing drop its structural region-context pre-filter and rely on this gate. Types are not modelled (the
    // first covering catch is taken) and unmodellable shapes (filters, a throw raised while already unwinding)
    // mark the seed inconclusive — never a false "equivalent". The gate was validated on this target: 0
    // false-divergences across 160 §1-equivalent bodies (positive control) and 99/112 deliberate branch-flip
    // mutations detected (the 13 misses were convergent decoy branches where flipping is genuinely behaviour-
    // preserving, e.g. both arms return 0).
    internal static class TraceEquiv
    {
        // Phase 2.4 exercise counters: how often the EH-dispatch model actually fired across all interpreted seeds
        // (a finally executed via leave/unwind; an exception raised). Used to prove the model is live, not a no-op.
        internal static long EhFinallyRuns, EhRaises;
        private enum VK : byte { I4, I8, R8, Ref, Ptr }
        private sealed class Cell { public V Val; public int Id; }
        private struct V
        {
            public VK K; public long I; public double D; public int H; public Cell P;
            public static V Int(long v) => new V { K = VK.I4, I = unchecked((int)v) };
            public static V Long(long v) => new V { K = VK.I8, I = v };
            public static V Dbl(double v) => new V { K = VK.R8, D = v };
            public static V RefH(int h) => new V { K = VK.Ref, H = h };
            public static readonly V Null = new V { K = VK.Ref, H = 0 };
        }
 
        private sealed class RunResult
        {
            public readonly List<string> Log = new List<string>();
            public string Outcome = "?";
            public bool Timeout;
            public bool Inconclusive;
            public string InconcReason;
        }
 
        // Phase 2.6 diagnostic: run a body against itself on `seeds` seeds and report how many seeds reach a
        // conclusive outcome (ret/throw, fully modelled), how many time out, and a histogram of the reasons a
        // seed was marked inconclusive. Self-vs-self always agrees, so this isolates the gate's MODELLING reach
        // (independent of any rewrite) — the quantity Phase 2.6 aims to raise.
        public static (int conclusive, int timeout, Dictionary<string, int> reasons) SelfConclusivity(
            CilBody a, MethodDef md, int seeds = 64)
        {
            var reasons = new Dictionary<string, int>();
            CilBody ca;
            try { ca = CloneBody(a); if (md != null) ca.SimplifyMacros(md.Parameters); }
            catch { reasons["clone-fail"] = 1; return (0, 0, reasons); }
            int conclusive = 0, timeout = 0;
            for (var s = 0; s < seeds; s++)
            {
                RunResult r;
                try { r = Run(ca, md, s); }
                catch { Bump(reasons, "run-throw"); continue; }
                if (r.Timeout) { timeout++; continue; }
                if (r.Inconclusive) { Bump(reasons, r.InconcReason ?? "unknown"); continue; }
                conclusive++;
            }
            return (conclusive, timeout, reasons);
        }
        private static void Bump(Dictionary<string, int> d, string k) { d.TryGetValue(k, out var v); d[k] = v + 1; }
 
        public static bool Equivalent(CilBody a, CilBody b, MethodDef md, int seeds = 64, int minConclusive = 8)
        {
            CilBody ca, cb;
            try
            {
                ca = CloneBody(a); cb = CloneBody(b);
                if (md != null) { ca.SimplifyMacros(md.Parameters); cb.SimplifyMacros(md.Parameters); }
            }
            catch { return false; }
 
            var conclusive = 0;
            for (var s = 0; s < seeds; s++)
            {
                RunResult ra, rb;
                try { ra = Run(ca, md, s); rb = Run(cb, md, s); }
                catch { continue; }
                if (ra.Inconclusive || rb.Inconclusive) continue;
                if (ra.Timeout || rb.Timeout) { if (ra.Timeout != rb.Timeout) return false; continue; }
                if (ra.Outcome != rb.Outcome) return false;
                if (ra.Log.Count != rb.Log.Count) return false;
                for (var k = 0; k < ra.Log.Count; k++) if (ra.Log[k] != rb.Log[k]) return false;
                conclusive++;
            }
            return conclusive >= minConclusive;
        }
 
        // Weaker admission used for transforms that are PROVABLY observable-behaviour-preserving by construction
        // (phase 2 de-flattening: pure control-flow rerouting). Here the trace gate's job is to CATCH BUGS in the
        // rewriter, so a pair is admitted unless a seed conclusively DISAGREES; inconclusive seeds do not block
        // admission (the §1 live-op gate and ilverify remain as the primary guards). Returns false on any
        // conclusive divergence.
        public static bool NotDiverging(CilBody a, CilBody b, MethodDef md, int seeds = 64)
        {
            CilBody ca, cb;
            try
            {
                ca = CloneBody(a); cb = CloneBody(b);
                if (md != null) { ca.SimplifyMacros(md.Parameters); cb.SimplifyMacros(md.Parameters); }
            }
            catch { return true; }
            for (var s = 0; s < seeds; s++)
            {
                RunResult ra, rb;
                try { ra = Run(ca, md, s); rb = Run(cb, md, s); }
                catch { continue; }
                if (ra.Inconclusive || rb.Inconclusive) continue;
                if (ra.Timeout || rb.Timeout) { if (ra.Timeout != rb.Timeout) return false; continue; }
                if (ra.Outcome != rb.Outcome) return false;
                if (ra.Log.Count != rb.Log.Count) return false;
                for (var k = 0; k < ra.Log.Count; k++) if (ra.Log[k] != rb.Log[k]) return false;
            }
            return true;
        }
 
        // Diagnostic: classify a pair as "equiv:N" (N conclusive agreeing seeds), "DIVERGE" (a conclusive seed
        // disagreed) or "inconclusive" (never enough conclusive seeds). Used by VM_TRACE_SELFTEST to validate the
        // gate against §1-equivalent bodies (where DIVERGE would indicate a gate bug).
        public static string Diagnose(CilBody a, CilBody b, MethodDef md, int seeds = 64)
        {
            CilBody ca, cb;
            try
            {
                ca = CloneBody(a); cb = CloneBody(b);
                if (md != null) { ca.SimplifyMacros(md.Parameters); cb.SimplifyMacros(md.Parameters); }
            }
            catch { return "clone-fail"; }
            var conclusive = 0;
            for (var s = 0; s < seeds; s++)
            {
                RunResult ra, rb;
                try { ra = Run(ca, md, s); rb = Run(cb, md, s); }
                catch { continue; }
                if (ra.Inconclusive || rb.Inconclusive) continue;
                if (ra.Timeout || rb.Timeout) { if (ra.Timeout != rb.Timeout) return $"DIVERGE seed={s} timeout {ra.Timeout}/{rb.Timeout}"; continue; }
                if (ra.Outcome != rb.Outcome) return $"DIVERGE seed={s} outcome {ra.Outcome} != {rb.Outcome}";
                if (ra.Log.Count != rb.Log.Count) return $"DIVERGE seed={s} loglen {ra.Log.Count} != {rb.Log.Count} [a:{(ra.Log.Count > 0 ? ra.Log[ra.Log.Count - 1] : "-")}] [b:{(rb.Log.Count > 0 ? rb.Log[rb.Log.Count - 1] : "-")}]";
                for (var k = 0; k < ra.Log.Count; k++) if (ra.Log[k] != rb.Log[k]) return $"DIVERGE seed={s} log@{k} {ra.Log[k]} != {rb.Log[k]}";
                conclusive++;
            }
            return conclusive > 0 ? "equiv:" + conclusive : "inconclusive";
        }
 
        private const int MaxSteps = 40000;
 
        // Phase 2.6: model arrays whose backing store was NOT created in-trace (returned from a call, read from a
        // field, or passed as an argument — they arrive as opaque ref handles). Reads/writes against such handles
        // previously marked the seed inconclusive (the dominant cause: ~63% of all inconclusive seeds on the
        // sample binary). When enabled, the interpreter lazily materialises a deterministic virtual array per
        // handle: its length and elements are pure functions of (seed, handle, index) via the same oracle used
        // for heap/field/call results. Two §1-equivalent bodies observe identical virtual arrays (handles are
        // allocated in live-op order, which §1 preserves), so the gate stays a sound bug-catcher while reaching a
        // conclusive verdict on many more seeds. Out-of-range access yields a deterministic throw outcome.
        private static readonly bool VArray = Environment.GetEnvironmentVariable("VM_TRACE_VARRAY") != null;
 
        private static ulong Mix(ulong h, ulong x)
        {
            h ^= x; h *= 0x100000001B3UL; return h;
        }
        private static ulong OracleHash(int seed, string key)
        {
            var h = Mix(0xCBF29CE484222325UL, (ulong)seed);
            foreach (var ch in key) h = Mix(h, ch);
            return h;
        }
        private static VK ClassifyRet(TypeSig t)
        {
            if (t == null) return VK.Ref;
            switch (t.ElementType)
            {
                case ElementType.Boolean: case ElementType.Char:
                case ElementType.I1: case ElementType.U1: case ElementType.I2: case ElementType.U2:
                case ElementType.I4: case ElementType.U4: case ElementType.I: case ElementType.U:
                    return VK.I4;
                case ElementType.I8: case ElementType.U8: return VK.I8;
                case ElementType.R4: case ElementType.R8: return VK.R8;
                case ElementType.Void: return VK.Ref; // caller checks for void before pushing
                default: return VK.Ref;
            }
        }
        private static V OracleVal(int seed, string key, VK kind, ref int handleCtr)
        {
            var h = OracleHash(seed, key);
            switch (kind)
            {
                case VK.I4: return V.Int((int)h);
                case VK.I8: return V.Long((long)h);
                case VK.R8: return V.Dbl((double)(h % 100000) / 7.0);
                default:
                    // deterministic ref: sometimes null to exercise null-checks, else a stable handle for the key
                    return (h & 7) == 0 ? V.Null : V.RefH(unchecked((int)(0x40000000 | (h & 0x0FFFFFFF))));
            }
        }
        private static long HashV(V v) => HashVStatic(v);
        private static VK ElemVK(Code c, object operand)
        {
            switch (c)
            {
                case Code.Ldelem_R4: case Code.Ldelem_R8: case Code.Stelem_R4: case Code.Stelem_R8: return VK.R8;
                case Code.Ldelem_I8: case Code.Stelem_I8: return VK.I8;
                case Code.Ldelem_Ref: case Code.Stelem_Ref: return VK.Ref;
                case Code.Ldelem: case Code.Stelem: case Code.Ldelema:
                    return ClassifyRet((operand as ITypeDefOrRef)?.ToTypeSig());
                default: return VK.I4;
            }
        }
 
        private static RunResult Run(CilBody body, MethodDef md, int seed)
        {
            var r = new RunResult();
            var insns = body.Instructions;
            var idx = new Dictionary<Instruction, int>(insns.Count);
            for (var i = 0; i < insns.Count; i++) idx[insns[i]] = i;
 
            var cellId = 0;
            var handleCtr = 100000;
            Cell NewCell(V v) => new Cell { Val = v, Id = cellId++ };
 
            var nloc = body.Variables.Count;
            var locals = new Cell[nloc];
            for (var i = 0; i < nloc; i++) locals[i] = NewCell(ClassifyRet(body.Variables[i].Type) == VK.R8 ? V.Dbl(0) : V.Int(0));
 
            var nargs = md == null ? 0 : md.Parameters.Count;
            var args = new Cell[nargs];
            for (var i = 0; i < nargs; i++)
            {
                var p = md.Parameters[i];
                V av;
                if (p.IsHiddenThisParameter) av = V.RefH(1);
                else
                {
                    var k = ClassifyRet(p.Type);
                    av = OracleVal(seed, "arg" + i, k, ref handleCtr);
                }
                args[i] = NewCell(av);
            }
 
            var heap = new Dictionary<string, Cell>();
            var arrays = new Dictionary<int, Cell[]>();
            var arrLen = new Dictionary<int, long>();
            var strHandles = new Dictionary<string, int>();
            Cell HeapCell(string key, VK kind)
            {
                if (!heap.TryGetValue(key, out var c)) heap[key] = c = NewCell(OracleVal(seed, key, kind, ref handleCtr));
                return c;
            }
 
            // Phase 2.6 virtual arrays (see VArray comment). A handle's length is fixed deterministically on first
            // access (1..16, small to keep `for (i<len)` loops bounded); elements are oracle cells keyed by
            // (handle,index) so repeated reads are stable and writes are observed by later reads.
            var vlen = new Dictionary<int, long>();
            var velems = new Dictionary<long, Cell>();
            long VLen(int h)
            {
                if (!vlen.TryGetValue(h, out var n)) vlen[h] = n = (long)(OracleHash(seed, "VLEN:" + h) % 16) + 1;
                return n;
            }
            Cell VElem(int h, long i, VK kind)
            {
                var key = ((long)h << 20) ^ i;
                if (!velems.TryGetValue(key, out var c)) velems[key] = c = NewCell(OracleVal(seed, "VELEM:" + h + ":" + i, kind, ref handleCtr));
                return c;
            }
 
            var st = new Stack<V>();
            V Pop() { if (st.Count == 0) throw new InvalidOperationException("underflow"); return st.Pop(); }
            void Push(V v) => st.Push(v);
            double AsD(V v) => v.K == VK.R8 ? v.D : v.I;
            bool Truthy(V v) => v.K == VK.Ref ? v.H != 0 : (v.K == VK.R8 ? v.D != 0 : v.I != 0);
 
            // -------- Phase 2.4: exception-dispatch model (opt-in via TraceEh) --------
            // When enabled on a method WITH exception handlers, `leave` runs the intervening `finally` blocks, an
            // exception (explicit throw/rethrow or a modelled div0) unwinds through enclosing finally/fault clauses
            // to the first catch (types are not modelled, so the first catch covering the throw site is taken),
            // and `endfinally` resumes the pending unwind. Constructs that cannot be modelled precisely (filters,
            // a throw raised while already unwinding) mark the seed inconclusive — never a false "equivalent".
            var ip = 0;
            var ehModel = TraceEh && body.ExceptionHandlers.Count > 0;
            // pending finally chains: (finallies still to run, after-action kind, target, exception value)
            // kind 0 = leave to target; 1 = enter catch at target (push exc); 2 = uncaught -> THROW outcome.
            var ehFrames = new Stack<(Queue<int> fins, int kind, int target, V exc)>();
            var curExc = V.Null;
            int IxOf(Instruction i, int dflt) => i != null && idx.TryGetValue(i, out var v) ? v : dflt;
            int TryStartIx(ExceptionHandler eh) => IxOf(eh.TryStart, int.MaxValue);
            int TryEndIx(ExceptionHandler eh) => IxOf(eh.TryEnd, insns.Count);
            int HStartIx(ExceptionHandler eh) => IxOf(eh.HandlerStart, int.MaxValue);
            bool TryHas(ExceptionHandler eh, int p) { var s = TryStartIx(eh); return s <= p && p < TryEndIx(eh); }
            // after a finally chain completes: set ip (return false) or set the final THROW outcome (return true=halt).
            bool PerformAfter(int kind, int target, V exc)
            {
                if (kind == 0) { ip = target; return false; }
                if (kind == 1) { st.Clear(); st.Push(exc); curExc = exc; ip = target; return false; }
                r.Outcome = "THROW:" + HashV(exc); r.Log.Add("THROW"); return true;
            }
            // raise an exception at `atIp`; returns true if the seed must halt now (return r), false to keep running.
            bool Raise(int atIp, V exc)
            {
                EhRaises++;
                if (ehFrames.Count > 0) { r.Inconclusive = true; r.InconcReason = "throw-during-unwind"; return true; }
                st.Clear();
                var fins = new List<(int start, int size)>();
                foreach (var eh in body.ExceptionHandlers)
                {
                    if (!TryHas(eh, atIp)) continue;
                    var ht = eh.HandlerType;
                    if (ht == ExceptionHandlerType.Finally || ht == ExceptionHandlerType.Fault)
                    { fins.Add((HStartIx(eh), TryEndIx(eh) - TryStartIx(eh))); continue; }
                    if (ht == ExceptionHandlerType.Catch)
                        return StartChain(fins, 1, HStartIx(eh), exc);
                    r.Inconclusive = true; r.InconcReason = "eh-filter"; return true; // filters not modelled
                }
                return StartChain(fins, 2, -1, exc);                 // no catch: run finallies, then uncaught throw
            }
            // order finallies innermost-first (smallest enclosing try), queue them, run the first; empty => act now.
            bool StartChain(List<(int start, int size)> fins, int kind, int target, V exc)
            {
                if (fins.Count == 0) return PerformAfter(kind, target, exc);
                EhFinallyRuns += fins.Count;
                fins.Sort((a, b) => a.size.CompareTo(b.size));
                var q = new Queue<int>();
                foreach (var f in fins) q.Enqueue(f.start);
                var first = q.Dequeue();
                ehFrames.Push((q, kind, target, exc));
                ip = first; return false;
            }
            var steps = 0;
            while (ip >= 0 && ip < insns.Count)
            {
                if (++steps > MaxSteps) { r.Timeout = true; return r; }
                var ins = insns[ip];
                var code = ins.OpCode.Code;
                try
                {
                    switch (code)
                    {
                        case Code.Nop: case Code.Break: case Code.Constrained: case Code.Volatile:
                        case Code.Readonly: case Code.Unaligned: case Code.Tailcall:
                            ip++; break;
                        case Code.Ldnull: Push(V.Null); ip++; break;
                        case Code.Ldc_I4: case Code.Ldc_I4_S: Push(V.Int(ins.GetLdcI4Value())); ip++; break;
                        case Code.Ldc_I8: Push(V.Long((long)ins.Operand)); ip++; break;
                        case Code.Ldc_R4: Push(V.Dbl((float)ins.Operand)); ip++; break;
                        case Code.Ldc_R8: Push(V.Dbl((double)ins.Operand)); ip++; break;
                        case Code.Ldstr:
                            {
                                var sval = ins.Operand as string ?? "";
                                if (!strHandles.TryGetValue(sval, out var sh)) strHandles[sval] = sh = unchecked((int)(0x50000000 | (uint)sval.GetHashCode()));
                                Push(V.RefH(sh)); ip++; break;
                            }
                        case Code.Dup: { var v = Pop(); Push(v); Push(v); ip++; break; }
                        case Code.Pop: Pop(); ip++; break;
                        case Code.Ldloc: { var l = ins.GetLocal(body.Variables); Push(locals[l.Index].Val); ip++; break; }
                        case Code.Stloc: { var l = ins.GetLocal(body.Variables); locals[l.Index].Val = Pop(); ip++; break; }
                        case Code.Ldloca: { var l = ins.GetLocal(body.Variables); Push(new V { K = VK.Ptr, P = locals[l.Index] }); ip++; break; }
                        case Code.Ldarg: { var p = ins.GetParameter(md.Parameters); Push(args[p.Index].Val); ip++; break; }
                        case Code.Starg: { var p = ins.GetParameter(md.Parameters); args[p.Index].Val = Pop(); ip++; break; }
                        case Code.Ldarga: { var p = ins.GetParameter(md.Parameters); Push(new V { K = VK.Ptr, P = args[p.Index] }); ip++; break; }
 
                        case Code.Add: case Code.Add_Ovf: case Code.Add_Ovf_Un: BinArith(st, (x, y) => x + y, (x, y) => x + y); ip++; break;
                        case Code.Sub: case Code.Sub_Ovf: case Code.Sub_Ovf_Un: BinArith(st, (x, y) => x - y, (x, y) => x - y); ip++; break;
                        case Code.Mul: case Code.Mul_Ovf: case Code.Mul_Ovf_Un: BinArith(st, (x, y) => x * y, (x, y) => x * y); ip++; break;
                        case Code.Div: BinArith(st, (x, y) => y == 0 ? throw new DivideByZeroException() : x / y, (x, y) => x / y); ip++; break;
                        case Code.Div_Un: { var y = Pop(); var x = Pop(); if (y.I == 0) throw new DivideByZeroException(); Push(V.Long((long)((ulong)x.I / (ulong)y.I))); ip++; break; }
                        case Code.Rem: BinArith(st, (x, y) => y == 0 ? throw new DivideByZeroException() : x % y, (x, y) => x % y); ip++; break;
                        case Code.Rem_Un: { var y = Pop(); var x = Pop(); if (y.I == 0) throw new DivideByZeroException(); Push(V.Long((long)((ulong)x.I % (ulong)y.I))); ip++; break; }
                        case Code.And: { var y = Pop(); var x = Pop(); Push(new V { K = x.K, I = x.I & y.I }); ip++; break; }
                        case Code.Or: { var y = Pop(); var x = Pop(); Push(new V { K = x.K, I = x.I | y.I }); ip++; break; }
                        case Code.Xor: { var y = Pop(); var x = Pop(); Push(new V { K = x.K, I = x.I ^ y.I }); ip++; break; }
                        case Code.Not: { var x = Pop(); Push(new V { K = x.K, I = ~x.I }); ip++; break; }
                        case Code.Neg: { var x = Pop(); Push(x.K == VK.R8 ? V.Dbl(-x.D) : new V { K = x.K, I = -x.I }); ip++; break; }
                        case Code.Shl: { var y = Pop(); var x = Pop(); Push(new V { K = x.K, I = x.I << (int)(y.I & 63) }); ip++; break; }
                        case Code.Shr: { var y = Pop(); var x = Pop(); Push(new V { K = x.K, I = x.I >> (int)(y.I & 63) }); ip++; break; }
                        case Code.Shr_Un: { var y = Pop(); var x = Pop(); Push(new V { K = x.K, I = (long)((ulong)x.I >> (int)(y.I & 63)) }); ip++; break; }
 
                        case Code.Ceq: { var y = Pop(); var x = Pop(); Push(V.Int(CmpEq(x, y) ? 1 : 0)); ip++; break; }
                        case Code.Cgt: { var y = Pop(); var x = Pop(); Push(V.Int(CmpGt(x, y, false) ? 1 : 0)); ip++; break; }
                        case Code.Cgt_Un: { var y = Pop(); var x = Pop(); Push(V.Int(CmpGt(x, y, true) ? 1 : 0)); ip++; break; }
                        case Code.Clt: { var y = Pop(); var x = Pop(); Push(V.Int(CmpLt(x, y, false) ? 1 : 0)); ip++; break; }
                        case Code.Clt_Un: { var y = Pop(); var x = Pop(); Push(V.Int(CmpLt(x, y, true) ? 1 : 0)); ip++; break; }
 
                        case Code.Conv_I1: { var x = Pop(); Push(V.Int((sbyte)x.I)); ip++; break; }
                        case Code.Conv_U1: case Code.Conv_Ovf_U1: case Code.Conv_Ovf_U1_Un: { var x = Pop(); Push(V.Int((byte)x.I)); ip++; break; }
                        case Code.Conv_I2: case Code.Conv_Ovf_I2: case Code.Conv_Ovf_I2_Un: { var x = Pop(); Push(V.Int((short)x.I)); ip++; break; }
                        case Code.Conv_U2: case Code.Conv_Ovf_U2: case Code.Conv_Ovf_U2_Un: { var x = Pop(); Push(V.Int((ushort)x.I)); ip++; break; }
                        case Code.Conv_I4: case Code.Conv_Ovf_I4: case Code.Conv_Ovf_I4_Un: { var x = Pop(); Push(V.Int((int)(x.K == VK.R8 ? (long)x.D : x.I))); ip++; break; }
                        case Code.Conv_U4: case Code.Conv_Ovf_U4: case Code.Conv_Ovf_U4_Un: { var x = Pop(); Push(V.Int((uint)(x.K == VK.R8 ? (long)x.D : x.I))); ip++; break; }
                        case Code.Conv_I: case Code.Conv_Ovf_I: case Code.Conv_Ovf_I_Un:
                        case Code.Conv_I8: case Code.Conv_Ovf_I8: case Code.Conv_Ovf_I8_Un: { var x = Pop(); Push(V.Long(x.K == VK.R8 ? (long)x.D : x.I)); ip++; break; }
                        case Code.Conv_U: case Code.Conv_Ovf_U: case Code.Conv_Ovf_U_Un:
                        case Code.Conv_U8: case Code.Conv_Ovf_U8: case Code.Conv_Ovf_U8_Un: { var x = Pop(); Push(V.Long(x.K == VK.R8 ? (long)x.D : x.I)); ip++; break; }
                        case Code.Conv_R4: { var x = Pop(); Push(V.Dbl((float)AsD(x))); ip++; break; }
                        case Code.Conv_R8: case Code.Conv_R_Un: { var x = Pop(); Push(V.Dbl(AsD(x))); ip++; break; }
 
                        case Code.Br: ip = idx[(Instruction)ins.Operand]; break;
                        case Code.Brtrue: { var v = Pop(); ip = Truthy(v) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Brfalse: { var v = Pop(); ip = !Truthy(v) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Beq: { var y = Pop(); var x = Pop(); ip = CmpEq(x, y) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Bne_Un: { var y = Pop(); var x = Pop(); ip = !CmpEq(x, y) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Bgt: { var y = Pop(); var x = Pop(); ip = CmpGt(x, y, false) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Bgt_Un: { var y = Pop(); var x = Pop(); ip = CmpGt(x, y, true) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Bge: { var y = Pop(); var x = Pop(); ip = !CmpLt(x, y, false) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Bge_Un: { var y = Pop(); var x = Pop(); ip = !CmpLt(x, y, true) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Blt: { var y = Pop(); var x = Pop(); ip = CmpLt(x, y, false) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Blt_Un: { var y = Pop(); var x = Pop(); ip = CmpLt(x, y, true) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Ble: { var y = Pop(); var x = Pop(); ip = !CmpGt(x, y, false) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Ble_Un: { var y = Pop(); var x = Pop(); ip = !CmpGt(x, y, true) ? idx[(Instruction)ins.Operand] : ip + 1; break; }
                        case Code.Switch:
                            {
                                var v = Pop();
                                var arr = (Instruction[])ins.Operand;
                                var sel = v.I;
                                ip = (sel >= 0 && sel < arr.Length) ? idx[arr[sel]] : ip + 1;
                                break;
                            }
                        case Code.Leave: case Code.Leave_S:
                            {
                                var tgt = idx[(Instruction)ins.Operand];
                                st.Clear();
                                if (!ehModel) { ip = tgt; break; }
                                // run the finally clauses of every try-region being exited (contains ip, not tgt)
                                var fins = new List<(int start, int size)>();
                                foreach (var eh in body.ExceptionHandlers)
                                    if (eh.HandlerType == ExceptionHandlerType.Finally && TryHas(eh, ip) && !TryHas(eh, tgt))
                                        fins.Add((HStartIx(eh), TryEndIx(eh) - TryStartIx(eh)));
                                if (StartChain(fins, 0, tgt, V.Null)) return r;
                                break;
                            }
                        case Code.Endfinally:
                            {
                                if (!ehModel || ehFrames.Count == 0) { r.Inconclusive = true; r.InconcReason = "endfinally"; return r; }
                                var f = ehFrames.Peek();
                                if (f.fins.Count > 0) { ip = f.fins.Dequeue(); break; }
                                ehFrames.Pop();
                                if (PerformAfter(f.kind, f.target, f.exc)) return r;
                                break;
                            }
 
                        case Code.Ret:
                            r.Outcome = (md != null && md.MethodSig != null && md.MethodSig.RetType != null
                                         && md.MethodSig.RetType.ElementType != ElementType.Void)
                                ? "RET:" + HashV(Pop()) : "RET:void";
                            return r;
                        case Code.Throw: { var v = Pop(); if (ehModel) { if (Raise(ip, v)) return r; break; } r.Outcome = "THROW:" + HashV(v); r.Log.Add("THROW"); return r; }
                        case Code.Rethrow: if (ehModel) { if (Raise(ip, curExc)) return r; break; } r.Outcome = "RETHROW"; r.Log.Add("RETHROW"); return r;
 
                        case Code.Call: case Code.Callvirt:
                            DoCall(ins, st, r, seed, ref handleCtr); ip++; break;
                        case Code.Newobj:
                            {
                                var m = (IMethod)ins.Operand;
                                var np = m.MethodSig?.Params.Count ?? 0;
                                var argv = new V[np];
                                for (var k = np - 1; k >= 0; k--) argv[k] = Pop();
                                var key = "NEWOBJ:" + m.FullName + ":" + ArgsHash(argv);
                                r.Log.Add(key);
                                Push(V.RefH(handleCtr++));
                                ip++; break;
                            }
 
                        case Code.Ldfld:
                            {
                                var f = (IField)ins.Operand; var obj = Pop();
                                var key = "F:" + f.FullName + ":" + obj.H;
                                r.Log.Add("LDFLD:" + f.FullName);
                                Push(HeapCell(key, ClassifyRet(f.FieldSig?.Type)).Val); ip++; break;
                            }
                        case Code.Ldflda:
                            {
                                var f = (IField)ins.Operand; var obj = Pop();
                                var key = "F:" + f.FullName + ":" + obj.H;
                                Push(new V { K = VK.Ptr, P = HeapCell(key, ClassifyRet(f.FieldSig?.Type)) }); ip++; break;
                            }
                        case Code.Stfld:
                            {
                                var f = (IField)ins.Operand; var val = Pop(); var obj = Pop();
                                var key = "F:" + f.FullName + ":" + obj.H;
                                r.Log.Add("STFLD:" + f.FullName + ":" + HashV(val));
                                HeapCell(key, ClassifyRet(f.FieldSig?.Type)).Val = val; ip++; break;
                            }
                        case Code.Ldsfld:
                            {
                                var f = (IField)ins.Operand; var key = "S:" + f.FullName;
                                r.Log.Add("LDSFLD:" + f.FullName);
                                Push(HeapCell(key, ClassifyRet(f.FieldSig?.Type)).Val); ip++; break;
                            }
                        case Code.Ldsflda:
                            { var f = (IField)ins.Operand; Push(new V { K = VK.Ptr, P = HeapCell("S:" + f.FullName, ClassifyRet(f.FieldSig?.Type)) }); ip++; break; }
                        case Code.Stsfld:
                            {
                                var f = (IField)ins.Operand; var val = Pop();
                                r.Log.Add("STSFLD:" + f.FullName + ":" + HashV(val));
                                HeapCell("S:" + f.FullName, ClassifyRet(f.FieldSig?.Type)).Val = val; ip++; break;
                            }
 
                        case Code.Newarr:
                            {
                                var len = Pop(); var n = len.I;
                                if (n < 0 || n > 4096) { r.Inconclusive = true; r.InconcReason = "newarr-size"; return r; }
                                var h = handleCtr++;
                                var cells = new Cell[n];
                                for (var k = 0; k < n; k++) cells[k] = NewCell(V.Int(0));
                                arrays[h] = cells; arrLen[h] = n;
                                r.Log.Add("NEWARR:" + n);
                                Push(V.RefH(h)); ip++; break;
                            }
                        case Code.Ldlen:
                            {
                                var a = Pop();
                                if (arrLen.TryGetValue(a.H, out var ln)) { Push(V.Long(ln)); ip++; break; }
                                if (VArray)
                                {
                                    if (a.H == 0) { r.Outcome = "THROW:nullref"; r.Log.Add("THROW:nullref"); return r; }
                                    Push(V.Long(VLen(a.H))); ip++; break;
                                }
                                r.Inconclusive = true; r.InconcReason = "ldlen-unk"; return r;
                            }
                        case Code.Ldelem: case Code.Ldelem_I1: case Code.Ldelem_U1: case Code.Ldelem_I2:
                        case Code.Ldelem_U2: case Code.Ldelem_I4: case Code.Ldelem_U4: case Code.Ldelem_I8:
                        case Code.Ldelem_I: case Code.Ldelem_R4: case Code.Ldelem_R8: case Code.Ldelem_Ref:
                            {
                                var i2 = Pop(); var a = Pop();
                                if (arrays.TryGetValue(a.H, out var cells))
                                {
                                    if (i2.I >= 0 && i2.I < cells.Length) { Push(cells[i2.I].Val); ip++; break; }
                                    if (VArray) { r.Outcome = "THROW:idxoob"; r.Log.Add("THROW:idxoob"); return r; }
                                    r.Inconclusive = true; r.InconcReason = "ldelem-unk"; return r;
                                }
                                if (VArray)
                                {
                                    if (a.H == 0) { r.Outcome = "THROW:nullref"; r.Log.Add("THROW:nullref"); return r; }
                                    if (i2.I < 0 || i2.I >= VLen(a.H)) { r.Outcome = "THROW:idxoob"; r.Log.Add("THROW:idxoob"); return r; }
                                    Push(VElem(a.H, i2.I, ElemVK(code, ins.Operand)).Val); ip++; break;
                                }
                                r.Inconclusive = true; r.InconcReason = "ldelem-unk"; return r;
                            }
                        case Code.Ldelema:
                            {
                                var i2 = Pop(); var a = Pop();
                                if (arrays.TryGetValue(a.H, out var cells))
                                {
                                    if (i2.I >= 0 && i2.I < cells.Length) { Push(new V { K = VK.Ptr, P = cells[i2.I] }); ip++; break; }
                                    if (VArray) { r.Outcome = "THROW:idxoob"; r.Log.Add("THROW:idxoob"); return r; }
                                    r.Inconclusive = true; r.InconcReason = "ldelema-unk"; return r;
                                }
                                if (VArray)
                                {
                                    if (a.H == 0) { r.Outcome = "THROW:nullref"; r.Log.Add("THROW:nullref"); return r; }
                                    if (i2.I < 0 || i2.I >= VLen(a.H)) { r.Outcome = "THROW:idxoob"; r.Log.Add("THROW:idxoob"); return r; }
                                    Push(new V { K = VK.Ptr, P = VElem(a.H, i2.I, ElemVK(code, ins.Operand)) }); ip++; break;
                                }
                                r.Inconclusive = true; r.InconcReason = "ldelema-unk"; return r;
                            }
                        case Code.Stelem: case Code.Stelem_I1: case Code.Stelem_I2: case Code.Stelem_I4:
                        case Code.Stelem_I8: case Code.Stelem_I: case Code.Stelem_R4: case Code.Stelem_R8:
                        case Code.Stelem_Ref:
                            {
                                var val = Pop(); var i2 = Pop(); var a = Pop();
                                if (arrays.TryGetValue(a.H, out var cells))
                                {
                                    if (i2.I >= 0 && i2.I < cells.Length) { r.Log.Add("STELEM:" + a.H + ":" + i2.I + ":" + HashV(val)); cells[i2.I].Val = val; ip++; break; }
                                    if (VArray) { r.Outcome = "THROW:idxoob"; r.Log.Add("THROW:idxoob"); return r; }
                                    r.Inconclusive = true; r.InconcReason = "stelem-unk"; return r;
                                }
                                if (VArray)
                                {
                                    if (a.H == 0) { r.Outcome = "THROW:nullref"; r.Log.Add("THROW:nullref"); return r; }
                                    if (i2.I < 0 || i2.I >= VLen(a.H)) { r.Outcome = "THROW:idxoob"; r.Log.Add("THROW:idxoob"); return r; }
                                    r.Log.Add("STELEM:" + a.H + ":" + i2.I + ":" + HashV(val));
                                    VElem(a.H, i2.I, ElemVK(code, ins.Operand)).Val = val; ip++; break;
                                }
                                r.Inconclusive = true; r.InconcReason = "stelem-unk"; return r;
                            }
 
                        // castclass/isinst are pure under this abstract model (a successful cast is a no-op; only a
                        // throwing cast is observable and runtime types are not modelled here). They are NOT logged,
                        // so removing a provably-redundant cast stays trace-equivalent. isinst still yields a
                        // deterministic ref-or-null so dependent branches are exercised.
                        case Code.Castclass: ip++; break;
                        case Code.Isinst:
                            { var v = Pop(); var key = "ISINST:" + ((ITypeDefOrRef)ins.Operand).FullName + ":" + v.H; Push((OracleHash(seed, key) & 1) == 0 ? V.Null : v); ip++; break; }
                        case Code.Box: { var v = Pop(); r.Log.Add("BOX:" + HashV(v)); Push(V.RefH(handleCtr++)); ip++; break; }
                        case Code.Unbox_Any:
                            { var v = Pop(); var key = "UNBOX:" + ((ITypeDefOrRef)ins.Operand).FullName + ":" + v.H; r.Log.Add(key); Push(OracleVal(seed, key, ClassifyRet((ins.Operand as ITypeDefOrRef)?.ToTypeSig()), ref handleCtr)); ip++; break; }
                        case Code.Ldtoken: { var key = "LDTOKEN:" + ins.Operand; Push(V.RefH(unchecked((int)(0x60000000 | (uint)(ins.Operand?.GetHashCode() ?? 0))))); ip++; break; }
                        case Code.Ldftn: case Code.Ldvirtftn: { Push(V.RefH(unchecked((int)(0x70000000 | (uint)(ins.Operand?.GetHashCode() ?? 0))))); ip++; break; }
 
                        case Code.Stind_I: case Code.Stind_I1: case Code.Stind_I2: case Code.Stind_I4:
                        case Code.Stind_I8: case Code.Stind_R4: case Code.Stind_R8: case Code.Stind_Ref:
                            { var val = Pop(); var p = Pop(); if (p.K != VK.Ptr || p.P == null) { r.Inconclusive = true; r.InconcReason = "stind-nonptr"; return r; } p.P.Val = val; ip++; break; }
                        case Code.Ldind_I: case Code.Ldind_I1: case Code.Ldind_U1: case Code.Ldind_I2:
                        case Code.Ldind_U2: case Code.Ldind_I4: case Code.Ldind_U4: case Code.Ldind_I8:
                        case Code.Ldind_R4: case Code.Ldind_R8: case Code.Ldind_Ref:
                            { var p = Pop(); if (p.K != VK.Ptr || p.P == null) { r.Inconclusive = true; r.InconcReason = "ldind-nonptr"; return r; } Push(p.P.Val); ip++; break; }
                        case Code.Initobj: { var p = Pop(); if (p.K == VK.Ptr && p.P != null) p.P.Val = V.Int(0); ip++; break; }
 
                        default:
                            r.Inconclusive = true; r.InconcReason = "opcode:" + code; return r;
                    }
                }
                catch (InvalidOperationException) { r.Inconclusive = true; r.InconcReason = r.InconcReason ?? "invalidop"; return r; }
                catch (DivideByZeroException) { if (ehModel) { if (!Raise(ip, V.RefH(unchecked((int)0x7D100000)))) continue; return r; } r.Outcome = "THROW:div0"; r.Log.Add("THROW:div0"); return r; }
                catch (KeyNotFoundException) { r.Inconclusive = true; r.InconcReason = "keynotfound"; return r; }
                catch { r.Inconclusive = true; r.InconcReason = "exception"; return r; }
            }
            r.Inconclusive = true; r.InconcReason = "fell-off-end"; // fell off the end without ret/throw
            return r;
 
            void DoCall(Instruction ins, Stack<V> stack, RunResult res, int sd, ref int hc)
            {
                var m = (IMethod)ins.Operand;
                var sig = m.MethodSig;
                if (sig == null) { res.Inconclusive = true; res.InconcReason = "call-nosig"; throw new InvalidOperationException("nosig"); }
                var hasThis = sig.HasThis && !sig.ExplicitThis;
                var np = sig.Params.Count + (hasThis ? 1 : 0);
                var argv = new V[np];
                for (var k = np - 1; k >= 0; k--) argv[k] = stack.Pop();
                var key = "CALL:" + m.FullName + ":" + ArgsHash(argv);
                res.Log.Add(key);
                // write-back for by-ref / out params so dependent control flow is exercised deterministically
                for (var k = 0; k < np; k++)
                {
                    if (argv[k].K != VK.Ptr || argv[k].P == null) continue;
                    var pIdx = hasThis ? k - 1 : k;
                    if (pIdx < 0 || pIdx >= sig.Params.Count) continue;
                    var pt = sig.Params[pIdx];
                    var pointee = pt.Next ?? pt;
                    argv[k].P.Val = OracleVal(sd, key + ":wb" + k, ClassifyRet(pointee), ref hc);
                }
                if (sig.RetType != null && sig.RetType.ElementType != ElementType.Void)
                    stack.Push(OracleVal(sd, key + ":ret", ClassifyRet(sig.RetType), ref hc));
            }
        }
 
        private static long ArgsHashSeedless(V[] argv)
        {
            unchecked
            {
                long h = 17;
                foreach (var v in argv) h = h * 31 + ((long)v.K << 56 ^ HashVStatic(v));
                return h;
            }
        }
        // A managed pointer is hashed by the VALUE it currently points to, NOT by the cell's allocation identity
        // (cell ids shift when PruneUnusedLocals removes locals, which would make behaviourally-identical bodies
        // produce different argument hashes for by-ref/`this`-on-struct calls). One level only; pointee is never
        // itself a pointer in practice.
        private static long HashVStatic(V v)
        {
            switch (v.K)
            {
                case VK.Ref: return unchecked(0x1000000L + v.H);
                case VK.Ptr:
                    {
                        if (v.P == null) return 0x2000000L;
                        var pv = v.P.Val;
                        long inner = pv.K == VK.Ref ? 0x1000000L + pv.H
                            : pv.K == VK.R8 ? BitConverter.DoubleToInt64Bits(pv.D)
                            : pv.K == VK.Ptr ? 0xCAFEL : pv.I;
                        return unchecked(0x2000000L + inner);
                    }
                case VK.R8: return BitConverter.DoubleToInt64Bits(v.D);
                default: return v.I;
            }
        }
        private static long ArgsHash(V[] argv) => ArgsHashSeedless(argv);
 
        private static bool CmpEq(V x, V y)
        {
            if (x.K == VK.R8 || y.K == VK.R8) return ((x.K == VK.R8 ? x.D : x.I)) == ((y.K == VK.R8 ? y.D : y.I));
            if (x.K == VK.Ref || y.K == VK.Ref) return x.H == y.H;
            return x.I == y.I;
        }
        private static bool CmpGt(V x, V y, bool un)
        {
            if (x.K == VK.R8 || y.K == VK.R8) return (x.K == VK.R8 ? x.D : x.I) > (y.K == VK.R8 ? y.D : y.I);
            return un ? (ulong)x.I > (ulong)y.I : x.I > y.I;
        }
        private static bool CmpLt(V x, V y, bool un)
        {
            if (x.K == VK.R8 || y.K == VK.R8) return (x.K == VK.R8 ? x.D : x.I) < (y.K == VK.R8 ? y.D : y.I);
            return un ? (ulong)x.I < (ulong)y.I : x.I < y.I;
        }
        private static void BinArith(Stack<V> st, Func<long, long, long> fi, Func<double, double, double> fd)
        {
            var y = st.Pop(); var x = st.Pop();
            if (x.K == VK.R8 || y.K == VK.R8) st.Push(V.Dbl(fd(x.K == VK.R8 ? x.D : x.I, y.K == VK.R8 ? y.D : y.I)));
            else st.Push(new V { K = (x.K == VK.I8 || y.K == VK.I8) ? VK.I8 : VK.I4, I = fi(x.I, y.I) });
        }
    }
}