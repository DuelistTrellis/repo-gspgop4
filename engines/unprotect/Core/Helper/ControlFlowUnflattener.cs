/*
    Copyright (C) 2021 CodeStrikers.org
    This file is part of MeruDevTools.
    MeruDevTools is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.
    MeruDevTools is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.
    You should have received a copy of the GNU General Public License
    along with MeruDevTools.  If not, see <http://www.gnu.org/licenses/>.
*/

using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

namespace MeruDevTools.Core.Helper
{
    // Removes .NET Reactor 7.5 control-flow flattening. Reactor routes the real
    // control flow through a switch/compare dispatcher driven by an integer "state"
    // local: each basic block ends by assigning the next state to that local and
    // branching into the dispatcher. This pass resolves every such branch into a
    // direct branch to its real successor, after which the dispatcher and the state
    // assignments become unreachable and are removed by the following blocks pass.
    //
    // It is intentionally all-or-nothing per method: if any flattened branch cannot
    // be statically resolved the method is left untouched, so a method is never
    // partially rewritten into invalid IL.
    internal static class ControlFlowUnflattener
    {
        private const long Unknown = long.MinValue;
        private const long Bottom = long.MaxValue;

        public static bool TryUnflatten(MethodDef method)
        {
            if (method?.Body == null || !method.Body.HasInstructions)
                return false;

            var instrs = method.Body.Instructions;
            var vars = method.Body.Variables;

            var state = FindStateLocal(instrs, vars);
            if (state == null)
                return false;

            instrs.SimplifyBranches();
            var index = BuildIndex(instrs);

            if (!PropagateState(instrs, index, state, vars, out var inState))
                return false;

            var rewrites = new List<KeyValuePair<Instruction, Instruction>>();
            foreach (var ins in instrs)
            {
                if (ins.Operand is not Instruction tgt)
                    continue;
                if (ins.OpCode.FlowControl != FlowControl.Branch &&
                    ins.OpCode.FlowControl != FlowControl.Cond_Branch)
                    continue;
                if (!IsDispatcherTarget(tgt, state, vars, index, instrs))
                    continue;

                var sval = inState.TryGetValue(ins, out var v) ? v : Unknown;
                if (sval == Unknown)
                    return false;

                var resolved = Simulate(tgt, (int)sval, state, vars, instrs, index);
                if (resolved == null)
                    return false;
                if (!ReferenceEquals(resolved, tgt))
                    rewrites.Add(new KeyValuePair<Instruction, Instruction>(ins, resolved));
            }

            if (rewrites.Count == 0)
                return false;

            foreach (var kv in rewrites)
                kv.Key.Operand = kv.Value;

            return true;
        }

        private static Local FindStateLocal(IList<Instruction> instrs, IList<Local> vars)
        {
            for (var i = 1; i < instrs.Count; i++)
                if (instrs[i].OpCode.Code == Code.Switch && instrs[i - 1].IsLdloc())
                    return instrs[i - 1].GetLocal(vars);
            return null;
        }

        private static Dictionary<Instruction, int> BuildIndex(IList<Instruction> instrs)
        {
            var d = new Dictionary<Instruction, int>(instrs.Count);
            for (var i = 0; i < instrs.Count; i++)
                d[instrs[i]] = i;
            return d;
        }

        private static Instruction NextOf(Instruction x, Dictionary<Instruction, int> idx, IList<Instruction> instrs)
        {
            var i = idx[x];
            return i + 1 < instrs.Count ? instrs[i + 1] : null;
        }

        // A branch target is a dispatcher entry iff (skipping nop/br) it lands on `ldloc state`.
        private static bool IsDispatcherTarget(Instruction tgt, Local state, IList<Local> vars,
            Dictionary<Instruction, int> idx, IList<Instruction> instrs)
        {
            var ip = tgt;
            for (var s = 0; s < 100000 && ip != null; s++)
            {
                if (ip.OpCode.Code == Code.Nop)
                {
                    ip = NextOf(ip, idx, instrs);
                    continue;
                }

                if (ip.OpCode.Code is Code.Br or Code.Br_S)
                {
                    ip = (Instruction)ip.Operand;
                    continue;
                }

                return ip.IsLdloc() && ip.GetLocal(vars) == state;
            }

            return false;
        }

        // Structurally simulate the dispatcher starting at `entry` (a `ldloc state`) for value
        // `sval`. The dispatcher consists only of `ldloc state; switch` and
        // `ldloc state; ldc.i4 K; beq/bne T` units chained via nop/br. Returns the first real
        // (non-dispatcher) instruction reached, or null if the shape is not recognized.
        private static Instruction Simulate(Instruction entry, int sval, Local state, IList<Local> vars,
            IList<Instruction> instrs, Dictionary<Instruction, int> idx)
        {
            var ip = entry;
            for (var steps = 0; steps < 1000000 && ip != null; steps++)
            {
                if (ip.OpCode.Code == Code.Nop)
                {
                    ip = NextOf(ip, idx, instrs);
                    continue;
                }

                if (ip.OpCode.Code is Code.Br or Code.Br_S)
                {
                    ip = (Instruction)ip.Operand;
                    continue;
                }

                if (!(ip.IsLdloc() && ip.GetLocal(vars) == state))
                    return ip;

                var n1 = NextOf(ip, idx, instrs);
                if (n1 == null)
                    return null;

                if (n1.OpCode.Code == Code.Switch)
                {
                    var tgts = (Instruction[])n1.Operand;
                    ip = sval >= 0 && sval < tgts.Length ? tgts[sval] : NextOf(n1, idx, instrs);
                    continue;
                }

                if (!n1.IsLdcI4())
                    return null;
                var n2 = NextOf(n1, idx, instrs);
                if (n2 == null)
                    return null;

                var k = n1.GetLdcI4Value();
                bool taken;
                switch (n2.OpCode.Code)
                {
                    case Code.Beq:
                    case Code.Beq_S:
                        taken = sval == k;
                        break;
                    case Code.Bne_Un:
                    case Code.Bne_Un_S:
                        taken = sval != k;
                        break;
                    default:
                        return null;
                }

                ip = taken ? (Instruction)n2.Operand : NextOf(n2, idx, instrs);
            }

            return null;
        }

        // Abstract interpretation of the `state` register: computes, for every instruction, the
        // constant value of `state` on entry (or Unknown when it is not a single constant).
        private static bool PropagateState(IList<Instruction> instrs, Dictionary<Instruction, int> idx,
            Local state, IList<Local> vars, out Dictionary<Instruction, long> inState)
        {
            inState = new Dictionary<Instruction, long>();
            var inval = new long[instrs.Count];
            for (var i = 0; i < inval.Length; i++)
                inval[i] = Bottom;
            inval[0] = Unknown;

            var wl = new Queue<int>();
            wl.Enqueue(0);
            var inWl = new bool[instrs.Count];
            inWl[0] = true;
            var guard = 0;

            while (wl.Count > 0)
            {
                if (++guard > 5_000_000)
                    return false;
                var i = wl.Dequeue();
                inWl[i] = false;
                var ins = instrs[i];
                var sOut = Transfer(ins, inval[i], state, instrs, vars, i);
                foreach (var succ in Successors(instrs, idx, ins))
                {
                    var si = idx[succ];
                    var merged = Meet(inval[si], sOut);
                    if (merged == inval[si])
                        continue;
                    inval[si] = merged;
                    if (inWl[si])
                        continue;
                    inWl[si] = true;
                    wl.Enqueue(si);
                }
            }

            for (var i = 0; i < instrs.Count; i++)
                inState[instrs[i]] = inval[i] == Bottom ? Unknown : inval[i];
            return true;
        }

        private static long Meet(long a, long b)
        {
            if (a == Bottom)
                return b;
            if (b == Bottom)
                return a;
            return a == b ? a : Unknown;
        }

        private static long Transfer(Instruction ins, long sIn, Local state, IList<Instruction> instrs,
            IList<Local> vars, int i)
        {
            if (ins.OpCode.Code is Code.Stloc or Code.Stloc_S or Code.Stloc_0 or Code.Stloc_1 or Code.Stloc_2
                    or Code.Stloc_3 &&
                ins.GetLocal(vars) == state)
            {
                if (i > 0 && instrs[i - 1].IsLdcI4())
                    return instrs[i - 1].GetLdcI4Value();
                return Unknown;
            }

            return sIn;
        }

        private static IEnumerable<Instruction> Successors(IList<Instruction> instrs,
            Dictionary<Instruction, int> idx, Instruction ins)
        {
            switch (ins.OpCode.FlowControl)
            {
                case FlowControl.Branch:
                    if (ins.Operand is Instruction t)
                        yield return t;
                    yield break;
                case FlowControl.Cond_Branch:
                    if (ins.OpCode.Code == Code.Switch)
                    {
                        foreach (var s in (Instruction[])ins.Operand)
                            yield return s;
                    }
                    else if (ins.Operand is Instruction tc)
                        yield return tc;

                    if (idx[ins] + 1 < instrs.Count)
                        yield return instrs[idx[ins] + 1];
                    yield break;
                case FlowControl.Return:
                case FlowControl.Throw:
                    yield break;
                default:
                    if (ins.OpCode.Code is Code.Leave or Code.Leave_S)
                    {
                        if (ins.Operand is Instruction tl)
                            yield return tl;
                        yield break;
                    }

                    if (idx[ins] + 1 < instrs.Count)
                        yield return instrs[idx[ins] + 1];
                    yield break;
            }
        }
    }
}
