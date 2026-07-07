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
using de4dot.blocks;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using MeruDevTools.Core.Abstractions;

namespace MeruDevTools.Core.Stages
{
    internal class AntiManipulationPatcher : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            bool antiTamper = false,
                antiDebugger = false;
            foreach (var method in Context.Module.GetTypes()
                         .SelectMany(type => type.Methods.Where(x => x.HasBody && x.Body.HasInstructions)))
            {
                if (RemoveAntiTamper(method))
                    antiTamper = true;
                else if (RemoveAntiDebugger(method))
                    antiDebugger = true;
                else
                    continue;
                Cleaner.AddCallToBeRemoved(method);
            }

            if (RemoveNativeInitStub())
                antiTamper = true;

            if (!antiTamper)
                Context.Logger.Warn("Couldn't find anti tamper method.");
            if (!antiDebugger)
                Context.Logger.Warn("Couldn't find anti debugger method.");
        }

        // .NET Reactor 7.5 (NecroBit) emits a static, parameterless, void stub that boots the
        // native module and runs an in-process self-integrity (anti-tamper) check. It is invoked
        // at the very start of a large fraction of the assembly's static constructors. Once the
        // protections are stripped the native side is gone, so the stub fails to JIT
        // (InvalidProgramException) and every type that initializes takes the whole app down with
        // it. The stub isn't caught by the string-based anti-tamper detector because its strings
        // are encrypted, so we identify it structurally: a void()-stub called from many .cctors
        // whose body performs raw native-memory interop via System.Runtime.InteropServices.Marshal.
        private bool RemoveNativeInitStub()
        {
            var cctorCallers = new Dictionary<MethodDef, int>();
            foreach (var type in Context.Module.GetTypes())
            foreach (var cctor in type.Methods)
            {
                if (cctor.Name != ".cctor" || !cctor.HasBody || !cctor.Body.HasInstructions)
                    continue;
                var counted = new HashSet<MethodDef>();
                foreach (var instr in cctor.Body.Instructions)
                {
                    if (instr.OpCode.Code != Code.Call && instr.OpCode.Code != Code.Callvirt)
                        continue;
                    if (instr.Operand is not MethodDef callee)
                        continue;
                    if (!IsVoidStubCandidate(callee) || !counted.Add(callee))
                        continue;
                    cctorCallers.TryGetValue(callee, out var n);
                    cctorCallers[callee] = n + 1;
                }
            }

            var removed = false;
            foreach (var kv in cctorCallers)
            {
                if (kv.Value < 20 || !UsesNativeMemoryInterop(kv.Key))
                    continue;

                var body = new CilBody();
                body.Instructions.Add(Instruction.Create(OpCodes.Ret));
                kv.Key.Body = body;
                Cleaner.AddCallToBeRemoved(kv.Key);
                Context.Logger.Info(
                    $"Native init/anti-tamper stub neutralized ({kv.Value} static-constructor call sites).");
                removed = true;
            }

            return removed;
        }

        private static bool IsVoidStubCandidate(MethodDef method) =>
            method is { IsStatic: true, HasBody: true } &&
            !method.MethodSig.Params.Any() &&
            method.MethodSig.RetType.ElementType == ElementType.Void;

        private static bool UsesNativeMemoryInterop(MethodDef method)
        {
            if (!method.HasBody || !method.Body.HasInstructions)
                return false;
            foreach (var instr in method.Body.Instructions)
            {
                if (instr.Operand is not IMethod called)
                    continue;
                var declaring = called.DeclaringType?.FullName;
                if (declaring != "System.Runtime.InteropServices.Marshal")
                    continue;
                switch (called.Name)
                {
                    case "ReadIntPtr":
                    case "ReadInt32":
                    case "ReadInt64":
                    case "WriteIntPtr":
                    case "WriteInt32":
                    case "WriteInt64":
                    case "GetDelegateForFunctionPointer":
                        return true;
                }
            }

            return false;
        }

        private bool RemoveAntiTamper(MethodDef method)
        {
            if (!method.IsStatic)
                return false;
            if (!DotNetUtils.GetCodeStrings(method).Any(x => x.Contains("is tampered")))
                return false;

            var ins = Instruction.Create(OpCodes.Ret);
            var cli = new CilBody();
            cli.Instructions.Add(ins);
            method.Body = cli;
            Context.Logger.Info("Anti tamper removed.");
            return true;
        }

        private bool RemoveAntiDebugger(MethodDef method)
        {
            if (!method.IsStatic)
                return false;
            if (!DotNetUtils.GetCodeStrings(method).Any(x => x.Contains("Debugger Detected")))
                return false;

            var ins = Instruction.Create(OpCodes.Ret);
            var cli = new CilBody();
            cli.Instructions.Add(ins);
            method.Body = cli;
            Context.Logger.Info("Anti debugger removed.");
            return true;
        }


        private IContext Context { get; set; }
    }
}