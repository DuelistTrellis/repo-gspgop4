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

using System.Linq;
using dnlib.DotNet;
using dnlib.DotNet.Emit;
using MeruDevTools.Core.Abstractions;

namespace MeruDevTools.Core.Helper
{
    internal class CodeVirtualizationUtils
    {
        public static bool Detect(IContext context) =>
            DetectLegacy(context.Module) || FindVmDispatcher(context.Module) != null;

        // Original heuristic for older .NET Reactor virtualization builds: a single method that holds
        // the whole interpreter as two jump tables and primes the operand decoder with ldtoken of every
        // primitive type.
        private static bool DetectLegacy(ModuleDef module)
        {
            var primitives = new[]
            {
                "System.String", "System.Byte", "System.SByte", "System.Int16", "System.UInt16",
                "System.Int32", "System.UInt32", "System.Int64", "System.UInt64", "System.Single",
                "System.Double", "System.Boolean", "System.IntPtr", "System.UIntPtr", "System.Char"
            };

            foreach (var method in module.GetTypes()
                         .SelectMany(type => type.Methods.Where(x => x.HasBody && x.Body.HasInstructions)))
                try
                {
                    if (method.Body.Instructions.Count(x => x.OpCode.Equals(OpCodes.Switch)) != 2)
                        continue;
                    if (method.Body.Instructions.Count(x => x.OpCode.Equals(OpCodes.Ldtoken)) < 15)
                        continue;
                    var operands = method.Body.Instructions
                        .Where(x => x.OpCode.Equals(OpCodes.Ldtoken) && x.Operand != null)
                        .Select(x => x.Operand.ToString()).ToList();
                    if (primitives.Any(item => !operands.Contains(item)))
                        continue;

                    return true;
                }
                catch { }

            return false;
        }

        // .NET Reactor 7.5 ships a redesigned virtual machine: the interpreter no longer uses inline
        // jump tables but a Dictionary<opcode, handlerDelegate> dispatch loop, fetches its bytecode from
        // unmanaged memory (Marshal.Read*), and exposes a single entry point with the shape
        // object Dispatch(object[] args, int methodId). Each virtualized method's body is reduced to a
        // call to that entry point with its own method id. Returns the dispatcher method, or null.
        public static MethodDef FindVmDispatcher(ModuleDef module)
        {
            foreach (var type in module.GetTypes())
            {
                if (!HasDelegateValuedDictionaryField(type)) continue;
                if (!ReadsUnmanagedBytecode(type)) continue;

                foreach (var method in type.Methods)
                {
                    if (method.IsStatic || !method.HasBody) continue;
                    var sig = method.MethodSig;
                    if (sig == null || sig.Params.Count != 2) continue;
                    if (sig.Params[0].FullName != "System.Object[]") continue;
                    if (sig.Params[1].FullName != "System.Int32") continue;
                    if (method.ReturnType.FullName != "System.Object") continue;
                    return method;
                }
            }

            return null;
        }

        // Number of methods (outside the VM type itself) whose body is dispatched through the
        // interpreter, i.e. the count of virtualized methods in the assembly.
        public static int CountVirtualizedMethods(ModuleDef module, MethodDef dispatcher)
        {
            if (dispatcher == null) return 0;
            var count = 0;
            foreach (var type in module.GetTypes())
            {
                if (type == dispatcher.DeclaringType) continue;
                foreach (var method in type.Methods)
                {
                    if (!method.HasBody) continue;
                    if (method.Body.Instructions.Any(ins =>
                            (ins.OpCode.Code == Code.Call || ins.OpCode.Code == Code.Callvirt) &&
                            ins.Operand is IMethod im && CallsSameMethod(im, dispatcher)))
                        count++;
                }
            }

            return count;
        }

        private static bool CallsSameMethod(IMethod called, MethodDef dispatcher) =>
            called.Name == dispatcher.Name &&
            called.DeclaringType != null &&
            called.DeclaringType.Name == dispatcher.DeclaringType.Name;

        private static bool HasDelegateValuedDictionaryField(TypeDef type) =>
            type.Fields.Any(field =>
                field.FieldType is GenericInstSig gis &&
                gis.GenericType?.FullName == "System.Collections.Generic.Dictionary`2" &&
                gis.GenericArguments.Count == 2 &&
                IsDelegate(gis.GenericArguments[1].ToTypeDefOrRef()?.ResolveTypeDef()));

        private static bool IsDelegate(TypeDef type) =>
            type?.BaseType != null &&
            (type.BaseType.FullName == "System.MulticastDelegate" ||
             type.BaseType.FullName == "System.Delegate");

        private static bool ReadsUnmanagedBytecode(TypeDef type)
        {
            foreach (var method in type.Methods)
            {
                if (!method.HasBody) continue;
                if (method.Body.Instructions.Any(ins =>
                        ins.Operand is IMethod im &&
                        im.DeclaringType?.FullName == "System.Runtime.InteropServices.Marshal" &&
                        im.Name.String.StartsWith("Read")))
                    return true;
            }

            return false;
        }
    }
}
