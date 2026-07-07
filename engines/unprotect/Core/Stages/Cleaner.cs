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
using MeruDevTools.Core.Helper;

namespace MeruDevTools.Core.Stages
{
    internal class Cleaner : IStage
    {
        public void Run(IContext context)
        {
            Context = context;
            FindAndRemoveEmptyMethods();
            FixMdHeaderVersion();
            FixEntrypoint();
            RemoveCallsToObfuscatorTypes();
            RemoveJunks();
            RemoveAntiIldasm();
            RemoveLeftoverObfuscatorStubTypes();
            RemoveOrphanedEncryptedResources();
            RemoveObfuscatorTypes();
        }

        public static void AddCallToBeRemoved(MethodDef method)
        {
            if (method == null || CallsToRemove.Any(x => x.MDToken.ToInt32() == method.MDToken.ToInt32()))
                return;
            MethodsToRemove.Add(method);
            CallsToRemove.Add(method);
        }

        public static void AddMethodToBeRemoved(MethodDef method)
        {
            if (method == null || MethodsToRemove.Any(x => x.MDToken.ToInt32() == method.MDToken.ToInt32()))
                return;
            MethodsToRemove.Add(method);
        }

        public static void AddResourceToBeRemoved(Resource resource)
        {
            if (resource == null || ResourcesToRemove.Any(x => x.Name == resource.Name))
                return;
            ResourcesToRemove.Add(resource);
        }

        public static void AddTypeToBeRemoved(ITypeDefOrRef type) => TypesToRemove.Add(type);

        private void RemoveJunks()
        {
            if (!Context.Options.RemoveJunks)
                return;

            foreach (var type in Context.Module.GetTypes().ToList())
            {
                DeleteEmptyConstructors(type);

                foreach (var method in type.Methods.ToList())
                {
                    RemoveAttributes(method);

                    if (!method.HasBody)
                        continue;

                    if (RemoveMethodIfDnrTrial(method))
                        continue;

                    FindAndRemoveDummyTypes(method);

                    if (RemoveMethodIfDummy(method))
                        continue;

                    SimpleDeobfuscator.Deobfuscate(method);
                }

                foreach (var field in type.Fields)
                    RemoveAttributes(field);
            }
        }

        // Removes the SuppressIldasmAttribute (Anti-ILDASM) that .NET Reactor stamps on the
        // assembly/module. It is a pure metadata marker, so dropping it is always safe and
        // genuinely removes the artifact rather than masking it.
        private void RemoveAntiIldasm()
        {
            if (!Context.Options.RemoveJunks)
                return;
            const string suppressIldasm = "System.Runtime.CompilerServices.SuppressIldasmAttribute";
            var removed = 0;
            if (Context.Module.Assembly != null)
                removed += RemoveCustomAttributesByName(Context.Module.Assembly.CustomAttributes, suppressIldasm);
            removed += RemoveCustomAttributesByName(Context.Module.CustomAttributes, suppressIldasm);
            if (removed > 0)
                Context.Logger.Info("SuppressIldasmAttribute (Anti-ILDASM) removed.");
        }

        private static int RemoveCustomAttributesByName(CustomAttributeCollection attributes, string typeFullName)
        {
            var removed = 0;
            for (var i = attributes.Count - 1; i >= 0; i--)
                try
                {
                    if (attributes[i].TypeFullName != typeFullName)
                        continue;
                    attributes.RemoveAt(i);
                    removed++;
                }
                catch { }

            return removed;
        }

        // Removes empty obfuscator stub types such as '<Module>{GUID}' that .NET Reactor's
        // NecroBit leaves behind. They carry no members but their names trigger the
        // "Fake <Module>" / "Fake .cctor name" detections; deleting them is safe because
        // they are unreferenced runtime stubs.
        private void RemoveLeftoverObfuscatorStubTypes()
        {
            if (Context.Options.KeepObfuscatorTypes)
                return;
            foreach (var type in Context.Module.Types.ToList())
                try
                {
                    if (type.IsGlobalModuleType)
                        continue;
                    var name = type.Name.String;
                    if (!name.StartsWith("<") || !name.Contains("{"))
                        continue;
                    if (type.Methods.Count != 0 || type.Fields.Count != 0 ||
                        type.HasNestedTypes || type.HasProperties || type.HasEvents)
                        continue;
                    Context.Module.Types.Remove(type);
                    Context.Logger.Info($"Leftover obfuscator stub type removed: {name}");
                }
                catch { }
        }

        // After NecroBit method bodies have been restored/baked into clean IL, .NET Reactor's
        // encrypted resource blob (the native-decrypted IL store plus its small key/header
        // resource) becomes dead data: it is read only by the native NecroBit module, never by
        // managed code, and is what makes DIE report "Packer / compressed data" and spurious
        // ByteCode patterns (random matches inside the high-entropy blob). If MethodDecrypter
        // actually decrypted methods this run it already queues the live resource for removal;
        // we only act when nothing was decrypted (no NecroBit, or method bodies were already
        // baked into clean IL), in which case the matching blob is orphaned and removing it
        // genuinely deletes the artifact. The match is deliberately tight (Reactor-obfuscated
        // name + not a managed .resources + high entropy) so legitimate application resources
        // (which use plain ASCII names) are kept.
        private void RemoveOrphanedEncryptedResources()
        {
            if (!Context.Options.RemoveJunks || Context.Options.KeepObfuscatorTypes)
                return;
            if (Context.Info.NecroBit)
                return;

            var removed = 0;
            foreach (var resource in Context.Module.Resources.OfType<EmbeddedResource>().ToList())
            {
                if (!HasObfuscatedName(resource.Name.String))
                    continue;
                byte[] data;
                try { data = resource.CreateReader().ToArray(); }
                catch { continue; }
                if (IsManagedResources(data) || data.Length < 16)
                    continue;
                if (ShannonEntropy(data) < 7.0d)
                    continue;
                Context.Module.Resources.Remove(resource);
                removed++;
            }

            if (removed > 0)
                Context.Logger.Info(removed + " Orphaned encrypted resource(s) removed (NecroBit leftover).");
        }

        private static bool HasObfuscatedName(string name) =>
            !string.IsNullOrEmpty(name) && name.Any(c => c < 32 || c > 126);

        private static bool IsManagedResources(byte[] data) =>
            data.Length >= 4 && data[0] == 0xCE && data[1] == 0xCA && data[2] == 0xEF && data[3] == 0xBE;

        private static double ShannonEntropy(byte[] data)
        {
            var counts = new int[256];
            foreach (var b in data)
                counts[b]++;
            var entropy = 0.0d;
            double len = data.Length;
            foreach (var c in counts)
            {
                if (c == 0)
                    continue;
                var p = c / len;
                entropy -= p * System.Math.Log(p, 2);
            }

            return entropy;
        }

        private void RemoveObfuscatorTypes()
        {
            if (Context.Options.KeepObfuscatorTypes)
                return;
            foreach (var method in MethodsToRemove)
                try { method.DeclaringType.Remove(method); } catch { }

            foreach (var typeDef in TypesToRemove.Select(type => type.ResolveTypeDef()))
                try
                {
                    if (typeDef.DeclaringType != null)
                        typeDef.DeclaringType.NestedTypes.Remove(typeDef);
                    else
                        Context.Module.Types.Remove(typeDef);
                }
                catch { }

            foreach (var rsrc in ResourcesToRemove)
                try { Context.Module.Resources.Remove(Context.Module.Resources.Find(rsrc.Name)); } catch { }
        }

        private void FixEntrypoint()
        {
            try
            {
                if (!Context.Module.IsEntryPointValid ||
                    !Context.Module.EntryPoint.DeclaringType.Name.Contains("<PrivateImplementationDetails>"))
                    return;
                if ((Context.Module.EntryPoint.Body.Instructions
                        .Last(x => x.OpCode == OpCodes.Call && x.Operand is IMethod iMethod &&
                                   iMethod.ResolveMethodDef().IsStatic).Operand as IMethod)
                    .ResolveMethodDef() is not { } entryPoint)
                    return;
                foreach (var attribute in Context.Module.EntryPoint.CustomAttributes)
                    entryPoint.CustomAttributes.Add(attribute);
                if (entryPoint.HasParams() && Context.Module.EntryPoint.HasParams() &&
                    entryPoint.Parameters.First().Type.FullName == "System.Object")
                    entryPoint.Parameters.First().Type = Context.Module.EntryPoint.Parameters.First().Type;
                if (Context.Module.EntryPoint.DeclaringType.DeclaringType != null)
                    Context.Module.EntryPoint.DeclaringType.DeclaringType.NestedTypes.Remove(
                        Context.Module.EntryPoint.DeclaringType);
                else
                    Context.Module.Types.Remove(Context.Module.EntryPoint.DeclaringType);
                Context.Logger.Info(
                    $"Entrypoint fixed: {Context.Module.EntryPoint.MDToken.ToInt32()} -> {entryPoint.MDToken.ToInt32()}");
                Context.Module.EntryPoint = entryPoint;
            }
            catch { }
        }

        private void FixMdHeaderVersion()
        {
            if (Context.Module.TablesHeaderVersion == 0x0101)
                Context.Module.TablesHeaderVersion = 0x0200;
        }

        private void RemoveCallsToObfuscatorTypes()
        {
            if (!Context.Options.RemoveCallsToObfuscatorTypes || CallsToRemove.Count <= 0)
                return;

            try
            {
                var count = MethodCallRemover.RemoveCalls(Context, CallsToRemove.ToList());
                if (count > 0)
                    Context.Logger.Info(
                        $"{count} Calls to obfuscator types removed.");
                else
                    Context.Logger.Warn("Couldn't find any call to the obfuscator types.");
            }
            catch { }
        }

        private void FindAndRemoveDummyTypes(MethodDef method)
        {
            try
            {
                if (_methodCallCounter == null ||
                    (!method.IsConstructor && !method.IsStaticConstructor &&
                     method != Context.Module.EntryPoint))
                    return;
                foreach (var calledMethod in from calledMethod in DotNetUtils.GetCalledMethods(Context.Module, method)
                         where calledMethod.IsStatic && calledMethod.Body != null
                         where DotNetUtils.IsMethod(calledMethod, "System.Void", "()")
                         where IsEmptyMethod(calledMethod)
                         select calledMethod)
                    _methodCallCounter?.Add(calledMethod);

                var numCalls = 0;
                var methodDef = (MethodDef)_methodCallCounter?.Most(out numCalls);
                if (numCalls < 10)
                    return;
                MethodCallRemover.RemoveCalls(Context, methodDef);
                try
                {
                    if (methodDef?.DeclaringType.DeclaringType != null)
                        methodDef.DeclaringType.DeclaringType.NestedTypes.Remove(methodDef.DeclaringType);
                    else
                        Context.Module.Types.Remove(methodDef?.DeclaringType);
                }
                catch { }

                _methodCallCounter = null;
            }
            catch { }
        }

        private static bool RemoveMethodIfDummy(MethodDef method)
        {
            try
            {
                if (method.Body.Instructions.Count == 4 &&
                    method.Body.Instructions[0].OpCode.Equals(OpCodes.Ldsfld) &&
                    method.Body.Instructions[1].OpCode.Equals(OpCodes.Ldnull) &&
                    method.Body.Instructions[2].OpCode.Equals(OpCodes.Ceq) &&
                    method.Body.Instructions[3].OpCode.Equals(OpCodes.Ret))
                    if (method.Body.Instructions[0].Operand is FieldDef { IsPublic: false } field &&
                        (field.FieldType.FullName == "System.Object" || (field.DeclaringType != null &&
                                                                         field.FieldType.FullName ==
                                                                         field.DeclaringType.FullName)))
                        foreach (var method2 in method.DeclaringType.Methods
                                     .Where(x => x.HasBody && x.Body.HasInstructions && x.Body.Instructions.Count == 2)
                                     .ToList().Where(method2 => !method2.IsPublic &&
                                                                (method2.ReturnType.FullName == "System.Object" ||
                                                                 (method2.DeclaringType != null &&
                                                                  method2.ReturnType.FullName ==
                                                                  field.DeclaringType.FullName)))
                                     .Where(method2 => method2.Body.Instructions[0].OpCode.Equals(OpCodes.Ldsfld) &&
                                                       method2.Body.Instructions[1].OpCode.Equals(OpCodes.Ret)))
                        {
                            if (method2.Body.Instructions[0].Operand is not FieldDef field2 ||
                                field2.MDToken.ToInt32() != field.MDToken.ToInt32())
                                continue;
                            try { method.DeclaringType.Remove(method); } catch { }

                            try { method2.DeclaringType.Remove(method2); } catch { }

                            try { field.DeclaringType.Fields.Remove(field); } catch { }

                            return true;
                        }
            }
            catch { }

            return false;
        }

        private void FindAndRemoveEmptyMethods()
        {
            if (!Context.Options.RemoveJunks)
                return;
            foreach (var method in Context.Module.GetTypes().SelectMany(type => type.Methods.Where(x => x.HasBody)))
                try
                {
                    if (method.DeclaringType == null ||
                        !DotNetUtils.IsMethod(method, "System.Void", "()") ||
                        !method.IsStatic ||
                        !method.IsAssembly ||
                        !DotNetUtils.IsEmpty(method) ||
                        method.DeclaringType.Methods.Any(x => DotNetUtils.GetMethodCalls(x).Contains(method)))
                        continue;
                    AddCallToBeRemoved(method);
                }
                catch { }
        }

        private bool RemoveMethodIfDnrTrial(MethodDef method)
        {
            if (!method.Body.HasInstructions || !method.Body.Instructions.Any(x =>
                    x.OpCode.Equals(OpCodes.Ldstr) && x.Operand != null && (x.Operand.ToString() ==
                                                                            "This assembly is protected by an unregistered version of Eziriz's \".NET Reactor\"!" ||
                                                                            x.Operand.ToString() ==
                                                                            "This assembly is protected by an unregistered version of Eziriz's \".NET Reactor\"! This assembly won't further work.")))
                return false;

            if (method.DeclaringType is { BaseType.FullName: "System.Windows.Forms.Form" })
                return false;

            MethodCallRemover.RemoveCalls(Context, method);
            if (method.DeclaringType is { IsGlobalModuleType: false })
                Context.Module.Types.Remove(method.DeclaringType);
            else if (DotNetUtils.IsMethod(method, "System.Void", "()"))
                method.Body = new CilBody { Instructions = { OpCodes.Ret.ToInstruction() } };
            return true;
        }

        private static bool GetMethodImplOptions(CustomAttribute cA, ref int value)
        {
            if (cA.IsRawBlob)
                return false;
            if (cA.ConstructorArguments.Count != 1)
                return false;
            if (cA.ConstructorArguments[0].Type.ElementType != ElementType.I2 &&
                cA.ConstructorArguments[0].Type.FullName != "System.Runtime.CompilerServices.MethodImplOptions")
                return false;
            var arg = cA.ConstructorArguments[0].Value;
            switch (arg)
            {
                case short @int:
                    value = @int;
                    return true;
                case int int1:
                    value = int1;
                    return true;
                default:
                    return false;
            }
        }

        private static void RemoveAttributes(IHasCustomAttribute member)
        {
            try
            {
                if (member is MethodDef method)
                {
                    method.IsNoInlining = false;
                    method.IsSynchronized = false;
                    method.IsNoOptimization = false;
                }

                for (var i = 0; i < member.CustomAttributes.Count; i++)
                    try
                    {
                        var cattr = member.CustomAttributes[i];
                        if (cattr.Constructor.FullName ==
                            "System.Void System.Diagnostics.DebuggerHiddenAttribute::.ctor()")
                        {
                            member.CustomAttributes.RemoveAt(i);
                            i--;
                            continue;
                        }

                        switch (cattr.TypeFullName)
                        {
                            case "System.Diagnostics.DebuggerStepThroughAttribute":
                                member.CustomAttributes.RemoveAt(i);
                                i--;
                                continue;
                            case "System.Diagnostics.DebuggerNonUserCodeAttribute":
                                member.CustomAttributes.RemoveAt(i);
                                i--;
                                continue;
                            case "System.Diagnostics.DebuggerBrowsableAttribute":
                                member.CustomAttributes.RemoveAt(i);
                                i--;
                                continue;
                        }

                        if (cattr.TypeFullName != "System.Runtime.CompilerServices.MethodImplAttribute")
                            continue;
                        var options = 0;
                        if (!GetMethodImplOptions(cattr, ref options))
                            continue;
                        if (options != 0 && options != (int)MethodImplAttributes.NoInlining)
                            continue;
                        member.CustomAttributes.RemoveAt(i);
                        i--;
                    }
                    catch { }
            }
            catch { }
        }

        private static void DeleteEmptyConstructors(TypeDef type)
        {
            var cctor = type.FindStaticConstructor();
            if (cctor == null || !DotNetUtils.IsEmpty(cctor))
                return;
            try { cctor.DeclaringType.Methods.Remove(cctor); } catch { }
        }

        private static bool IsEmptyMethod(MethodDef methodDef)
        {
            if (!DotNetUtils.IsEmptyObfuscated(methodDef))
                return false;

            var type = methodDef.DeclaringType;
            if (type.HasEvents || type.HasProperties)
                return false;
            if (type.Fields.Count != 1 && type.Fields.Count != 2)
                return false;
            switch (type.Fields.Count)
            {
                case 2 when !(type.Fields.Any(x => x.FieldType.FullName == "System.Boolean") &&
                              type.Fields.Any(x => x.FieldType.FullName == "System.Object")):
                    return false;
                case 1 when type.Fields[0].FieldType.FullName != "System.Boolean":
                    return false;
            }

            if (type.IsPublic)
                return false;

            var otherMethods = 0;
            foreach (var method in type.Methods.Where(method => method.Name != ".ctor" && method.Name != ".cctor")
                         .Where(method => method != methodDef))
            {
                otherMethods++;
                if (method.Body == null)
                    return false;
                if (method.Body.Instructions.Count > 20)
                    return false;
            }

            return otherMethods <= 8;
        }


        private IContext Context { get; set; }
        private CallCounter _methodCallCounter = new();
        private static readonly List<MethodDef> CallsToRemove = new();
        private static readonly List<MethodDef> MethodsToRemove = new();
        private static readonly List<Resource> ResourcesToRemove = new();
        private static readonly List<ITypeDefOrRef> TypesToRemove = new();
    }
}