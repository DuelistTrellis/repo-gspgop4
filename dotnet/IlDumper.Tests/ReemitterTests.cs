using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Signatures;
using AsmResolver.DotNet.Signatures.Types;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;
using AsmResolver.PE.DotNet.Metadata.Tables.Rows;
using MeruDevTools.IlDumper;
using Xunit;

namespace MeruDevTools.IlDumper.Tests;

public class ReemitterTests
{
    /// Build a minimal assembly with one static method whose body is a
    /// placeholder (`ldc.i4.0; ret`), write it, and return its path. The method
    /// signature is `int Calc(int, int)` (or as given).
    private static string BuildTarget(string dir, string methodName, int paramCount, out uint token)
    {
        var module = new ModuleDefinition(methodName + "Target.dll");
        var factory = module.CorLibTypeFactory;

        var programType = new TypeDefinition(
            "Meru.Test", "Program",
            TypeAttributes.Public | TypeAttributes.Class | TypeAttributes.Abstract | TypeAttributes.Sealed,
            factory.Object.ToTypeDefOrRef());
        module.TopLevelTypes.Add(programType);

        var paramTypes = new TypeSignature[paramCount];
        for (int i = 0; i < paramCount; i++)
        {
            paramTypes[i] = factory.Int32;
        }
        var sig = MethodSignature.CreateStatic(factory.Int32, paramTypes);
        var method = new MethodDefinition(methodName, MethodAttributes.Public | MethodAttributes.Static, sig);
        var body = new CilMethodBody(method);
        body.Instructions.Add(CilOpCodes.Ldc_I4_0);
        body.Instructions.Add(CilOpCodes.Ret);
        method.CilMethodBody = body;
        programType.Methods.Add(method);

        string path = Path.Combine(dir, methodName + "Target.dll");
        module.Write(path);

        // Re-open to discover the token the writer assigned.
        ModuleDefinition written = ModuleDefinition.FromFile(path);
        MethodDefinition writtenMethod = written.TopLevelTypes
            .SelectMany(t => t.Methods)
            .First(m => m.Name == methodName);
        token = writtenMethod.MetadataToken.ToUInt32();
        return path;
    }

    private static List<CilInstruction> BodyOf(string assemblyPath, uint token)
    {
        ModuleDefinition module = ModuleDefinition.FromFile(assemblyPath);
        var method = (MethodDefinition)module.LookupMember(new MetadataToken(token));
        return method.CilMethodBody!.Instructions.ToList();
    }

    [Fact]
    public void Rewrites_linear_method_body_and_writes_loadable_assembly()
    {
        string dir = Path.Combine(Path.GetTempPath(), "meru-reemit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string target = BuildTarget(dir, "Calc", 2, out uint token);

            // a + b + 1 — the shape meru_ai::cil::reemit_document produces.
            string ir = $$"""
            { "methods": [ { "token": {{token}}, "name": "Calc", "verified": true,
              "code": [
                { "label": 0, "op": "ldarg", "arg": 0 },
                { "op": "ldarg", "arg": 1 },
                { "op": "add" },
                { "op": "ldc.i4", "arg": 1 },
                { "op": "add" },
                { "op": "ret" } ] } ] }
            """;
            string irPath = Path.Combine(dir, "ir.json");
            File.WriteAllText(irPath, ir);

            string outPath = Path.Combine(dir, "Calc.deobf.dll");
            Reemitter.RewriteResult result = Reemitter.RewriteFromFile(target, irPath, outPath);

            Assert.Single(result.Methods);
            Assert.Equal(6, result.Methods[0].Instructions);
            Assert.True(File.Exists(outPath));

            var ops = BodyOf(outPath, token).Select(i => i.OpCode.Code).ToArray();
            Assert.Equal(
                new[] { CilCode.Ldarg_0, CilCode.Ldarg_1, CilCode.Add, CilCode.Ldc_I4_1, CilCode.Add, CilCode.Ret },
                ops);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Rewrites_branching_method_with_labels()
    {
        string dir = Path.Combine(Path.GetTempPath(), "meru-reemit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string target = BuildTarget(dir, "Select", 3, out uint token);

            // cond != 0 ? a : b, with a forward branch to label L1.
            string ir = $$"""
            { "methods": [ { "token": {{token}}, "name": "Select", "verified": true,
              "code": [
                { "label": 0, "op": "ldarg", "arg": 0 },
                { "op": "brtrue", "target": 1 },
                { "op": "ldarg", "arg": 2 },
                { "op": "ret" },
                { "label": 1, "op": "ldarg", "arg": 1 },
                { "op": "ret" } ] } ] }
            """;
            string irPath = Path.Combine(dir, "ir.json");
            File.WriteAllText(irPath, ir);

            Reemitter.RewriteResult result = Reemitter.RewriteFromFile(target, irPath);

            string outPath = result.Output;
            Assert.True(File.Exists(outPath));
            var ops = BodyOf(outPath, token).Select(i => i.OpCode.Code).ToList();
            // OptimizeMacros may shorten Brtrue -> Brtrue_S.
            Assert.Contains(ops, c => c == CilCode.Brtrue || c == CilCode.Brtrue_S);
            Assert.Equal(2, ops.Count(c => c == CilCode.Ret));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
        }
    }

    [Fact]
    public void Unverified_method_is_skipped_by_default()
    {
        string dir = Path.Combine(Path.GetTempPath(), "meru-reemit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            string target = BuildTarget(dir, "Calc", 2, out uint token);
            string ir = $$"""
            { "methods": [ { "token": {{token}}, "name": "Calc", "verified": false,
              "code": [ { "op": "ldc.i4", "arg": 42 }, { "op": "ret" } ] } ] }
            """;
            string irPath = Path.Combine(dir, "ir.json");
            File.WriteAllText(irPath, ir);

            Reemitter.RewriteResult result = Reemitter.RewriteFromFile(target, irPath);
            Assert.Empty(result.Methods);

            // Body must be untouched (still the placeholder ldc.i4.0; ret).
            var ops = BodyOf(result.Output, token).Select(i => i.OpCode.Code).ToArray();
            Assert.Equal(new[] { CilCode.Ldc_I4_0, CilCode.Ret }, ops);
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* best effort */ }
        }
    }
}
