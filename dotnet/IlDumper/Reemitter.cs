using System.Text.Json;
using AsmResolver.DotNet;
using AsmResolver.DotNet.Code.Cil;
using AsmResolver.DotNet.Collections;
using AsmResolver.PE.DotNet.Cil;
using AsmResolver.PE.DotNet.Metadata.Tables;

namespace MeruDevTools.IlDumper;

/// Rewrites method bodies in a live .NET assembly from the clean CIL recovered
/// by the Rust generic-devirt pipeline (`meru_ai::cil`). This closes the last
/// gap of "clean code for any protector": the pipeline recovers *verified*
/// semantics and regenerates readable CIL as a language-neutral document; this
/// re-emitter drops that CIL back into the target method via AsmResolver and
/// writes a loadable `*.deobf.dll`.
///
/// The contract (produced by `meru_ai::cil::reemit_document`) is:
/// <code>
/// {
///   "methods": [
///     { "token": 100663297, "name": "Calc", "verified": true,
///       "code": [ { "label": 0, "op": "ldarg", "arg": 0 },
///                 { "op": "add" }, { "op": "ret" } ] }
///   ]
/// }
/// </code>
/// Ops are ILAsm mnemonics; `arg` is the immediate (ldc.i4/ldc.i8) or the
/// zero-based argument index (ldarg); `target` is a branch destination naming a
/// `label` defined on some instruction.
public static class Reemitter
{
    /// One rewritten method (for the manifest / diagnostics).
    public sealed class RewrittenMethod
    {
        public uint Token { get; set; }
        public string Name { get; set; } = "";
        public int Instructions { get; set; }
        public bool Verified { get; set; }
    }

    /// Result of a re-emit run.
    public sealed class RewriteResult
    {
        public string Output { get; set; } = "";
        public List<RewrittenMethod> Methods { get; set; } = new();
    }

    /// Rewrite the bodies named in `irJsonPath` inside `assemblyPath` and write
    /// the result to `outPath` (defaulting to `<assembly>.deobf.dll`).
    ///
    /// When `requireVerified` is true (the safe default), a method whose IR is
    /// flagged `"verified": false` is skipped rather than overwritten, so an
    /// unproven reconstruction never silently replaces real code.
    public static RewriteResult RewriteFromFile(
        string assemblyPath,
        string irJsonPath,
        string? outPath = null,
        bool requireVerified = true)
    {
        string json = File.ReadAllText(irJsonPath);
        outPath ??= Path.Combine(
            Path.GetDirectoryName(Path.GetFullPath(assemblyPath)) ?? ".",
            Path.GetFileNameWithoutExtension(assemblyPath) + ".deobf.dll");

        ModuleDefinition module = ModuleDefinition.FromFile(assemblyPath);
        RewriteResult result = RewriteModule(module, json, requireVerified);
        module.Write(outPath);
        result.Output = outPath;
        return result;
    }

    /// Apply the IR document to an already-loaded module (no file IO). Exposed
    /// for testing and for callers that hold a module in memory.
    public static RewriteResult RewriteModule(ModuleDefinition module, string json, bool requireVerified = true)
    {
        var result = new RewriteResult();
        using JsonDocument doc = JsonDocument.Parse(json);

        if (!doc.RootElement.TryGetProperty("methods", out JsonElement methods)
            || methods.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidOperationException("re-emit document has no 'methods' array");
        }

        foreach (JsonElement m in methods.EnumerateArray())
        {
            uint token = m.GetProperty("token").GetUInt32();
            string name = m.TryGetProperty("name", out JsonElement n) ? (n.GetString() ?? "") : "";
            bool verified = m.TryGetProperty("verified", out JsonElement v) && v.GetBoolean();

            if (requireVerified && !verified)
            {
                continue;
            }

            if (module.LookupMember(new MetadataToken(token)) is not MethodDefinition method)
            {
                throw new InvalidOperationException($"token 0x{token:x8} ('{name}') is not a method definition");
            }

            int count = RewriteBody(method, m.GetProperty("code"));
            result.Methods.Add(new RewrittenMethod
            {
                Token = token,
                Name = name,
                Instructions = count,
                Verified = verified,
            });
        }

        return result;
    }

    /// Replace `method`'s body with CIL decoded from the `code` array.
    private static int RewriteBody(MethodDefinition method, JsonElement code)
    {
        var body = new CilMethodBody(method);
        CilInstructionCollection instructions = body.Instructions;

        // A label id (block state) resolves to the instruction it anchors; branch
        // operands reference these lazily so forward edges work.
        var labels = new Dictionary<uint, CilInstructionLabel>();
        CilInstructionLabel LabelFor(uint id)
        {
            if (!labels.TryGetValue(id, out CilInstructionLabel? lbl))
            {
                lbl = new CilInstructionLabel();
                labels[id] = lbl;
            }
            return lbl;
        }

        foreach (JsonElement e in code.EnumerateArray())
        {
            string op = e.GetProperty("op").GetString()
                ?? throw new InvalidOperationException("instruction missing 'op'");

            CilInstruction ins = op switch
            {
                "ldc.i4" => new CilInstruction(CilOpCodes.Ldc_I4, e.GetProperty("arg").GetInt32()),
                "ldc.i8" => new CilInstruction(CilOpCodes.Ldc_I8, e.GetProperty("arg").GetInt64()),
                "ldarg" => new CilInstruction(CilOpCodes.Ldarg, ParamAt(method, e.GetProperty("arg").GetInt32())),
                "add" => new CilInstruction(CilOpCodes.Add),
                "sub" => new CilInstruction(CilOpCodes.Sub),
                "mul" => new CilInstruction(CilOpCodes.Mul),
                "xor" => new CilInstruction(CilOpCodes.Xor),
                "and" => new CilInstruction(CilOpCodes.And),
                "or" => new CilInstruction(CilOpCodes.Or),
                "pop" => new CilInstruction(CilOpCodes.Pop),
                "dup" => new CilInstruction(CilOpCodes.Dup),
                "nop" => new CilInstruction(CilOpCodes.Nop),
                "ret" => new CilInstruction(CilOpCodes.Ret),
                "br" => new CilInstruction(CilOpCodes.Br, LabelFor(e.GetProperty("target").GetUInt32())),
                "brtrue" => new CilInstruction(CilOpCodes.Brtrue, LabelFor(e.GetProperty("target").GetUInt32())),
                _ => throw new InvalidOperationException($"unsupported op '{op}'"),
            };
            instructions.Add(ins);

            if (e.TryGetProperty("label", out JsonElement label))
            {
                LabelFor(label.GetUInt32()).Instruction = ins;
            }
        }

        // Every referenced branch target must have been defined.
        foreach ((uint id, CilInstructionLabel lbl) in labels)
        {
            if (lbl.Instruction is null)
            {
                throw new InvalidOperationException($"branch target L{id} is never defined");
            }
        }

        instructions.OptimizeMacros();
        method.CilMethodBody = body;
        return instructions.Count;
    }

    /// Resolve a zero-based argument index to the method's parameter, mapping the
    /// pipeline's opaque "external reads" onto real parameters.
    private static Parameter ParamAt(MethodDefinition method, int index)
    {
        if (index < 0 || index >= method.Parameters.Count)
        {
            throw new InvalidOperationException(
                $"ldarg {index} out of range for '{method.Name}' ({method.Parameters.Count} param(s))");
        }
        return method.Parameters[index];
    }
}
