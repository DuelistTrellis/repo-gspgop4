using System.Text.RegularExpressions;
using dnlib.DotNet;
using dnlib.DotNet.Writer;

namespace AsmRenamer;

/// <summary>
/// Assembly-level renamer: rewrites type/method/field/property names in .NET metadata
/// to remove all decompiler artifacts and obfuscation patterns.
/// Input: devirtualized .exe/.dll
/// Output: clean .exe/.dll with valid C# identifiers in metadata
/// </summary>
class Program
{
    static int Main(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: AsmRenamer <input.exe> [output.exe]");
            Console.Error.WriteLine("Renames all decompiler/obfuscation artifacts in .NET assembly metadata.");
            return 1;
        }

        var inputPath = args[0];
        var outputPath = args.Length > 1 ? args[1] : Path.ChangeExtension(inputPath, "_clean" + Path.GetExtension(inputPath));

        try
        {
            var module = ModuleDefMD.Load(inputPath);
            var renamer = new AssemblyRenamer(module);
            renamer.Run();
            renamer.PrintStats();

            var opts = new ModuleWriterOptions(module)
            {
                MetadataOptions = { Flags = MetadataFlags.PreserveAll }
            };
            module.Write(outputPath, opts);
            Console.Error.WriteLine($"[AsmRenamer] Written: {outputPath}");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[AsmRenamer] Error: {ex.Message}");
            return 1;
        }
    }
}

class AssemblyRenamer
{
    private readonly ModuleDefMD _module;
    private int _typesRenamed;
    private int _methodsRenamed;
    private int _fieldsRenamed;
    private int _propsRenamed;
    private int _eventsRenamed;
    private int _paramsRenamed;

    // Track name mappings for consistent renaming
    private readonly Dictionary<string, string> _typeMap = new();
    private readonly Dictionary<string, string> _methodMap = new();
    private readonly Dictionary<string, string> _fieldMap = new();

    // Counters per category
    private int _closureCounter;
    private int _delegateCacheCounter;
    private int _lambdaCounter;
    private int _stateMachineCounter;
    private int _reactorTypeCounter;
    private int _reactorMethodCounter;
    private int _reactorFieldCounter;
    private int _anonCounter;

    public AssemblyRenamer(ModuleDefMD module) => _module = module;

    public void Run()
    {
        foreach (var type in _module.GetTypes().ToList())
        {
            RenameType(type);
            foreach (var method in type.Methods)
                RenameMethod(method);
            foreach (var field in type.Fields)
                RenameField(field);
            foreach (var prop in type.Properties)
                RenameProperty(prop);
            foreach (var evt in type.Events)
                RenameEvent(evt);
        }
    }

    public void PrintStats()
    {
        Console.Error.WriteLine($"[AsmRenamer] Renamed: {_typesRenamed} types, {_methodsRenamed} methods, {_fieldsRenamed} fields, {_propsRenamed} props, {_eventsRenamed} events, {_paramsRenamed} params");
    }

    private void RenameType(TypeDef type)
    {
        var name = type.Name.String;
        var newName = TransformTypeName(name, type);
        if (newName != null && newName != name)
        {
            type.Name = newName;
            _typesRenamed++;
        }
    }

    private void RenameMethod(MethodDef method)
    {
        var name = method.Name.String;
        var newName = TransformMethodName(name, method);
        if (newName != null && newName != name)
        {
            method.Name = newName;
            _methodsRenamed++;
        }

        // Rename parameters
        foreach (var param in method.Parameters)
        {
            if (param.ParamDef == null) continue;
            var pName = param.ParamDef.Name;
            if (string.IsNullOrEmpty(pName)) continue;
            var newPName = TransformIdentifier(pName);
            if (newPName != pName)
            {
                param.ParamDef.Name = newPName;
                _paramsRenamed++;
            }
        }
    }

    private void RenameField(FieldDef field)
    {
        var name = field.Name.String;
        var newName = TransformFieldName(name, field);
        if (newName != null && newName != name)
        {
            field.Name = newName;
            _fieldsRenamed++;
        }
    }

    private void RenameProperty(PropertyDef prop)
    {
        var name = prop.Name.String;
        var newName = TransformIdentifier(name);
        if (newName != name)
        {
            prop.Name = newName;
            _propsRenamed++;
        }
    }

    private void RenameEvent(EventDef evt)
    {
        var name = evt.Name.String;
        var newName = TransformIdentifier(name);
        if (newName != name)
        {
            evt.Name = newName;
            _eventsRenamed++;
        }
    }

    private string? TransformTypeName(string name, TypeDef type)
    {
        // 1. <>c__DisplayClassN_M → Closure_N_M
        var m = Regex.Match(name, @"^<>c__DisplayClass(\d+)_(\d+)$");
        if (m.Success) return $"Closure_{m.Groups[1].Value}_{m.Groups[2].Value}";

        m = Regex.Match(name, @"^<>c__DisplayClass(\d+)$");
        if (m.Success) return $"Closure_{m.Groups[1].Value}";

        // 2. <>c (delegate cache class)
        if (name == "<>c") return "DelegateCache";

        // 3. <MethodName>d__N (async state machine)
        m = Regex.Match(name, @"^<(\w+)>d__(\d+)$");
        if (m.Success) return $"{m.Groups[1].Value}_StateMachine_{m.Groups[2].Value}";

        // 4. <>f__AnonymousTypeN
        m = Regex.Match(name, @"^<>f__AnonymousType(\d+)");
        if (m.Success) return $"AnonType_{m.Groups[1].Value}";

        // 5. <PrivateImplementationDetails>
        if (name == "<PrivateImplementationDetails>") return "PrivateImplDetails";

        // 6. <Module>
        if (name == "<Module>") return "ModuleInit";

        // 7. <>o__N (DLR CallSite container)
        m = Regex.Match(name, @"^<>o__(\d+)$");
        if (m.Success) return $"DynSites_{m.Groups[1].Value}";

        // 8. <>A{XXXXXXXX} (compiler-generated delegate types with generic params)
        m = Regex.Match(name, @"^<>A\{([0-9A-Fa-f]+)\}");
        if (m.Success) return $"GenDelegate_{m.Groups[1].Value}";

        // 9. 8-char hex (Reactor obfuscation)
        m = Regex.Match(name, @"^[0-9A-F]{8}$");
        if (m.Success)
        {
            // Infer from type characteristics
            if (type.IsEnum) return $"Enum_{name.Substring(0, 4)}";
            if (type.IsInterface) return $"IReactor_{name.Substring(0, 4)}";
            if (type.IsValueType && !type.IsEnum) return $"Struct_{name.Substring(0, 4)}";
            return $"ReactorType_{++_reactorTypeCounter}";
        }

        // 10. Catch-all: any name with <>{}| or other invalid chars
        if (name.Contains('<') || name.Contains('>') || name.Contains('{') || name.Contains('}'))
        {
            var cleaned = SanitizeIdentifier(name);
            if (cleaned != name) return cleaned;
        }

        return null;
    }

    private string? TransformMethodName(string name, MethodDef method)
    {
        // Skip constructors and special runtime methods
        if (name == ".ctor" || name == ".cctor") return null;
        // Skip property getters/setters, event add/remove
        if (method.IsSpecialName) return null;

        // 1. <MethodName>b__N_M → MethodName_Lambda_N_M
        var m = Regex.Match(name, @"^<(\w+)>b__(\d+)_(\d+)$");
        if (m.Success) return $"{m.Groups[1].Value}_Lambda_{m.Groups[2].Value}_{m.Groups[3].Value}";

        m = Regex.Match(name, @"^<(\w+)>b__(\d+)$");
        if (m.Success) return $"{m.Groups[1].Value}_Lambda_{m.Groups[2].Value}";

        // 2. <MethodName>g__LocalFunc|N_M
        m = Regex.Match(name, @"^<(\w+)>g__(\w+)\|(\d+)_(\d+)$");
        if (m.Success) return $"{m.Groups[1].Value}_{m.Groups[2].Value}";

        // 3. 8-char hex method names
        m = Regex.Match(name, @"^[0-9A-F]{8}$");
        if (m.Success) return $"ReactorMethod_{++_reactorMethodCounter}";

        // 4. Any remaining invalid characters
        if (name.Contains('<') || name.Contains('>') || name.Contains('{') || name.Contains('}'))
        {
            var cleaned = SanitizeIdentifier(name);
            if (cleaned != name) return cleaned;
        }

        return null;
    }

    private string? TransformFieldName(string name, FieldDef field)
    {
        // 1. <>9__N_M (cached delegate)
        var m = Regex.Match(name, @"^<>9__(\d+)_(\d+)$");
        if (m.Success) return $"CachedDelegate_{m.Groups[1].Value}_{m.Groups[2].Value}";

        m = Regex.Match(name, @"^<>9__(\d+)$");
        if (m.Success) return $"CachedDelegate_{m.Groups[1].Value}";

        // 2. <>9 (delegate cache instance field)
        if (name == "<>9") return "Instance";

        // 3. <>p__N (CallSite field)
        m = Regex.Match(name, @"^<>p__(\d+)$");
        if (m.Success) return $"callSite_{m.Groups[1].Value}";

        // 4. <>4__this
        if (name == "<>4__this") return "capturedThis";

        // 5. <PropertyName>k__BackingField
        m = Regex.Match(name, @"^<(\w+)>k__BackingField$");
        if (m.Success) return $"_{char.ToLower(m.Groups[1].Value[0])}{m.Groups[1].Value.Substring(1)}";

        // 6. <>1__state (state machine state)
        if (name == "<>1__state") return "_state";

        // 7. <>t__builder (async method builder)
        if (name == "<>t__builder") return "_builder";

        // 8. <>u__N (awaiter fields)
        m = Regex.Match(name, @"^<>u__(\d+)$");
        if (m.Success) return $"_awaiter_{m.Groups[1].Value}";

        // 9. <>s__N (spilled temp)
        m = Regex.Match(name, @"^<>s__(\d+)$");
        if (m.Success) return $"_temp_{m.Groups[1].Value}";

        // 10. <localName>5__N (hoisted local)
        m = Regex.Match(name, @"^<(\w+)>5__(\d+)$");
        if (m.Success) return $"_{m.Groups[1].Value}";

        // 11. 8-char hex field names
        m = Regex.Match(name, @"^[0-9A-F]{8}$");
        if (m.Success) return $"field_{++_reactorFieldCounter}";

        // 12. CS$<>8__localsN
        m = Regex.Match(name, @"^CS\$<>8__locals(\d+)$");
        if (m.Success) return $"locals_{m.Groups[1].Value}";

        // 13. Any remaining invalid characters
        if (name.Contains('<') || name.Contains('>') || name.Contains('{') || name.Contains('}'))
        {
            var cleaned = SanitizeIdentifier(name);
            if (cleaned != name) return cleaned;
        }

        return null;
    }

    private string TransformIdentifier(string name)
    {
        if (string.IsNullOrEmpty(name)) return name;
        if (!name.Contains('<') && !name.Contains('>') && !name.Contains('{') && !name.Contains('}')
            && !name.Contains('`') && !Regex.IsMatch(name, @"^[0-9A-F]{8}$"))
            return name;
        return SanitizeIdentifier(name);
    }

    /// <summary>
    /// Generic sanitizer: removes/replaces all characters invalid in C# identifiers.
    /// </summary>
    private string SanitizeIdentifier(string name)
    {
        // Replace known patterns first
        var result = name;
        result = result.Replace("<>", "_gen_");
        result = result.Replace("<", "_");
        result = result.Replace(">", "_");
        result = result.Replace("{", "_");
        result = result.Replace("}", "_");
        result = result.Replace("$", "_");
        result = result.Replace("|", "_");
        result = result.Replace("`", "_");
        result = result.Replace("@", "_");
        result = result.Replace("-", "_");

        // Remove leading digits
        if (result.Length > 0 && char.IsDigit(result[0]))
            result = "_" + result;

        // Remove consecutive underscores
        result = Regex.Replace(result, @"__+", "_");

        // Remove leading/trailing underscores (but keep at least one leading for private convention)
        result = result.TrimEnd('_');
        while (result.StartsWith("__")) result = result.Substring(1);

        // Ensure non-empty
        if (string.IsNullOrEmpty(result)) result = "_unnamed";

        return result;
    }
}
