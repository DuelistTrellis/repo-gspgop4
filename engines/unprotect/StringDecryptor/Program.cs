using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using dnlib.DotNet;
using dnlib.DotNet.Emit;

/// <summary>
/// StringDecryptor - extracts encrypted/orphaned strings from .NET Reactor devirtualized assemblies.
/// 
/// How .NET Reactor string protection works:
/// - Original strings are stored in the #US (User Strings) metadata heap
/// - The VM bytecode references them by metadata token (0x70XXXXXX)
/// - After devirtualization, some tokens fail to resolve → strings remain orphaned in #US heap
/// - In decompiled code these appear as default(string) or null
/// 
/// This tool:
/// 1. Extracts ALL strings from the #US heap
/// 2. Identifies orphaned strings (present in heap but not referenced by ldstr)
/// 3. Scans VM bytecode to map orphaned tokens to their original methods
/// 4. Patches the assembly IL: replaces ldnull→ldstr for string-typed locals
/// 5. Patches decompiled source: replaces default(string) with actual values
/// 
/// Usage:
///   dotnet StringDecryptor.dll devirt.exe [--image image.bin] [--report report.tsv] [--patch-source file.cs] [--patch-assembly]
/// </summary>
class Program
{
    static int Main(string[] args)
    {
        if (args.Length < 1)
        {
            PrintUsage();
            return 1;
        }

        var devirtPath = args[0];
        string? imagePath = null;
        string? reportPath = null;
        string? patchSource = null;
        string? outputPath = null;
        bool patchAssembly = false;

        for (int i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--image": imagePath = args[++i]; break;
                case "--report": reportPath = args[++i]; break;
                case "--patch-source": patchSource = args[++i]; break;
                case "--output": outputPath = args[++i]; break;
                case "--patch-assembly": patchAssembly = true; break;
            }
        }

        // Auto-detect companion files
        var dir = Path.GetDirectoryName(devirtPath) ?? ".";
        if (imagePath == null)
        {
            var candidate = Path.Combine(dir, "optable.tsv.image.bin");
            if (File.Exists(candidate)) imagePath = candidate;
        }
        if (reportPath == null)
        {
            var candidate = devirtPath + ".devirt-report.tsv";
            if (File.Exists(candidate)) reportPath = candidate;
        }
        outputPath ??= devirtPath + ".strings.json";

        Console.WriteLine($"[StringDecryptor] Loading: {devirtPath}");
        var module = ModuleDefMD.Load(devirtPath);

        // === PHASE 1: Extract #US heap ===
        var allUSStrings = ExtractUSHeap(module);
        Console.WriteLine($"[Phase 1] #US heap: {allUSStrings.Count} strings");

        // === PHASE 2: Find referenced strings ===
        var usedStrings = new HashSet<string>();
        foreach (var type in module.GetTypes())
            foreach (var method in type.Methods)
            {
                if (method.Body == null) continue;
                foreach (var ins in method.Body.Instructions)
                    if (ins.OpCode == OpCodes.Ldstr && ins.Operand is string s)
                        usedStrings.Add(s);
            }

        var orphanedStrings = allUSStrings.Where(x => !usedStrings.Contains(x.Value)).ToList();
        Console.WriteLine($"[Phase 2] Referenced: {usedStrings.Count}, Orphaned: {orphanedStrings.Count}");

        // === PHASE 3: VM bytecode token scan ===
        var methodStringMap = new Dictionary<string, List<string>>();

        if (imagePath != null && reportPath != null)
        {
            Console.WriteLine($"[Phase 3] Scanning VM bytecode...");
            var imageBytes = File.ReadAllBytes(imagePath);
            var methodOffsets = ParseDevirtReport(reportPath);

            // Build lookup: US offset → string value
            var usLookup = new Dictionary<uint, string>();
            foreach (var (off, val) in orphanedStrings)
                usLookup[off] = val;

            // Sort methods by offset, compute tight boundaries
            var sorted = methodOffsets.Where(m => m.VmOffset > 0).OrderBy(m => m.VmOffset).ToList();

            for (int i = 0; i < sorted.Count; i++)
            {
                var m = sorted[i];
                if (m.VmOffset >= imageBytes.Length) continue;

                // Method region: from start to min(next method start, start + 4KB)
                long end = (i + 1 < sorted.Count)
                    ? Math.Min(sorted[i + 1].VmOffset, m.VmOffset + 4096)
                    : Math.Min(m.VmOffset + 4096, imageBytes.Length);

                var found = new List<string>();
                for (long off = m.VmOffset; off < end - 3; off++)
                {
                    if (imageBytes[off + 3] == 0x70)
                    {
                        uint token = BitConverter.ToUInt32(imageBytes, (int)off);
                        uint usOff = token & 0x00FFFFFF;
                        if (usLookup.TryGetValue(usOff, out var str))
                            found.Add(str);
                    }
                }

                if (found.Count > 0)
                    methodStringMap[m.FullName] = found.Distinct().ToList();
            }

            Console.WriteLine($"[Phase 3] Mapped to {methodStringMap.Count} methods, {methodStringMap.Values.Sum(x => x.Count)} strings");
        }
        else
        {
            Console.WriteLine("[Phase 3] SKIPPED (no image/report files)");
        }

        // === PHASE 4: Output JSON ===
        var jsonOutput = new Dictionary<string, object>();
        jsonOutput["method_strings"] = methodStringMap;
        jsonOutput["orphaned_strings"] = orphanedStrings.Select(x => x.Value).ToList();
        jsonOutput["stats"] = new Dictionary<string, int>
        {
            ["total_us"] = allUSStrings.Count,
            ["referenced"] = usedStrings.Count,
            ["orphaned"] = orphanedStrings.Count,
            ["mapped"] = methodStringMap.Values.Sum(x => x.Count)
        };

        File.WriteAllText(outputPath, JsonSerializer.Serialize(jsonOutput, new JsonSerializerOptions { WriteIndented = true }));
        Console.WriteLine($"[Phase 4] JSON output: {outputPath}");

        // === PHASE 5: Patch assembly IL ===
        if (patchAssembly)
        {
            Console.WriteLine($"[Phase 5] Patching assembly IL...");
            int patches = PatchAssemblyIL(module, methodStringMap, orphanedStrings);
            var patchedPath = Path.Combine(dir, Path.GetFileNameWithoutExtension(devirtPath) + "_strings" + Path.GetExtension(devirtPath));
            module.Write(patchedPath);
            Console.WriteLine($"[Phase 5] Patched {patches} string slots → {patchedPath}");
        }

        // === PHASE 6: Patch source ===
        if (patchSource != null)
        {
            Console.WriteLine($"[Phase 6] Patching source: {patchSource}");
            int patches = PatchSource(patchSource, methodStringMap, orphanedStrings);
            Console.WriteLine($"[Phase 6] Applied {patches} patches");
        }

        // === Summary ===
        Console.WriteLine($"\n=== SUMMARY ===");
        Console.WriteLine($"  #US strings:    {allUSStrings.Count}");
        Console.WriteLine($"  Referenced:     {usedStrings.Count}");
        Console.WriteLine($"  Orphaned:       {orphanedStrings.Count}");
        Console.WriteLine($"  Mapped→methods: {methodStringMap.Values.Sum(x => x.Count)}");

        Console.WriteLine($"\n=== RECOVERED API URLS ===");
        var urls = orphanedStrings.Where(x => x.Value.StartsWith("http")).Select(x => x.Value).OrderBy(x => x);
        foreach (var url in urls)
            Console.WriteLine($"  {url}");

        return 0;
    }

    /// <summary>
    /// Patches assembly IL by finding string-typed locals that are read but never written.
    /// .NET Reactor devirtualization pattern: string locals used by PostAsync/GetAsync etc.
    /// are left uninitialized (default = null) when ldstr token resolution fails.
    /// Fix: inject ldstr + stloc at method start for each uninitialized string local.
    /// </summary>
    static int PatchAssemblyIL(ModuleDefMD module, Dictionary<string, List<string>> methodMap,
        List<(uint Offset, string Value)> orphanedStrings)
    {
        int totalPatches = 0;

        foreach (var type in module.GetTypes())
        {
            foreach (var method in type.Methods)
            {
                if (method.Body == null) continue;
                var key = $"{type.FullName}::{method.Name}";
                if (!methodMap.TryGetValue(key, out var strings)) continue;

                var instructions = method.Body.Instructions;
                var locals = method.Body.Variables;

                // Find string locals that are READ (ldloc) but NEVER WRITTEN with a real value
                var uninitStringLocals = new List<int>();
                
                for (int li = 0; li < locals.Count; li++)
                {
                    if (locals[li].Type.FullName != "System.String") continue;

                    bool isRead = false;
                    bool isWrittenReal = false;

                    for (int idx = 0; idx < instructions.Count; idx++)
                    {
                        var ins = instructions[idx];
                        if (GetLdlocIndex(ins) == li) isRead = true;

                        if (GetStlocIndex(ins) == li && idx > 0)
                        {
                            var prev = instructions[idx - 1];
                            if (prev.OpCode != OpCodes.Ldnull)
                                isWrittenReal = true;
                        }
                    }

                    if (isRead && !isWrittenReal)
                        uninitStringLocals.Add(li);
                }

                // Inject ldstr + stloc at the beginning of the method for each uninitialized local
                int stringIdx = 0;
                int insertPos = 0; // Insert at the very start

                for (int ui = 0; ui < uninitStringLocals.Count && stringIdx < strings.Count; ui++)
                {
                    int localIdx = uninitStringLocals[ui];
                    var local = locals[localIdx];

                    var ldstr = new Instruction(OpCodes.Ldstr, strings[stringIdx++]);
                    var stloc = new Instruction(OpCodes.Stloc, local);

                    instructions.Insert(insertPos, ldstr);
                    instructions.Insert(insertPos + 1, stloc);
                    insertPos += 2;
                    totalPatches++;
                }

                // Also handle Pattern 1: explicit ldnull; stloc (string variable)
                for (int i = insertPos; i < instructions.Count - 1 && stringIdx < strings.Count; i++)
                {
                    var ins = instructions[i];
                    if (ins.OpCode == OpCodes.Ldnull)
                    {
                        var next = instructions[i + 1];
                        int localIdx = GetStlocIndex(next);
                        if (localIdx >= 0 && localIdx < locals.Count &&
                            locals[localIdx].Type.FullName == "System.String" &&
                            !uninitStringLocals.Contains(localIdx))
                        {
                            bool isUsed = false;
                            for (int j = i + 2; j < instructions.Count; j++)
                            {
                                if (GetLdlocIndex(instructions[j]) == localIdx) { isUsed = true; break; }
                            }
                            if (isUsed)
                            {
                                ins.OpCode = OpCodes.Ldstr;
                                ins.Operand = strings[stringIdx++];
                                totalPatches++;
                            }
                        }
                    }
                }
            }
        }

        return totalPatches;
    }

    /// <summary>
    /// Patches decompiled C# source by replacing default(string) with actual values.
    /// Uses method-level context for mapping.
    /// </summary>
    static int PatchSource(string sourcePath, Dictionary<string, List<string>> methodMap,
        List<(uint Offset, string Value)> orphanedStrings)
    {
        var lines = File.ReadAllLines(sourcePath).ToList();
        int patches = 0;

        // Build a lookup: short method name → strings
        var shortNameMap = new Dictionary<string, Queue<string>>();
        foreach (var kv in methodMap)
        {
            var shortName = kv.Key.Split("::").Last();
            if (!shortNameMap.ContainsKey(shortName))
                shortNameMap[shortName] = new Queue<string>();
            foreach (var s in kv.Value)
                shortNameMap[shortName].Enqueue(s);
        }

        // Find method declarations and track current method context
        string? currentMethod = null;
        Queue<string>? currentStrings = null;
        var methodDeclPattern = new Regex(@"(?:public|private|protected|internal|static|async|override|virtual|\s)+\w+[\w<>\[\],\s]*\s+(\w+)\s*\(");

        for (int i = 0; i < lines.Count; i++)
        {
            var line = lines[i];

            // Detect method declarations
            var mMatch = methodDeclPattern.Match(line);
            if (mMatch.Success && !line.TrimStart().StartsWith("//"))
            {
                var name = mMatch.Groups[1].Value;
                if (shortNameMap.TryGetValue(name, out var q) && q.Count > 0)
                {
                    currentMethod = name;
                    currentStrings = q;
                }
                else
                {
                    currentMethod = null;
                    currentStrings = null;
                }
            }

            // Replace default(string) with next available string for this method
            if (currentStrings != null && currentStrings.Count > 0 && line.Contains("default(string)"))
            {
                var replacement = currentStrings.Dequeue();
                lines[i] = line.Replace("default(string)", $"\"{EscapeCSharpString(replacement)}\"");
                patches++;

                if (currentStrings.Count == 0)
                {
                    currentMethod = null;
                    currentStrings = null;
                }
            }
        }

        var outPath = Path.Combine(
            Path.GetDirectoryName(sourcePath) ?? ".",
            Path.GetFileNameWithoutExtension(sourcePath) + "_decrypted" + Path.GetExtension(sourcePath));
        File.WriteAllLines(outPath, lines);
        Console.WriteLine($"  Output: {outPath}");

        return patches;
    }

    static List<(uint Offset, string Value)> ExtractUSHeap(ModuleDefMD module)
    {
        var result = new List<(uint, string)>();
        if (module.USStream == null) return result;

        uint offset = 1;
        while (offset < module.USStream.StreamLength)
        {
            try
            {
                var s = module.USStream.Read(offset);
                if (s != null && s.Length > 0)
                    result.Add((offset, s));
                if (s == null || s.Length == 0) { offset++; continue; }
                uint strBytes = (uint)(s.Length * 2 + 1);
                uint lenBytes = strBytes < 0x80 ? 1u : strBytes < 0x4000 ? 2u : 4u;
                offset += lenBytes + strBytes;
            }
            catch { offset++; }
        }
        return result;
    }

    static List<MethodOffset> ParseDevirtReport(string path)
    {
        var result = new List<MethodOffset>();
        foreach (var line in File.ReadLines(path))
        {
            if (line.StartsWith("#") || line.StartsWith("method")) continue;
            var parts = line.Split('\t');
            if (parts.Length < 3) continue;

            var name = parts[0].Trim();
            var offsetStr = parts[1].Trim();
            if (offsetStr == "-" || !offsetStr.StartsWith("0x")) continue;
            if (!long.TryParse(offsetStr.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out long vmOff))
                continue;

            result.Add(new MethodOffset { FullName = name, VmOffset = vmOff });
        }
        return result;
    }

    static int GetStlocIndex(Instruction ins)
    {
        if (ins.OpCode == OpCodes.Stloc_0) return 0;
        if (ins.OpCode == OpCodes.Stloc_1) return 1;
        if (ins.OpCode == OpCodes.Stloc_2) return 2;
        if (ins.OpCode == OpCodes.Stloc_3) return 3;
        if (ins.OpCode == OpCodes.Stloc_S && ins.Operand is Local loc1) return loc1.Index;
        if (ins.OpCode == OpCodes.Stloc && ins.Operand is Local loc2) return loc2.Index;
        return -1;
    }

    static int GetLdlocIndex(Instruction ins)
    {
        if (ins.OpCode == OpCodes.Ldloc_0) return 0;
        if (ins.OpCode == OpCodes.Ldloc_1) return 1;
        if (ins.OpCode == OpCodes.Ldloc_2) return 2;
        if (ins.OpCode == OpCodes.Ldloc_3) return 3;
        if (ins.OpCode == OpCodes.Ldloc_S && ins.Operand is Local loc1) return loc1.Index;
        if (ins.OpCode == OpCodes.Ldloc && ins.Operand is Local loc2) return loc2.Index;
        return -1;
    }

    static string EscapeCSharpString(string s) =>
        s.Replace("\\", "\\\\").Replace("\"", "\\\"")
         .Replace("\r", "\\r").Replace("\n", "\\n")
         .Replace("\t", "\\t").Replace("\0", "\\0");

    static void PrintUsage()
    {
        Console.WriteLine("StringDecryptor - Extract orphaned strings from .NET Reactor devirtualized assemblies");
        Console.WriteLine();
        Console.WriteLine("Usage: dotnet StringDecryptor.dll <devirt.exe> [options]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  --image <file>         VM bytecode image (optable.tsv.image.bin)");
        Console.WriteLine("  --report <file>        Devirt report TSV");
        Console.WriteLine("  --patch-source <file>  Patch decompiled .cs source");
        Console.WriteLine("  --patch-assembly       Patch IL in assembly (writes _strings.exe)");
        Console.WriteLine("  --output <file>        Output JSON (default: <input>.strings.json)");
    }
}

struct MethodOffset
{
    public string FullName;
    public long VmOffset;
}
