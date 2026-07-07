using System;
using System.Collections.Generic;
using System.Linq;
using dnlib.DotNet;
using MeruDevTools.Core.Helper;

namespace MeruDevTools.Core.Engine
{
    // Lightweight, dnlib-only routing detector. It identifies the families that have a dedicated
    // handler in this tool (NecroBit / .NET Reactor VM / VMProtect.NET) so the router can dispatch
    // correctly. Any target that is not one of our specialties is handed to the de4dotEx engine,
    // which performs its own precise per-obfuscator detection over the ~27 supported protectors.
    public static class ProtectorDetector
    {
        public static DetectionResult Detect(string path)
        {
            DetectionResult baseResult;
            try
            {
                using var module = ModuleDefMD.Load(path);
                baseResult = Detect(module);
            }
            catch (Exception ex)
            {
                // Not a managed assembly (e.g. a natively packed PE). DIE can still classify it.
                baseResult = new DetectionResult(ProtectorType.Unknown,
                    "Unknown / non-.NET (dnlib could not load)", false, false, false, 0, 0,
                    new List<string> { "dnlib: " + ex.Message });
            }

            DieResult die = null;
            try { die = DieDetector.Scan(path); } catch { /* DIE is best-effort enrichment */ }
            return MergeWithDie(baseResult, die);
        }

        // Folds the native DIE engine's verdicts into our routing result: always surfaces DIE's findings
        // as notes, and lets DIE upgrade an Unknown verdict (or flag native VMProtect the managed detector
        // cannot see) so the router still picks a sensible handler.
        private static DetectionResult MergeWithDie(DetectionResult b, DieResult die)
        {
            if (die == null)
                return b;

            var notes = new List<string>(b.Notes);
            if (!die.Ok)
            {
                if (!string.IsNullOrEmpty(die.Error))
                    notes.Add("DIE unavailable: " + die.Error);
                return new DetectionResult(b.Primary, b.DisplayName, b.HasNecroBit, b.HasReactorVm,
                    b.HasVmProtect, b.VirtualizedMethodCount, b.NativeMethodCount, notes);
            }

            foreach (var d in die.Detections)
                notes.Add("DIE: " + d);
            if (die.Detections.Count == 0)
                notes.Add("DIE: no signature matched.");

            bool DieHas(string kw) => die.Detections.Any(d =>
                (d.Name != null && d.Name.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0) ||
                (d.Text != null && d.Text.IndexOf(kw, StringComparison.OrdinalIgnoreCase) >= 0));

            var primary = b.Primary;
            var name = b.DisplayName;
            var hasVmp = b.HasVmProtect;

            if (DieHas("VMProtect"))
            {
                hasVmp = true;
                if (primary == ProtectorType.Unknown)
                {
                    primary = ProtectorType.VMProtectNet;
                    name = "VMProtect (DIE signature)";
                }
            }

            if (primary == ProtectorType.Unknown)
            {
                if (DieHas(".NET Reactor")) { primary = ProtectorType.DotNetReactor; name = ".NET Reactor (DIE signature)"; }
                else if (DieHas("Eazfuscator")) { primary = ProtectorType.Eazfuscator; name = "Eazfuscator.NET (DIE signature)"; }
                else if (DieHas("ConfuserEx")) { primary = ProtectorType.ConfuserEx; name = "ConfuserEx (DIE signature)"; }
                else if (DieHas("Confuser")) { primary = ProtectorType.Confuser; name = "Confuser (DIE signature)"; }
                else if (DieHas("Babel")) { primary = ProtectorType.BabelNet; name = "Babel.NET (DIE signature)"; }
                else if (DieHas("SmartAssembly")) { primary = ProtectorType.SmartAssembly; name = "SmartAssembly (DIE signature)"; }
                else if (DieHas("Dotfuscator")) { primary = ProtectorType.Dotfuscator; name = "Dotfuscator (DIE signature)"; }
                else if (DieHas("Agile")) { primary = ProtectorType.AgileNet; name = "Agile.NET (DIE signature)"; }
                else if (DieHas("ILProtector")) { primary = ProtectorType.ILProtector; name = "ILProtector (DIE signature)"; }
            }

            return new DetectionResult(primary, name, b.HasNecroBit, b.HasReactorVm, hasVmp,
                b.VirtualizedMethodCount, b.NativeMethodCount, notes);
        }

        public static DetectionResult Detect(ModuleDefMD module)
        {
            var notes = new List<string>();

            var vmDispatcher = CodeVirtualizationUtils.FindVmDispatcher(module);
            var virtualized = vmDispatcher != null
                ? CodeVirtualizationUtils.CountVirtualizedMethods(module, vmDispatcher)
                : 0;
            var hasReactorVm = vmDispatcher != null;

            var nativeMethods = CountNativeMethods(module);
            // Native-coded method bodies inside an otherwise managed assembly are the hallmark of
            // .NET Reactor NecroBit (the IL is encrypted and emitted as native stubs decrypted at JIT).
            // This is a strong standalone signal and does not need the looser Reactor resource marker.
            var hasNecroBit = nativeMethods > 0;

            var hasVmProtect = HasVmpSection(module);

            ProtectorType primary;
            string name;
            if (hasVmProtect || hasReactorVm)
            {
                // Both the embedded .NET virtual machine (VM dispatcher) and the native .vmp* section
                // are VMProtect virtualization, which our static devirtualizer (Vmanalyzer) targets.
                primary = ProtectorType.VMProtectNet;
                name = "VMProtect (.NET virtualization)";
                if (hasVmProtect)
                    notes.Add("PE contains a VMProtect section (.vmp*).");
                if (hasReactorVm)
                    notes.Add($"VMProtect VM dispatcher found ({virtualized} virtualized method(s)).");
            }
            else if (hasNecroBit)
            {
                primary = ProtectorType.NecroBit;
                name = ".NET Reactor (NecroBit)";
                notes.Add($"{nativeMethods} native-coded method(s) consistent with NecroBit.");
            }
            else if (LooksLikeReactor(module))
            {
                primary = ProtectorType.DotNetReactor;
                name = ".NET Reactor";
            }
            else
            {
                primary = ProtectorType.Unknown;
                name = "Unknown / handled by de4dotEx engine";
            }

            return new DetectionResult(primary, name, hasNecroBit, hasReactorVm, hasVmProtect,
                virtualized, nativeMethods, notes);
        }

        private static int CountNativeMethods(ModuleDef module)
        {
            var count = 0;
            foreach (var type in module.GetTypes())
            foreach (var method in type.Methods)
            {
                if (method.IsNative && method.RVA != 0)
                    count++;
            }

            return count;
        }

        // Coarse .NET Reactor marker: Reactor places a module/assembly-level stub or uses the
        // <PrivateImplementationDetails> + an embedded encrypted resource. We keep this intentionally
        // permissive; the staged Reactor pipeline self-verifies before touching anything.
        private static bool LooksLikeReactor(ModuleDef module)
        {
            foreach (var res in module.Resources)
            {
                var n = res.Name?.String;
                if (string.IsNullOrEmpty(n))
                    continue;
                // Reactor encrypted resources are typically named with a GUID-like / random token.
                if (n.Length >= 16 && IsHexLike(n))
                    return true;
            }

            return false;
        }

        private static bool IsHexLike(string s)
        {
            var hex = 0;
            foreach (var c in s)
            {
                if (Uri.IsHexDigit(c))
                    hex++;
            }

            return hex >= s.Length - 2;
        }

        private static bool HasVmpSection(ModuleDefMD module)
        {
            try
            {
                var peImage = module.Metadata?.PEImage;
                if (peImage == null)
                    return false;
                foreach (var section in peImage.ImageSectionHeaders)
                {
                    var name = section.DisplayName;
                    if (!string.IsNullOrEmpty(name) &&
                        name.IndexOf("vmp", StringComparison.OrdinalIgnoreCase) >= 0)
                        return true;
                }
            }
            catch
            {
                // best-effort fingerprint only
            }

            return false;
        }
    }
}
