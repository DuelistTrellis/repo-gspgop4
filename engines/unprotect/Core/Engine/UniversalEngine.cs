using System;
using System.Collections.Generic;
using MeruDevTools.Core.Abstractions;
using de4dot.code.renamer;

namespace MeruDevTools.Core.Engine
{
    // Single entrypoint for the GUI and CLI: detect the protector, then route the target to the right
    // handler — our staged Reactor/NecroBit pipeline, the VM devirtualizers, or the universal de4dotEx
    // engine. This is the "unified core" that ties every vendored engine together.
    public static class UniversalEngine
    {
        private const RenamerFlags DefaultRenamerFlags =
            RenamerFlags.RenameNamespaces | RenamerFlags.RenameTypes | RenamerFlags.RenameProperties |
            RenamerFlags.RenameEvents | RenamerFlags.RenameFields | RenamerFlags.RenameMethods |
            RenamerFlags.RenameMethodArgs | RenamerFlags.RenameGenericParams |
            RenamerFlags.RestoreProperties | RenamerFlags.RestorePropertiesFromNames |
            RenamerFlags.RestoreEvents | RenamerFlags.RestoreEventsFromNames;

        public static DetectionResult Detect(string inputPath) => ProtectorDetector.Detect(inputPath);

        // Auto: detect then dispatch to the best handler.
        public static EngineResult Process(string inputPath, ILogger logger = null)
        {
            var detection = ProtectorDetector.Detect(inputPath);
            var log = new List<string> { $"Detected: {detection.DisplayName}" };
            foreach (var note in detection.Notes)
                log.Add("  - " + note);

            switch (detection.Primary)
            {
                case ProtectorType.VMProtectNet:
                case ProtectorType.ReactorVm:
                    return RunVmProtect(inputPath, detection, log);
                case ProtectorType.NecroBit:
                case ProtectorType.DotNetReactor:
                    return RunReactor(inputPath, detection, logger, log);
                default:
                    return RunDefault(inputPath, detection, logger, log);
            }
        }

        // Default route for targets our lightweight detector did not pin down. We let de4dotEx run its
        // robust per-obfuscator detection once: .NET Reactor (dr3/dr4) goes to our staged Reactor/NecroBit
        // pipeline (de4dotEx cannot decrypt NecroBit), everything else stays on the de4dotEx engine.
        private static EngineResult RunDefault(string inputPath, DetectionResult detection, ILogger logger,
            List<string> log)
        {
            string deType = null;
            try { deType = De4dotRunner.DetectType(inputPath); }
            catch (Exception ex) { log.Add("detection note: " + ex.Message); }

            if (deType == de4dot.code.deobfuscators.dotNET_Reactor.v4.DeobfuscatorInfo.THE_TYPE ||
                deType == de4dot.code.deobfuscators.dotNET_Reactor.v3.DeobfuscatorInfo.THE_TYPE)
            {
                log.Add(".NET Reactor identified by de4dotEx: routing to the Reactor/NecroBit pipeline.");
                return RunReactor(inputPath, detection, logger, log);
            }

            return RunDe4dot(inputPath, detection, log, deType);
        }

        public static EngineResult RunReactor(string inputPath, ILogger logger = null)
            => RunReactor(inputPath, ProtectorDetector.Detect(inputPath), logger, new List<string>());

        public static EngineResult RunDe4dot(string inputPath)
            => RunDe4dot(inputPath, ProtectorDetector.Detect(inputPath), new List<string>(), null);

        private static EngineResult RunReactor(string inputPath, DetectionResult detection, ILogger logger,
            List<string> log)
        {
            logger ??= new CallbackLogger(log.Add);
            try
            {
                var output = ReactorRunner.Deobfuscate(inputPath, logger, log);
                return new EngineResult(true, detection, "Reactor/NecroBit pipeline", output, log);
            }
            catch (Exception ex)
            {
                log.Add("error: " + ex.Message);
                return new EngineResult(false, detection, "Reactor/NecroBit pipeline", null, log);
            }
        }

        private static EngineResult RunDe4dot(string inputPath, DetectionResult detection, List<string> log,
            string preDetectedType)
        {
            try
            {
                // Eazfuscator.NET can virtualize methods; de4dotEx cleans strings/resources/control-flow
                // but does not devirtualize. When de4dotEx identifies Eazfuscator, devirtualize first with
                // the vendored EazyDevirt, then run the de4dotEx pass over its output.
                var source = inputPath;
                var handler = "de4dotEx engine";
                var deType = preDetectedType ?? De4dotRunner.DetectType(inputPath);
                if (string.Equals(deType,
                        de4dot.code.deobfuscators.Eazfuscator_NET.DeobfuscatorInfo.THE_TYPE,
                        StringComparison.OrdinalIgnoreCase))
                {
                    log.Add("Eazfuscator.NET detected: running EazyDevirt (VM devirtualization)...");
                    if (VmRunner.DevirtualizeEazfuscator(inputPath, log))
                    {
                        var devirt = FindEazDevirtOutput(inputPath);
                        if (devirt != null)
                        {
                            source = devirt;
                            handler = "EazyDevirt + de4dotEx engine";
                            log.Add($"EazyDevirt output: {devirt}");
                        }
                    }
                    else
                    {
                        log.Add("EazyDevirt did not produce output; continuing with de4dotEx only.");
                    }
                }

                var output = De4dotRunner.DefaultOutputPath(source);
                De4dotRunner.Deobfuscate(source, output, DefaultRenamerFlags, log);
                return new EngineResult(true, detection, handler, output, log);
            }
            catch (Exception ex)
            {
                log.Add("error: " + ex.Message);
                return new EngineResult(false, detection, "de4dotEx engine", null, log);
            }
        }

        private static string FindEazDevirtOutput(string inputPath)
        {
            var dir = System.IO.Path.Combine(
                System.IO.Path.GetDirectoryName(System.IO.Path.GetFullPath(inputPath)) ?? ".",
                "eazydevirt-output");
            if (!System.IO.Directory.Exists(dir))
                return null;
            var name = System.IO.Path.GetFileName(inputPath);
            var match = System.IO.Path.Combine(dir, name);
            if (System.IO.File.Exists(match))
                return match;
            var exes = System.IO.Directory.GetFiles(dir, "*.exe");
            if (exes.Length > 0)
                return exes[0];
            var dlls = System.IO.Directory.GetFiles(dir, "*.dll");
            return dlls.Length > 0 ? dlls[0] : null;
        }

        private static EngineResult RunVmProtect(string inputPath, DetectionResult detection, List<string> log)
        {
            // Our Vmanalyzer is the primary VMProtect (.NET) static devirtualizer; de4vmp is the
            // alternative engine and is tried only if ours cannot handle the target.
            log.Add("VMProtect detected: running our devirtualizer (Vmanalyzer)...");
            if (VmRunner.DevirtualizeReactorVm(inputPath, log))
                return new EngineResult(true, detection, "Vmanalyzer (VMProtect .NET)", null, log);

            log.Add("Falling back to VMProtectDevirtualizer (de4vmp)...");
            if (VmRunner.DevirtualizeVmProtect(inputPath, log))
                return new EngineResult(true, detection, "VMProtectDevirtualizer (de4vmp)", null, log);

            // Last resort for a managed VM dispatcher that is not VMProtect (e.g. Eziriz .NET Reactor's
            // own virtualization): VMAttack's research devirtualizer with autodetection.
            if (detection.HasReactorVm)
            {
                log.Add("Falling back to ManagedVmDevirtualizer (managed VM, autodetect)...");
                var vmAttackOk = VmRunner.DevirtualizeWithVmAttack(inputPath, "Autodetect", log);
                return new EngineResult(vmAttackOk, detection, "ManagedVmDevirtualizer (managed VM)", null, log);
            }

            return new EngineResult(false, detection, "VMProtectDevirtualizer (de4vmp)", null, log);
        }
    }
}
