using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using MeruDevTools.Core.Abstractions;
using MeruDevTools.Core.Helper;
using MeruDevTools.Core.Stages;

namespace MeruDevTools.Core.Engine
{
    // Runs the staged .NET Reactor / NecroBit pipeline (our specialty: NecroBit native-method
    // decryption, string/resource/assembly decryption, control-flow, renaming) over a single target.
    // Mirrors Program's threaded stage execution so deep-recursing stages keep their large stack.
    public static class ReactorRunner
    {
        public static string Deobfuscate(string inputPath, ILogger logger, ICollection<string> log)
        {
            var options = new Options(new[] { inputPath });
            var context = new Context(options, logger);

            if (!context.Load())
                throw new InvalidOperationException($"Failed to load '{inputPath}'.");

            const int maxStackSize = 1024 * 1024 * 64;
            foreach (var stage in options.Stages)
            {
                var thread = new Thread(() =>
                {
                    try { stage.Run(context); }
                    catch (Exception ex) { logger.Error($"{stage.GetType().Name}: {ex.Message}"); }
                }, maxStackSize);
                thread.Start();
                thread.Join();
            }

            if (options.Stages.Any(x => x.GetType().Name == nameof(MethodInliner)) &&
                MethodInliner.InlinedMethods > 0)
                logger.Info(MethodInliner.InlinedMethods + " Methods inlined.");

            var vmDispatcher = CodeVirtualizationUtils.FindVmDispatcher(context.Module);
            if (vmDispatcher != null)
            {
                var virtualized = CodeVirtualizationUtils.CountVirtualizedMethods(context.Module, vmDispatcher);
                log?.Add($"Reactor managed virtualization detected ({virtualized} method(s)); " +
                         "run the VM module for static devirtualization.");
            }

            context.Save();
            log?.Add($"Saved to {options.DestPath}");
            return options.DestPath;
        }
    }
}
