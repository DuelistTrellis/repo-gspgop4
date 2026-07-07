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

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using MeruDevTools.Core.Abstractions;
using MeruDevTools.Core.Helper;
using MeruDevTools.Core.Stages;

namespace MeruDevTools.Core
{
    public class Program
    {
        public static void Main(string[] args)
        {
            if (DynamicDumper.IsHostInvocation(args))
            {
                var runEntry = args.Length >= 4 && args[3] == "1";
                var waitSec = args.Length >= 5 && int.TryParse(args[4], out var w) ? w : 12;
                DynamicDumper.RunHost(args[1], args[2], runEntry, waitSec);
                return;
            }

            if (!CheckArguments(args))
                return;

            if (args.Any(a => a == "--auto"))
            {
                RunAuto(args);
                return;
            }

            Console.Title = "meru-dev_tools";
            Console.OutputEncoding = Encoding.UTF8;
            Console.BackgroundColor = ConsoleColor.Black;
            Console.ForegroundColor = ConsoleColor.White;

            IOptions options = new Options(args);
            IContext context = new Context(options, new Logger());

            try
            {
                Console.Clear();
                context.Logger.PrintLogo();
            }
            catch { }

            if (context.Load())
            {
                DeobfuscateBegin(context);
                DeobfuscateEnd(context);
                if (context.Options.DynamicDump)
                    DynamicDumper.Orchestrate(context);
            }

            if (context.Options.NoPause)
                return;

            Console.WriteLine("\r\n  Press any key to exit . . .");
            Console.ReadKey();
        }

        // Universal mode: auto-detect the protector and route the target to the right handler
        // (Reactor/NecroBit pipeline, VMProtect devirtualizers, or the de4dotEx engine).
        private static void RunAuto(string[] args)
        {
            Console.OutputEncoding = Encoding.UTF8;
            var path = args.FirstOrDefault(File.Exists);
            if (path == null)
            {
                Console.Error.WriteLine("[ERROR] No input file specified.");
                return;
            }

            var logger = new Logger();
            try
            {
                Console.WriteLine($"[INFO] Detecting protector for {Path.GetFileName(path)} ...");
                var result = Engine.UniversalEngine.Process(path, logger);
                foreach (var line in result.Log)
                    Console.WriteLine("  " + line);
                Console.WriteLine(result.Success
                    ? $"[INFO] Done via {result.Handler}. Output: {result.OutputPath ?? "(see log)"}"
                    : $"[ERROR] Failed via {result.Handler}. See log above.");
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"[ERROR] {ex.Message}");
            }

            if (!args.Any(a => a.Equals("--no-pause", StringComparison.OrdinalIgnoreCase)))
            {
                Console.WriteLine("\r\n  Press any key to exit . . .");
                try { Console.ReadKey(); } catch { }
            }
        }

        private static bool CheckArguments(IReadOnlyList<string> args)
        {
            if (args.Count != 3 || args[0] != "--del-temp" ||
                !int.TryParse(args[1], out var id) || !File.Exists(args[2]))
                return true;

            try
            {
                if (Process.GetProcessById(id) is { } process)
                {
                    process.WaitForExit();
                    while (File.Exists(args[2]))
                    {
                        try { File.Delete(args[2]); }
                        catch { }

                        Thread.Sleep(1000);
                    }

                    Process.GetCurrentProcess().Kill();
                    return false;
                }
            }
            catch { }

            return true;
        }

        private static void DeobfuscateBegin(IContext context)
        {
            const int maxStackSize = 1024 * 1024 * 64;
            foreach (var thread in context.Options.Stages.Select(deobfuscatorStage => new Thread(() =>
                     {
                         try { deobfuscatorStage.Run(context); }
                         catch (Exception ex)
                         {
                             context.Logger.Error($"{deobfuscatorStage.GetType().Name}: {ex.Message}");
                         }
                     }, maxStackSize)))
            {
                thread.Start();
                thread.Join();
            }
        }

        private static void DeobfuscateEnd(IContext context)
        {
            if (context.Options.Stages.Any(x => x.GetType().Name.Equals(nameof(MethodInliner))))
                if (MethodInliner.InlinedMethods > 0)
                    context.Logger.Info(MethodInliner.InlinedMethods + " Methods inlined.");
                else
                    context.Logger.Warn("Couldn't find any outline method.");

            var vmDispatcher = CodeVirtualizationUtils.FindVmDispatcher(context.Module);
            if (vmDispatcher != null)
            {
                var virtualized = CodeVirtualizationUtils.CountVirtualizedMethods(context.Module, vmDispatcher);
                context.Logger.Warn(
                    $"WARNING: .NET Reactor code virtualization detected ({virtualized} virtualized method(s) dispatched through " +
                    $"{vmDispatcher.DeclaringType.Name}::{vmDispatcher.Name}). Their bodies run as a custom bytecode inside the " +
                    "interpreter and cannot be statically devirtualized; deobfuscation of those methods will be incomplete.");
            }
            else if (CodeVirtualizationUtils.Detect(context))
            {
                context.Logger.Warn(
                    "WARNING: CODE VIRTUALIZATION HAS BEEN DETECTED, INCOMPLETE DEOBFUSCATION OF THE ASSEMBLY MAY RESULT.");
            }

            context.Save();
        }
    }
}