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
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using HarmonyLib;
using MeruDevTools.Core.Abstractions;

namespace MeruDevTools.Core.Helper
{
    // Dynamic unpacker for .NET Reactor's runtime-only protections (encrypted embedded
    // assemblies / resources decrypted by the native NecroBit module at load time).
    //
    // It runs the still-protected target in a child process and lets Reactor's own runtime
    // decrypt and Assembly.Load(byte[]) the embedded assemblies; a Harmony hook captures
    // those cleartext bytes and writes them to disk. This recovers payloads whose AES key is
    // derived at runtime and therefore cannot be extracted statically.
    public static class DynamicDumper
    {
        private const string HostArg = "--dyn-host";

        private static readonly HashSet<string> Seen = new HashSet<string>();
        private static string _outDir;
        private static int _count;
        private static string _probeTmp;

        public static bool IsHostInvocation(IReadOnlyList<string> args) =>
            args.Count >= 3 && args[0] == HostArg;

        // Orchestrator side: spawn this same executable in hidden host mode against the
        // ORIGINAL (still-protected) input, then report what was dumped.
        public static void Orchestrate(IContext context)
        {
            var target = context.Options.SourcePath;
            var outDir = Path.Combine(context.Options.SourceDir,
                context.Options.SourceFileName + "_DynamicDump");

            context.Logger.Info("Dynamic dump: launching target to recover encrypted assemblies/resources...");
            context.Logger.Warn("Dynamic dump EXECUTES the target file. Only use it in an isolated environment.");

            try
            {
                Directory.CreateDirectory(outDir);
                var psi = BuildHostStart(target, outDir,
                    context.Options.DynamicRunEntry, context.Options.DynamicWaitSec);
                using var proc = Process.Start(psi);
                if (proc == null)
                {
                    context.Logger.Error("Dynamic dump: failed to start host process.");
                    return;
                }

                proc.WaitForExit(Math.Max(60, context.Options.DynamicWaitSec + 60) * 1000);
                if (!proc.HasExited)
                {
                    try { proc.Kill(); }
                    catch { }
                }

                var dumped = Directory.Exists(outDir)
                    ? Directory.GetFiles(outDir, "*.dll").Concat(Directory.GetFiles(outDir, "*.exe")).ToArray()
                    : Array.Empty<string>();
                if (dumped.Length > 0)
                {
                    context.Logger.Info($"{dumped.Length} assemblies dynamically dumped to: " +
                                        Path.GetFileName(outDir));
                    foreach (var f in dumped.OrderBy(x => x))
                        context.Logger.Info("  - " + Path.GetFileName(f));
                }
                else
                {
                    context.Logger.Warn("Dynamic dump: no embedded assemblies were captured " +
                                        "(target may not use encrypted embedded assemblies).");
                }
            }
            catch (Exception ex)
            {
                context.Logger.Error($"Dynamic dump failed: {ex.Message}");
            }
        }

        // Host side: runs inside the child process. Installs the capture hook, provokes the
        // runtime to decrypt embedded assemblies, and writes everything captured to outDir.
        public static void RunHost(string target, string outDir, bool runEntry, int waitSec)
        {
            _outDir = outDir;
            Directory.CreateDirectory(_outDir);

            try
            {
                var harmony = new Harmony("netreactorslayer.dynamicdump");
                HookLoad(harmony, new[] { typeof(byte[]) });
                HookLoad(harmony, new[] { typeof(byte[]), typeof(byte[]) });
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[dyn-host] hook failed: " + ex.Message);
            }

            Assembly asm;
            try { asm = Assembly.LoadFrom(target); }
            catch (Exception ex)
            {
                Console.Error.WriteLine("[dyn-host] cannot load target: " + ex.Message);
                return;
            }

            try { RuntimeHelpers.RunModuleConstructor(asm.ManifestModule.ModuleHandle); }
            catch { }

            ProvokeResolver(asm);

            if (runEntry && asm.EntryPoint != null)
                TryRunEntry(asm, waitSec);
            else
                Thread.Sleep(Math.Max(1, waitSec) * 1000);

            Console.WriteLine($"[dyn-host] captured {_count} assemblies");
        }

        private static void HookLoad(Harmony harmony, Type[] sig)
        {
            var mi = typeof(Assembly).GetMethod("Load", BindingFlags.Public | BindingFlags.Static,
                null, sig, null);
            if (mi == null) return;
            var prefix = typeof(DynamicDumper).GetMethod(nameof(LoadPrefix),
                BindingFlags.NonPublic | BindingFlags.Static);
            harmony.Patch(mi, prefix: new HarmonyMethod(prefix));
        }

        // ReSharper disable once UnusedMember.Local - invoked by Harmony as a prefix.
        private static void LoadPrefix(byte[] rawAssembly)
        {
            if (rawAssembly == null || rawAssembly.Length < 4) return;
            if (rawAssembly[0] != 'M' || rawAssembly[1] != 'Z') return;
            DumpBytes(rawAssembly);
        }

        private static void ProvokeResolver(Assembly asm)
        {
            try
            {
                Type[] types;
                try { types = asm.GetTypes(); }
                catch (ReflectionTypeLoadException rtle) { types = rtle.Types; }

                foreach (var t in types)
                {
                    if (t == null) continue;
                    try { RuntimeHelpers.RunClassConstructor(t.TypeHandle); }
                    catch { }
                }
            }
            catch { }
        }

        private static void TryRunEntry(Assembly asm, int waitSec)
        {
            var thread = new Thread(() =>
            {
                try
                {
                    var ep = asm.EntryPoint;
                    var args = ep.GetParameters().Length == 0 ? null : new object[] { Array.Empty<string>() };
                    ep.Invoke(null, args);
                }
                catch { }
            }) { IsBackground = true };
            try { thread.SetApartmentState(ApartmentState.STA); }
            catch { }
            thread.Start();
            thread.Join(Math.Max(1, waitSec) * 1000);
        }

        private static void DumpBytes(byte[] bytes)
        {
            string hash;
            using (var md5 = MD5.Create())
                hash = BitConverter.ToString(md5.ComputeHash(bytes)).Replace("-", "");
            if (!Seen.Add(hash)) return;

            string name;
            try { name = AssemblyName.GetAssemblyName(WriteProbe(bytes)).Name; }
            catch { name = "dumped_" + hash.Substring(0, 8); }

            var path = Path.Combine(_outDir, SafeName(name) + ".dll");
            var i = 1;
            while (File.Exists(path))
                path = Path.Combine(_outDir, SafeName(name) + "_" + i++ + ".dll");

            try
            {
                File.WriteAllBytes(path, bytes);
                _count++;
                Console.WriteLine($"[dyn-host] dumped {Path.GetFileName(path)} ({bytes.Length} bytes)");
            }
            catch { }
        }

        private static string WriteProbe(byte[] b)
        {
            _probeTmp ??= Path.Combine(Path.GetTempPath(), "nrs_dynprobe.bin");
            File.WriteAllBytes(_probeTmp, b);
            return _probeTmp;
        }

        private static string SafeName(string n)
        {
            foreach (var c in Path.GetInvalidFileNameChars())
                n = n.Replace(c, '_');
            return n;
        }

        private static ProcessStartInfo BuildHostStart(string target, string outDir, bool runEntry, int waitSec)
        {
            var hostArgs =
                $"{HostArg} \"{target}\" \"{outDir}\" {(runEntry ? 1 : 0)} {Math.Max(1, waitSec)}";

            var exePath = Process.GetCurrentProcess().MainModule?.FileName;
            var entryDll = Assembly.GetEntryAssembly()?.Location;
            var psi = new ProcessStartInfo { UseShellExecute = false };

            if (!string.IsNullOrEmpty(exePath) &&
                Path.GetFileNameWithoutExtension(exePath)
                    .Equals("dotnet", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(entryDll))
            {
                psi.FileName = exePath;
                psi.Arguments = $"\"{entryDll}\" {hostArgs}";
            }
            else
            {
                psi.FileName = exePath ?? entryDll;
                psi.Arguments = hostArgs;
            }

            return psi;
        }
    }
}
