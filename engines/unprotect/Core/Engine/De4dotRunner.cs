using System;
using System.Collections.Generic;
using System.IO;
using de4dot.code;
using de4dot.code.AssemblyClient;
using de4dot.code.deobfuscators;
using de4dot.code.renamer;
using dnlib.DotNet;

namespace MeruDevTools.Core.Engine
{
    // Drives the vendored de4dotEx engine over a single file, in-process (no AssemblyServer .exe and
    // no AppDomain/Remoting, so it runs identically on net48 and net10). This is the universal path
    // for every obfuscator de4dot supports; it performs its own precise detection via Load().
    public static class De4dotRunner
    {
        public static string Deobfuscate(string inputPath, string outputPath, RenamerFlags renamerFlags,
            ICollection<string> log)
        {
            var deobfuscatorContext = new DeobfuscatorContext();
            var moduleContext = new ModuleContext(TheAssemblyResolver.Instance);
            var assemblyClientFactory = new SameAppDomainAssemblyClientFactory();

            var fileOptions = new ObfuscatedFile.Options
            {
                Filename = inputPath,
                NewFilename = outputPath,
                ControlFlowDeobfuscation = true,
                StringDecrypterType = DecrypterType.Default,
                RenamerFlags = renamerFlags,
            };

            using var file = new ObfuscatedFile(fileOptions, moduleContext, assemblyClientFactory)
            {
                DeobfuscatorContext = deobfuscatorContext,
            };

            file.Load(CreateDeobfuscators());
            log?.Add($"Detected obfuscator: {file.Deobfuscator.TypeLong}");

            file.DeobfuscateBegin();
            file.Deobfuscate();
            file.DeobfuscateEnd();

            new Renamer(deobfuscatorContext, new IObfuscatedFile[] { file }, renamerFlags).Rename();

            file.Save();
            log?.Add($"Saved deobfuscated assembly to {outputPath}");
            return outputPath;
        }

        // Runs only de4dotEx's detection (no deobfuscation) and returns the short type id of the
        // matched obfuscator (e.g. "ef" for Eazfuscator.NET), or null if nothing specific matched.
        public static string DetectType(string inputPath)
        {
            var moduleContext = new ModuleContext(TheAssemblyResolver.Instance);
            var fileOptions = new ObfuscatedFile.Options { Filename = inputPath };
            using var file = new ObfuscatedFile(fileOptions, moduleContext,
                new SameAppDomainAssemblyClientFactory())
            {
                DeobfuscatorContext = new DeobfuscatorContext(),
            };
            file.Load(CreateDeobfuscators());
            return file.Deobfuscator?.Type;
        }

        public static string DefaultOutputPath(string inputPath)
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(inputPath)) ?? ".";
            var name = Path.GetFileNameWithoutExtension(inputPath);
            var ext = Path.GetExtension(inputPath);
            return Path.Combine(dir, $"{name}-cleaned{ext}");
        }

        // Full de4dotEx deobfuscator roster (mirrors de4dot.cui Program.CreateDeobfuscatorInfos).
        // Unknown must be present so detection always resolves to a (fallback) deobfuscator.
        private static IList<IDeobfuscator> CreateDeobfuscators()
        {
            var infos = new List<IDeobfuscatorInfo>
            {
                new de4dot.code.deobfuscators.Unknown.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Agile_NET.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Babel_NET.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.CodeFort.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.CodeVeil.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.CodeWall.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Confuser.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.ConfuserEx.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.CryptoObfuscator.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.DeepSea.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Dotfuscator.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.dotNET_Reactor.v3.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.dotNET_Reactor.v4.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Eazfuscator_NET.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Goliath_NET.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.ILProtector.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.MaxtoCode.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.MPRESS.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Obfuscar.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Phoenix_Protector.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.RATMalware.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Rummage.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Skater_NET.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.SmartAssembly.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Spices_Net.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.VirtualGuard.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.Xenocode.DeobfuscatorInfo(),
                new de4dot.code.deobfuscators.DoubleZero.DeobfuscatorInfo(),
            };

            var deobfuscators = new List<IDeobfuscator>(infos.Count);
            foreach (var info in infos)
                deobfuscators.Add(info.CreateDeobfuscator());
            return deobfuscators;
        }
    }
}
