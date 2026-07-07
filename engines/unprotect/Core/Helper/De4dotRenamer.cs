using System.Collections.Generic;
using de4dot.code;
using de4dot.code.deobfuscators;
using de4dot.code.renamer;
using dnlib.DotNet;

namespace MeruDevTools.Core.Helper
{
    // Adapts an already-loaded ModuleDefMD to de4dot's IObfuscatedFile so the vendored de4dotEx
    // renamer can run over the in-memory module. de4dot's own ObfuscatedFile loads/saves files
    // itself, which the staged pipeline already handles separately, so only the members the
    // renamer actually touches are implemented; the load/save/deobfuscate hooks are no-ops.
    internal sealed class InMemoryObfuscatedFile : IObfuscatedFile
    {
        private readonly IDeobfuscator _deob;

        public InMemoryObfuscatedFile(ModuleDefMD module, IDeobfuscator deob, IDeobfuscatorContext context)
        {
            ModuleDefMD = module;
            _deob = deob;
            DeobfuscatorContext = context;
        }

        public ModuleDefMD ModuleDefMD { get; }
        public IDeobfuscator Deobfuscator => _deob;
        public IDeobfuscatorContext DeobfuscatorContext { get; set; }
        public string Filename => ModuleDefMD.Location;
        public string NewFilename => Filename;
        public INameChecker NameChecker => _deob;
        public bool RenameResourcesInCode => _deob.TheOptions.RenameResourcesInCode;
        public bool RemoveNamespaceWithOneType => (_deob.RenamingOptions & RenamingOptions.RemoveNamespaceIfOneType) != 0;
        public bool RenameResourceKeys => (_deob.RenamingOptions & RenamingOptions.RenameResourceKeys) != 0;

        public void DeobfuscateBegin() { }
        public void Deobfuscate() { }
        public void DeobfuscateEnd() { }
        public void DeobfuscateCleanUp() { }
        public void Load(IList<IDeobfuscator> deobfuscators) { }
        public void Save() { }
        public void Dispose() { }
    }

    internal static class De4dotRenamer
    {
        public static void Rename(ModuleDefMD module, RenamerFlags flags)
        {
            var context = new DeobfuscatorContext();
            var deob = new de4dot.code.deobfuscators.Unknown.DeobfuscatorInfo().CreateDeobfuscator();
            deob.Initialize(module);
            var file = new InMemoryObfuscatedFile(module, deob, context);
            new Renamer(context, new IObfuscatedFile[] { file }, flags).Rename();
        }
    }
}
