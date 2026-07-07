using System.Collections.Generic;

namespace MeruDevTools.Core.Engine
{
    // Outcome of a detection pass. Several flags can be true at once (e.g. a .NET Reactor target that
    // also uses NecroBit and managed virtualization); Primary is the family the router dispatches to.
    public sealed class DetectionResult
    {
        public DetectionResult(
            ProtectorType primary,
            string displayName,
            bool hasNecroBit,
            bool hasReactorVm,
            bool hasVmProtect,
            int virtualizedMethodCount,
            int nativeMethodCount,
            IReadOnlyList<string> notes)
        {
            Primary = primary;
            DisplayName = displayName;
            HasNecroBit = hasNecroBit;
            HasReactorVm = hasReactorVm;
            HasVmProtect = hasVmProtect;
            VirtualizedMethodCount = virtualizedMethodCount;
            NativeMethodCount = nativeMethodCount;
            Notes = notes ?? new List<string>();
        }

        public ProtectorType Primary { get; }
        public string DisplayName { get; }
        public bool HasNecroBit { get; }
        public bool HasReactorVm { get; }
        public bool HasVmProtect { get; }
        public int VirtualizedMethodCount { get; }
        public int NativeMethodCount { get; }
        public IReadOnlyList<string> Notes { get; }

        public override string ToString() => DisplayName;
    }
}
