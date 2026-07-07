namespace MeruDevTools.Core.Engine
{
    // Coarse protector family used to route a target to the right handler. The precise obfuscator
    // name (when handled by the vendored de4dotEx engine) is reported separately in DetectionResult.
    public enum ProtectorType
    {
        Unknown,
        DotNetReactor,   // .NET Reactor (handled by our staged Reactor/NecroBit pipeline)
        NecroBit,        // .NET Reactor NecroBit (native per-method IL encryption)
        ReactorVm,       // .NET Reactor managed virtualization (our static devirtualizer)
        VMProtectNet,    // VMProtect for .NET (vendored de4vmp static devirtualizer)
        Eazfuscator,
        ConfuserEx,
        Confuser,
        BabelNet,
        CryptoObfuscator,
        SmartAssembly,
        Dotfuscator,
        AgileNet,
        ILProtector,
        MaxtoCode,
        DeepSea,
        GoliathNet,
        CodeWall,
        Other            // any other obfuscator the de4dotEx engine supports
    }
}
