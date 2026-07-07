using System.Collections.Generic;

namespace MeruDevTools.Core.Engine
{
    // Result of running the unified engine on a target: which handler ran, where the output went,
    // and a human-readable log the GUI/CLI can surface.
    public sealed class EngineResult
    {
        public EngineResult(bool success, DetectionResult detection, string handler, string outputPath,
            IReadOnlyList<string> log)
        {
            Success = success;
            Detection = detection;
            Handler = handler;
            OutputPath = outputPath;
            Log = log ?? new List<string>();
        }

        public bool Success { get; }
        public DetectionResult Detection { get; }
        public string Handler { get; }
        public string OutputPath { get; }
        public IReadOnlyList<string> Log { get; }
    }
}
