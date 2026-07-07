using System;
using System.Collections.Generic;
using MeruDevTools.Core.Abstractions;

namespace MeruDevTools.Core.Engine
{
    // ILogger that forwards every message to a callback (and accumulates a copy), so the GUI/CLI can
    // stream the staged Reactor pipeline's output into a textbox or console without rewriting stages.
    public sealed class CallbackLogger : ILogger
    {
        private readonly Action<string> _sink;

        public CallbackLogger(Action<string> sink)
        {
            _sink = sink ?? (_ => { });
            Messages = new List<string>();
        }

        public List<string> Messages { get; }

        private void Emit(string level, string message)
        {
            var line = $"[{level}] {message}";
            Messages.Add(line);
            _sink(line);
        }

        public void Info(string message) => Emit("info", message);
        public void Warn(string message) => Emit("warn", message);
        public void Error(string message) => Emit("error", message);
        public void Debug(string message) => Emit("debug", message);
        public void PrintUsage() { }
        public void PrintLogo() { }
    }
}
