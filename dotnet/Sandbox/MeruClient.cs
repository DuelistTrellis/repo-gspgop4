using System.Runtime.InteropServices;
using System.Text.Json;

namespace MeruDevTools.Host;

/// <summary>
/// Safe, managed facade over the native <c>meru_host</c> C-ABI (plan §8.1, R5).
/// This is the one type the GUI / CLI use to drive the platform.
/// </summary>
public static class MeruClient
{
    /// <summary>Host/ABI version reported by the native library.</summary>
    public static string Version() => NativeMethods.BorrowString(NativeMethods.meru_version());

    /// <summary>Host hardware/OS capabilities (VT-x/EPT/IPT/…).</summary>
    public static HostCaps Caps() => Parse<HostCaps>(NativeMethods.meru_caps_json());

    /// <summary>Registered engines and their capabilities.</summary>
    public static List<EngineInfo> Engines() => Parse<List<EngineInfo>>(NativeMethods.meru_engines_json());

    /// <summary>Sandbox providers and their availability (for auto-select / GUI).</summary>
    public static List<ProviderInfo> Providers() => Parse<List<ProviderInfo>>(NativeMethods.meru_providers_json());

    /// <summary>Open a new case for a target.</summary>
    public static Case OpenCase(CaseConfig config)
    {
        var json = MeruJson.Serialize(config);
        return Parse<Case>(NativeMethods.meru_open_case_json(json));
    }

    /// <summary>Run a pipeline against an opened case.</summary>
    public static RunResult RunPipeline(RunRequest request)
    {
        var json = MeruJson.Serialize(request);
        return Parse<RunResult>(NativeMethods.meru_run_pipeline_json(json));
    }

    /// <summary>
    /// Run every registered module against <paramref name="targetPath"/> and
    /// return a per-module PASS/SKIP/FAIL report. Backs the GUI "Test" button;
    /// never launches the sample (execution/sandbox engines are reported SKIP).
    /// </summary>
    public static TargetSelftest SelftestTarget(string targetPath)
    {
        ArgumentException.ThrowIfNullOrEmpty(targetPath);
        return Parse<TargetSelftest>(NativeMethods.meru_selftest_target_json(targetPath));
    }

    /// <summary>
    /// Subscribe to live platform events. Dispose the returned handle to cancel.
    /// The handler is invoked on the native publishing thread.
    /// </summary>
    public static IDisposable Subscribe(Action<Event> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        return new Subscription(handler);
    }

    // Marshal a native JSON char* and surface an embedded {"error": ...} as an exception.
    private static T Parse<T>(nint ptr)
    {
        var json = NativeMethods.TakeString(ptr);
        if (string.IsNullOrEmpty(json))
        {
            throw new MeruException("native host returned an empty response");
        }
        ThrowIfErrorPayload(json);
        return MeruJson.Deserialize<T>(json);
    }

    private static void ThrowIfErrorPayload(string json)
    {
        try
        {
            using var doc = JsonDocument.Parse(json);
            if (doc.RootElement.ValueKind == JsonValueKind.Object
                && doc.RootElement.TryGetProperty("error", out var err)
                && err.ValueKind == JsonValueKind.String
                // RunResult also carries an optional "error"; only treat a bare
                // {"error": "..."} object (no case_id) as a hard host failure.
                && !doc.RootElement.TryGetProperty("case_id", out _))
            {
                throw new MeruException($"meru_host error: {err.GetString()}");
            }
        }
        catch (JsonException)
        {
            // not JSON we can inspect; let the typed deserializer report it
        }
    }

    private sealed class Subscription : IDisposable
    {
        private readonly NativeMethods.EventCallback _callback;
        private readonly GCHandle _handle;
        private readonly int _id;
        private bool _disposed;

        public Subscription(Action<Event> handler)
        {
            _callback = (eventJson, _) =>
            {
                try
                {
                    var json = Marshal.PtrToStringUTF8(eventJson);
                    if (!string.IsNullOrEmpty(json))
                    {
                        handler(MeruJson.Deserialize<Event>(json));
                    }
                }
                catch
                {
                    // never let a managed exception unwind into native code
                }
            };
            _handle = GCHandle.Alloc(_callback);
            _id = NativeMethods.meru_subscribe(Marshal.GetFunctionPointerForDelegate(_callback), 0);
        }

        public void Dispose()
        {
            if (_disposed)
            {
                return;
            }
            _disposed = true;
            if (_id > 0)
            {
                NativeMethods.meru_unsubscribe(_id);
            }
            if (_handle.IsAllocated)
            {
                _handle.Free();
            }
        }
    }
}
