using System.Runtime.InteropServices;

namespace MeruDevTools.Host;

/// <summary>
/// Raw P/Invoke surface for the native <c>meru_host</c> cdylib (plan §8.1).
/// Prefer <see cref="MeruClient"/> for a safe, managed API; these bindings are
/// the thin, unsafe layer it is built on.
/// </summary>
internal static unsafe partial class NativeMethods
{
    // The library base name; the OS resolves meru_host.dll / libmeru_host.so.
    private const string Lib = "meru_host";

    /// <summary>Delegate matching <c>meru_event_cb</c>: <c>void(const char*, void*)</c>.</summary>
    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    internal delegate void EventCallback(nint eventJson, nint user);

    static NativeMethods()
    {
        // Fall back to the cargo output dir (or MERU_HOST_DIR) when the native
        // library was not copied next to the managed assembly — handy for tests
        // run straight after `cargo build` without the full build.ps1.
        NativeLibrary.SetDllImportResolver(typeof(NativeMethods).Assembly, (name, asm, path) =>
        {
            if (name != Lib)
            {
                return 0;
            }
            foreach (var candidate in CandidatePaths())
            {
                if (File.Exists(candidate) && NativeLibrary.TryLoad(candidate, out var h))
                {
                    return h;
                }
            }
            return 0;
        });
    }

    private static IEnumerable<string> CandidatePaths()
    {
        string file = OperatingSystem.IsWindows() ? "meru_host.dll" : "libmeru_host.so";
        var baseDir = AppContext.BaseDirectory;
        yield return Path.Combine(baseDir, file);

        var env = Environment.GetEnvironmentVariable("MERU_HOST_DIR");
        if (!string.IsNullOrEmpty(env))
        {
            yield return Path.Combine(env, file);
        }
        // Walk up to a repo root that contains target/release/<file>.
        var dir = new DirectoryInfo(baseDir);
        for (int i = 0; i < 8 && dir is not null; i++, dir = dir.Parent)
        {
            yield return Path.Combine(dir.FullName, "target", "release", file);
        }
    }

    [LibraryImport(Lib, EntryPoint = "meru_version")]
    internal static partial nint meru_version();

    [LibraryImport(Lib, EntryPoint = "meru_caps_json")]
    internal static partial nint meru_caps_json();

    [LibraryImport(Lib, EntryPoint = "meru_engines_json")]
    internal static partial nint meru_engines_json();

    [LibraryImport(Lib, EntryPoint = "meru_providers_json")]
    internal static partial nint meru_providers_json();

    [LibraryImport(Lib, EntryPoint = "meru_open_case_json", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint meru_open_case_json(string cfg);

    [LibraryImport(Lib, EntryPoint = "meru_run_pipeline_json", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint meru_run_pipeline_json(string req);

    [LibraryImport(Lib, EntryPoint = "meru_selftest_target_json", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint meru_selftest_target_json(string target);

    [LibraryImport(Lib, EntryPoint = "meru_subscribe")]
    internal static partial int meru_subscribe(nint cb, nint user);

    [LibraryImport(Lib, EntryPoint = "meru_unsubscribe")]
    internal static partial void meru_unsubscribe(int subId);

    [LibraryImport(Lib, EntryPoint = "meru_smm_ping_json")]
    internal static partial nint meru_smm_ping_json();

    [LibraryImport(Lib, EntryPoint = "meru_smm_read_physical_json", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint meru_smm_read_physical_json(string req);

    [LibraryImport(Lib, EntryPoint = "meru_smm_read_msr_json", StringMarshalling = StringMarshalling.Utf8)]
    internal static partial nint meru_smm_read_msr_json(string req);

    [LibraryImport(Lib, EntryPoint = "meru_free")]
    internal static partial void meru_free(nint ptr);

    /// <summary>Marshal a native UTF-8 char* to a managed string then free it via meru_free.</summary>
    internal static string TakeString(nint ptr)
    {
        if (ptr == 0)
        {
            return "";
        }
        try
        {
            return Marshal.PtrToStringUTF8(ptr) ?? "";
        }
        finally
        {
            meru_free(ptr);
        }
    }

    /// <summary>Marshal a static native char* (e.g. version) without freeing.</summary>
    internal static string BorrowString(nint ptr) =>
        ptr == 0 ? "" : Marshal.PtrToStringUTF8(ptr) ?? "";
}
