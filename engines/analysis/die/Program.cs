using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace DieScan
{
    // Thin x64 host around the native Detect It Easy engine (die.dll from horsicq/die_library).
    // Scans a file with the bundled signature database and writes the JSON verdict to stdout, so the
    // (x86) GUI and net10 CLI can consume real DIE detection without depending on die.dll's bitness.
    //
    //   usage: DieScan <file> [dbDir] [--json|--text|--csv|--tsv]
    //   default dbDir = <exe dir>\db ; default format = json
    internal static class Program
    {
        private const uint DIE_DEEPSCAN = 0x00000001;
        private const uint DIE_RESULTASXML = 0x00010000;
        private const uint DIE_RESULTASJSON = 0x00020000;
        private const uint DIE_RESULTASTSV = 0x00040000;
        private const uint DIE_RESULTASCSV = 0x00080000;

        [DllImport("die.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern IntPtr DIE_ScanFileA(byte[] pszFileName, uint nFlags, byte[] pszDatabase);

        [DllImport("die.dll", CallingConvention = CallingConvention.Cdecl)]
        private static extern void DIE_FreeMemoryA(IntPtr pszString);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool SetDllDirectory(string lpPathName);

        private static int Main(string[] args)
        {
            if (args.Length < 1)
            {
                Console.Error.WriteLine("usage: DieScan <file> [dbDir] [--json|--text|--csv|--tsv]");
                return 2;
            }

            Console.OutputEncoding = Encoding.UTF8;
            var baseDir = AppContext.BaseDirectory;

            var file = args[0];
            string dbDir = null;
            var flags = DIE_DEEPSCAN | DIE_RESULTASJSON;
            for (var i = 1; i < args.Length; i++)
            {
                switch (args[i])
                {
                    case "--json": flags = DIE_DEEPSCAN | DIE_RESULTASJSON; break;
                    case "--xml": flags = DIE_DEEPSCAN | DIE_RESULTASXML; break;
                    case "--csv": flags = DIE_DEEPSCAN | DIE_RESULTASCSV; break;
                    case "--tsv": flags = DIE_DEEPSCAN | DIE_RESULTASTSV; break;
                    case "--text": flags = DIE_DEEPSCAN; break;
                    default: dbDir = args[i]; break;
                }
            }

            dbDir ??= Path.Combine(baseDir, "db");
            if (!File.Exists(file))
            {
                Console.Error.WriteLine($"input not found: {file}");
                return 2;
            }
            if (!Directory.Exists(dbDir))
            {
                Console.Error.WriteLine($"DIE database not found: {dbDir}");
                return 3;
            }

            // die.dll loads Qt5Core/Qt5Script from its own directory; make sure that dir is searched.
            try { SetDllDirectory(baseDir); } catch { }

            IntPtr p;
            try
            {
                p = DIE_ScanFileA(Utf8(file), flags, Utf8(dbDir));
            }
            catch (DllNotFoundException ex)
            {
                Console.Error.WriteLine($"die.dll could not be loaded: {ex.Message}");
                return 4;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine($"DIE scan failed: {ex.Message}");
                return 5;
            }

            if (p == IntPtr.Zero)
            {
                Console.Error.WriteLine("DIE_ScanFileA returned null");
                return 1;
            }

            try
            {
                Console.Out.Write(Utf8PtrToString(p));
            }
            finally
            {
                DIE_FreeMemoryA(p);
            }

            return 0;
        }

        private static byte[] Utf8(string s)
        {
            var bytes = Encoding.UTF8.GetBytes(s ?? string.Empty);
            var nullTerminated = new byte[bytes.Length + 1];
            Array.Copy(bytes, nullTerminated, bytes.Length);
            return nullTerminated;
        }

        private static string Utf8PtrToString(IntPtr p)
        {
            var bytes = new List<byte>(256);
            var offset = 0;
            byte b;
            while ((b = Marshal.ReadByte(p, offset++)) != 0)
                bytes.Add(b);
            return Encoding.UTF8.GetString(bytes.ToArray());
        }
    }
}
