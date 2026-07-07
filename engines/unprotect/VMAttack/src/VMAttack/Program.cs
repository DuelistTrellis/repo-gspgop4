using System.Diagnostics;
using Sharprompt;
using VMAttack.Core;
using VMAttack.Pipeline;

namespace VMAttack;

public static class Program
{
    public static void Main(string[] args)
    {
        Console.Title = "VMAttack";
        Console.ForegroundColor = ConsoleColor.White;

        var logger = new ConsoleLogger();

        // Non-interactive mode for orchestration by the MeruDevTools engine:
        //   VMAttack.exe <input> [output] [vmType]
        // where vmType is one of: Eziriz | Eazfuscator | VmProtect | Autodetect (default Eziriz).
        var nonInteractive = args.Length > 0;

        try
        {
            var userOptions = nonInteractive ? BuildOptionsFromArgs(args) : Prompt.Bind<Options>();
            var blackBoxAttack = new BlackBox(userOptions, logger);
            blackBoxAttack.Start();
            blackBoxAttack.Save();
        }
        catch (Exception ex) when (!Debugger.IsAttached)
        {
            logger.Error("An error occurred, maybe try newest version?");
            logger.Error(ex.Message);
            if (nonInteractive)
                Environment.ExitCode = 1;
        }
        finally
        {
            if (!nonInteractive)
            {
                logger.Info("Press any key to continue...");
                Console.ReadKey();
            }
        }
    }

    private static Options BuildOptionsFromArgs(string[] args)
    {
        var input = args[0];
        var output = args.Length > 1 && !args[1].StartsWith("-")
            ? args[1]
            : Path.Combine(
                Path.GetDirectoryName(Path.GetFullPath(input)) ?? ".",
                Path.GetFileNameWithoutExtension(input) + "-devirt" + Path.GetExtension(input));

        var vm = VirtualMachineType.Eziriz;
        foreach (var a in args)
            if (Enum.TryParse<VirtualMachineType>(a, true, out var parsed))
                vm = parsed;

        return new Options
        {
            InputFile = input,
            OutputPath = output,
            VirtualMachine = vm,
            WriteNotCompletedVirtualizedBodies = false,
        };
    }
}