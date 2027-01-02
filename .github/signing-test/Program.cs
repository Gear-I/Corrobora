// The program that .github/workflows/signing-test.yml signs. It prints one line and ends.
// It is not a part of Corrobora: it reads and writes no files and uses no network.
using System;
using System.Reflection;

[assembly: AssemblyTitle("Corrobora signing test")]
[assembly: AssemblyDescription("Only tests code signing. Not a part of Corrobora.")]
[assembly: AssemblyProduct("Corrobora signing test")]
[assembly: AssemblyVersion("0.0.0.0")]

internal static class Program
{
    private static int Main()
    {
        Console.WriteLine("Corrobora signing test. This program does nothing else.");
        return 0;
    }
}
