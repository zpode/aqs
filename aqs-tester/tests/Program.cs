// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using AqsConsole.Tests;

// Every file the app would write goes to a throwaway folder, so real keys and settings are never touched.
string work = Directory.CreateTempSubdirectory("aqs-tester-").FullName;
try
{
    if (!System.Security.Cryptography.Kmac256.IsSupported ||
        !System.Security.Cryptography.MLKem.IsSupported || !System.Security.Cryptography.MLDsa.IsSupported)
    {
        Console.WriteLine("These tests need KMAC256, ML-KEM and ML-DSA (Windows 11 24H2 or Server 2025).");
        return 2;
    }

    Fixtures.Redirect(work);
    await CryptoChecks.RunAsync();
    JwtChecks.Run();
    UiChecks.Run();
    Console.WriteLine($"{Check.Passed} checks passed, {Check.Failed} failed.");
    return Check.Failed == 0 ? 0 : 1;
}
finally
{
    Directory.Delete(work, recursive: true);
}
