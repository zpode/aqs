// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Security.Cryptography;

namespace AqsConsole.Tests;

internal static class Check
{
    public static int Passed { get; private set; }
    public static int Failed { get; private set; }

    public static void That(bool ok, string what)
    {
        if (ok) Passed++;
        else
        {
            Failed++;
            Console.WriteLine($"FAIL {what}");
        }
    }

    public static void Throws<T>(Action action, string what) where T : Exception
    {
        try { action(); That(false, what); }
        catch (T) { That(true, what); }
    }

    public static async Task ThrowsAsync<T>(Func<Task> action, string what) where T : Exception
    {
        try { await action(); That(false, what); }
        catch (T) { That(true, what); }
    }
}

internal static class Fixtures
{
    // Test data only. Never use a passphrase that appears in source code.
    public const string Passphrase = "correct horse battery";
    public const string StrongPassphrase = "Qz7!mK2#vR9@pL4$xW8%nT3^";

    public const string GoogleKey = "projects/p/locations/global/keyRings/r/cryptoKeys/k";
    public const string HsmKey = "https://example-hsm.managedhsm.azure.net/keys/k";
    public const string VaultKey = "https://example-vault.vault.azure.net/keys/k";
    public const string AwsKey = "arn:aws:kms:us-east-1:000000000000:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    public static string KeyFile { get; private set; } = "";
    public static string OtherKeyFile { get; private set; } = "";
    public static string Folder { get; private set; } = "";

    public static void Redirect(string folder)
    {
        Folder = folder;
        Settings.FilePath = Path.Combine(folder, "settings.json");
        SigningKeyStore.FilePath = Path.Combine(folder, "jwt-signing.key");
        RecipientKeyStore.FilePath = Path.Combine(folder, "mlkem-recipient.key");
        KeyFile = Path.Combine(folder, "a.aqskey");
        OtherKeyFile = Path.Combine(folder, "b.aqskey");
        KeyFiles.Create(KeyFile);
        KeyFiles.Create(OtherKeyFile);
    }

    public static FakeKeyService[] FakeServices()
    {
        IKeyWrapper[] real = KeyWrappers.All();
        return [new(real[0]), new(real[1], "/0123abcd"), new(real[2], "/0123abcd"), new(real[3])];
    }

    public static string KeyFor(int service) => new[] { GoogleKey, HsmKey, VaultKey, AwsKey }[service];
}

/// <summary>A real provider's naming rules with in-memory wrapping. No network and no credentials.</summary>
internal sealed class FakeKeyService(IKeyWrapper real, string version = "") : IKeyWrapper
{
    private readonly Dictionary<string, byte[]> _store = [];

    public int Calls { get; private set; }
    public string DisplayName => real.DisplayName;
    public string KeyNameFormat => real.KeyNameFormat;
    public string ProtectionNote => real.ProtectionNote;
    public bool IsQuantumSafe => real.IsQuantumSafe;
    public bool IsValidKeyName(string name) => real.IsValidKeyName(name);
    public bool IsSameKey(string configured, string reference) => real.IsSameKey(configured, reference);

    public Task<WrappedKey> WrapAsync(string keyName, byte[] dataKey, CancellationToken cancellationToken)
    {
        Calls++;
        string reference = keyName + version;
        byte[] wrapped = RandomNumberGenerator.GetBytes(64);
        _store[reference + Convert.ToHexString(wrapped)] = dataKey.ToArray();
        return Task.FromResult(new WrappedKey(reference, wrapped));
    }

    public Task<byte[]> UnwrapAsync(string keyReference, byte[] wrappedKey, CancellationToken cancellationToken)
    {
        Calls++;
        return _store.TryGetValue(keyReference + Convert.ToHexString(wrappedKey), out byte[]? dataKey)
            ? Task.FromResult(dataKey.ToArray())
            : throw new KeyServiceException("unknown wrapped key");
    }
}
