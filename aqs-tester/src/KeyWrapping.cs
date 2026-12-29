// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Text.Json;

namespace AqsConsole;

/// <summary>A wrapped data key, and the exact key (including version, where needed) that can unwrap it.</summary>
internal sealed record WrappedKey(string KeyReference, byte[] Bytes);

/// <summary>Wraps and unwraps data keys with a key that never leaves the key service.</summary>
internal interface IKeyWrapper
{
    /// <summary>Name shown in the key source list.</summary>
    string DisplayName { get; }

    /// <summary>The key name format, shown as a hint and in validation messages.</summary>
    string KeyNameFormat { get; }

    /// <summary>What protects the data key, for the security guide.</summary>
    string ProtectionNote { get; }

    /// <summary>False when the way the data key is wrapped could be broken by a large quantum computer.</summary>
    bool IsQuantumSafe { get; }

    bool IsValidKeyName(string name);

    /// <summary>True when a reference found in a value belongs to the key the user configured.</summary>
    bool IsSameKey(string configured, string reference);

    Task<WrappedKey> WrapAsync(string keyName, byte[] dataKey, CancellationToken cancellationToken);
    Task<byte[]> UnwrapAsync(string keyReference, byte[] wrappedKey, CancellationToken cancellationToken);
}

/// <summary>A key service problem, with a message meant for the user.</summary>
internal sealed class KeyServiceException(string message, Exception? inner = null) : Exception(message, inner);

internal static class KeyWrappers
{
    public static IKeyWrapper[] All() => [new GoogleKmsWrapper(), new AzureKeyVaultWrapper(managedHsm: true), new AzureKeyVaultWrapper(managedHsm: false), new AwsKmsWrapper()];
}

/// <summary>Remembers each provider's key name between runs. Key names are identifiers, not secrets.</summary>
internal static class Settings
{
    public static string FilePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AqsConsole", "settings.json");

    public static Dictionary<string, string> LoadKeyNames()
    {
        try
        {
            var names = JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(FilePath)) ?? [];
            // Earlier versions supported Google only and stored its key under this name.
            if (names.Remove("KmsKeyName", out string? google)) names.TryAdd("Google Cloud KMS", google);
            return names;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return [];
        }
    }

    public static void SaveKeyName(string provider, string keyName)
    {
        try
        {
            var names = LoadKeyNames();
            names[provider] = keyName;
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            File.WriteAllText(FilePath, JsonSerializer.Serialize(names));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // Not being able to remember the name must not fail an encryption that already succeeded.
        }
    }
}
