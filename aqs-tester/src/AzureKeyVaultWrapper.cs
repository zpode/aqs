// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Text.RegularExpressions;
using Azure;
using Azure.Identity;
using Azure.Security.KeyVault.Keys;
using Azure.Security.KeyVault.Keys.Cryptography;

namespace AqsConsole;

/// <summary>
/// Azure, either Managed HSM (the default: new values are wrapped with AES keys only) or Key Vault (RSA keys).
/// Signs in with DefaultAzureCredential, for example after 'az login'; the app stores no secrets.
/// </summary>
internal sealed partial class AzureKeyVaultWrapper(bool managedHsm) : IKeyWrapper
{
    private DefaultAzureCredential? _credential;

    public bool IsQuantumSafe => managedHsm; // AES in Managed HSM; RSA in Key Vault
    public string DisplayName => managedHsm ? "Azure Managed HSM" : "Azure Key Vault (RSA)";

    public string KeyNameFormat => managedHsm
        ? "https://<hsm>.managedhsm.azure.net/keys/<key>"
        : "https://<vault>.vault.azure.net/keys/<key>";

    public string ProtectionNote => managedHsm
        ? "Data key wrapped by Azure Managed HSM with an AES-256 key (A256KW)."
        : "Data key wrapped by Azure Key Vault with RSA-OAEP-256. NOT QUANTUM SAFE: a large quantum computer " +
          "could unwrap it. Use Azure Managed HSM instead.";

    // Only Azure's own key hosts are accepted, because the sign-in token is sent to this address.
    [GeneratedRegex(@"^https://(?<vault>[a-z0-9-]+\.(vault|managedhsm)\.azure\.net)/keys/(?<key>[a-z0-9-]+)(/(?<version>[a-z0-9]+))?/?\z",
        RegexOptions.IgnoreCase)]
    private static partial Regex KeyIdPattern();

    public bool IsValidKeyName(string name)
    {
        Match match = KeyIdPattern().Match(name);
        string host = managedHsm ? ".managedhsm.azure.net" : ".vault.azure.net";
        return name.Length <= 1024 && match.Success &&
               match.Groups["vault"].Value.EndsWith(host, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Same vault and key; the version may differ, so values survive key rotation.</summary>
    public bool IsSameKey(string configured, string reference)
    {
        Match a = KeyIdPattern().Match(configured), b = KeyIdPattern().Match(reference);
        return a.Success && b.Success &&
               a.Groups["vault"].Value.Equals(b.Groups["vault"].Value, StringComparison.OrdinalIgnoreCase) &&
               a.Groups["key"].Value.Equals(b.Groups["key"].Value, StringComparison.OrdinalIgnoreCase);
    }

    public Task<WrappedKey> WrapAsync(string keyName, byte[] dataKey, CancellationToken cancellationToken) =>
        CallAsync(async () =>
        {
            var (crypto, keyId, algorithm) = await OpenAsync(keyName, cancellationToken);
            // Managed HSM also holds RSA keys; refuse them for new values rather than silently lose quantum safety.
            if (managedHsm && algorithm != KeyWrapAlgorithm.A256KW)
                throw new KeyServiceException("That is an RSA key, which is not quantum safe. Use an AES (oct-HSM) key.");
            var result = await crypto.WrapKeyAsync(algorithm, dataKey, cancellationToken);
            // Azure needs the exact version to unwrap, so the versioned ID is what goes into the value.
            return new WrappedKey(keyId, result.EncryptedKey);
        });

    public Task<byte[]> UnwrapAsync(string keyReference, byte[] wrappedKey, CancellationToken cancellationToken) =>
        CallAsync(async () =>
        {
            var (crypto, _, algorithm) = await OpenAsync(keyReference, cancellationToken);
            var result = await crypto.UnwrapKeyAsync(algorithm, wrappedKey, cancellationToken);
            return result.Key;
        });

    private async Task<(CryptographyClient, string, KeyWrapAlgorithm)> OpenAsync(
        string keyId, CancellationToken cancellationToken)
    {
        Match match = KeyIdPattern().Match(keyId);
        if (!match.Success) throw new KeyServiceException("That is not an Azure key identifier.");

        _credential ??= new DefaultAzureCredential();
        var keys = new KeyClient(new Uri($"https://{match.Groups["vault"].Value}"), _credential);
        string? version = match.Groups["version"].Success ? match.Groups["version"].Value : null;
        KeyVaultKey key = await keys.GetKeyAsync(match.Groups["key"].Value, version, cancellationToken);

        KeyWrapAlgorithm algorithm =
            key.KeyType == KeyType.Rsa || key.KeyType == KeyType.RsaHsm ? KeyWrapAlgorithm.RsaOaep256
            : key.KeyType == KeyType.Oct || key.KeyType == KeyType.OctHsm ? KeyWrapAlgorithm.A256KW
            : throw new KeyServiceException($"A {key.KeyType} key cannot wrap data keys. Use an RSA or AES key.");
        return (new CryptographyClient(key.Id, _credential), key.Id.ToString(), algorithm);
    }

    private static async Task<T> CallAsync<T>(Func<Task<T>> call)
    {
        try
        {
            return await call();
        }
        catch (AuthenticationFailedException ex) // also covers CredentialUnavailableException
        {
            throw new KeyServiceException("No usable Azure sign-in was found. Run 'az login', then try again.", ex);
        }
        catch (RequestFailedException ex)
        {
            throw new KeyServiceException(ex.Status switch
            {
                401 => "Azure rejected your sign-in. Run 'az login'.",
                403 => "Azure refused: your account lacks permission, or the key is disabled.",
                404 => "Azure has no key with that name or version.",
                400 => "Azure rejected the request. The value may be damaged, or the key does not allow wrapping.",
                0 => "Could not reach Azure Key Vault. Check the key name and the network connection.",
                _ => $"Azure Key Vault error ({ex.Status}).",
            }, ex);
        }
        catch (OperationCanceledException ex)
        {
            throw new KeyServiceException("Could not reach Azure Key Vault in time.", ex);
        }
        catch (AggregateException ex) // the SDK reports exhausted network retries this way
        {
            throw new KeyServiceException("Could not reach Azure Key Vault. Check the key name and the network.", ex);
        }
    }
}
