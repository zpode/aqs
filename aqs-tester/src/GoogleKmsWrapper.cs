// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Text.RegularExpressions;
using Google.Cloud.Kms.V1;
using Google.Protobuf;
using Grpc.Core;

namespace AqsConsole;

/// <summary>
/// Google Cloud KMS, symmetric keys. Signs in with Application Default Credentials; the app stores no secrets.
/// </summary>
internal sealed partial class GoogleKmsWrapper : IKeyWrapper
{
    private KeyManagementServiceClient? _client;

    public bool IsQuantumSafe => true; // symmetric AES-256 wrapping
    public string DisplayName => "Google Cloud KMS";
    public string KeyNameFormat => "projects/…/locations/…/keyRings/…/cryptoKeys/…";
    public string ProtectionNote => "Data key wrapped by Google Cloud KMS with a symmetric (AES-256) key.";

    [GeneratedRegex(@"^projects/[^/\s]+/locations/[^/\s]+/keyRings/[^/\s]+/cryptoKeys/[^/\s]+\z")]
    private static partial Regex KeyNamePattern();

    public bool IsValidKeyName(string name) => name.Length <= 1024 && KeyNamePattern().IsMatch(name);

    public bool IsSameKey(string configured, string reference) => configured == reference;

    // Cloud KMS records the key version inside the wrapped key, so the reference is just the key name.
    public Task<WrappedKey> WrapAsync(string keyName, byte[] dataKey, CancellationToken cancellationToken) =>
        CallAsync(async client =>
        {
            var response = await client.EncryptAsync(
                CryptoKeyName.Parse(keyName), ByteString.CopyFrom(dataKey), cancellationToken);
            return new WrappedKey(keyName, response.Ciphertext.ToByteArray());
        }, cancellationToken);

    public Task<byte[]> UnwrapAsync(string keyReference, byte[] wrappedKey, CancellationToken cancellationToken) =>
        CallAsync(async client =>
        {
            var response = await client.DecryptAsync(
                CryptoKeyName.Parse(keyReference), ByteString.CopyFrom(wrappedKey), cancellationToken);
            return response.Plaintext.ToByteArray();
        }, cancellationToken);

    private async Task<T> CallAsync<T>(
        Func<KeyManagementServiceClient, Task<T>> call, CancellationToken cancellationToken)
    {
        try
        {
            _client ??= await KeyManagementServiceClient.CreateAsync(cancellationToken);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException)
        {
            throw new KeyServiceException(
                "No usable Google Cloud credentials were found. Run 'gcloud auth application-default login', " +
                "then try again.", ex);
        }
        catch (OperationCanceledException ex)
        {
            throw new KeyServiceException("Timed out while signing in to Google Cloud.", ex);
        }

        try
        {
            return await call(_client);
        }
        catch (RpcException ex)
        {
            throw new KeyServiceException(ex.StatusCode switch
            {
                StatusCode.PermissionDenied => "Cloud KMS refused: your account lacks permission to use this key.",
                StatusCode.Unauthenticated => "Cloud KMS rejected your sign-in. Run 'gcloud auth application-default login'.",
                StatusCode.NotFound => "Cloud KMS has no key with that name.",
                StatusCode.InvalidArgument => "Cloud KMS rejected the request. The value may be damaged, " +
                                              "or the key is not a symmetric encryption key.",
                StatusCode.FailedPrecondition => "The key version is disabled or destroyed.",
                StatusCode.Unavailable or StatusCode.DeadlineExceeded or StatusCode.Cancelled =>
                    "Could not reach Cloud KMS. Check the network connection.",
                _ => $"Cloud KMS error ({ex.StatusCode}): {ex.Status.Detail}",
            }, ex);
        }
        catch (OperationCanceledException ex)
        {
            throw new KeyServiceException("Could not reach Cloud KMS in time.", ex);
        }
    }
}
