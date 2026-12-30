// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Net;
using System.Text.RegularExpressions;
using Amazon;
using Amazon.KeyManagementService;
using Amazon.KeyManagementService.Model;
using Amazon.Runtime;

namespace AqsConsole;

/// <summary>
/// AWS KMS, symmetric keys. Uses the AWS SDK's normal credential chain (profile, SSO or environment); the app
/// stores no secrets.
/// </summary>
internal sealed partial class AwsKmsWrapper : IKeyWrapper
{
    public bool IsQuantumSafe => true; // symmetric AES-256 wrapping
    public string DisplayName => "AWS KMS";
    public string KeyNameFormat => "arn:aws:kms:<region>:<account>:key/<id>";
    public string ProtectionNote => "Data key wrapped by AWS KMS with a symmetric (AES-256) key.";

    // Key ARNs only: an alias can be re-pointed, which would strand values already encrypted.
    [GeneratedRegex(@"^arn:aws(-[a-z]+)*:kms:(?<region>[a-z0-9-]+):[0-9]{12}:key/[A-Za-z0-9-]+\z")]
    private static partial Regex KeyArnPattern();

    public bool IsValidKeyName(string name) => name.Length <= 1024 && KeyArnPattern().IsMatch(name);

    public bool IsSameKey(string configured, string reference) => configured == reference;

    // AWS records the key material version inside the wrapped key, so the reference is just the ARN.
    public Task<WrappedKey> WrapAsync(string keyName, byte[] dataKey, CancellationToken cancellationToken) =>
        CallAsync(keyName, async client =>
        {
            using var plaintext = new MemoryStream(dataKey, writable: false);
            var response = await client.EncryptAsync(
                new EncryptRequest { KeyId = keyName, Plaintext = plaintext }, cancellationToken);
            return new WrappedKey(keyName, response.CiphertextBlob.ToArray());
        });

    public Task<byte[]> UnwrapAsync(string keyReference, byte[] wrappedKey, CancellationToken cancellationToken) =>
        CallAsync(keyReference, async client =>
        {
            using var ciphertext = new MemoryStream(wrappedKey, writable: false);
            // Naming the key makes AWS refuse a wrapped key that was made under any other one.
            var response = await client.DecryptAsync(
                new DecryptRequest { KeyId = keyReference, CiphertextBlob = ciphertext }, cancellationToken);
            using MemoryStream plaintext = response.Plaintext;
            byte[] dataKey = plaintext.ToArray();
            if (plaintext.TryGetBuffer(out ArraySegment<byte> buffer)) Array.Clear(buffer.Array!);
            return dataKey;
        });

    private static async Task<T> CallAsync<T>(string keyArn, Func<IAmazonKeyManagementService, Task<T>> call)
    {
        Match match = KeyArnPattern().Match(keyArn);
        if (!match.Success) throw new KeyServiceException("That is not an AWS KMS key ARN.");
        try
        {
            using var client = new AmazonKeyManagementServiceClient(
                RegionEndpoint.GetBySystemName(match.Groups["region"].Value));
            return await call(client);
        }
        catch (AmazonKeyManagementServiceException ex)
        {
            throw new KeyServiceException(ex switch
            {
                NotFoundException => "AWS KMS has no key with that ARN.",
                DisabledException or KMSInvalidStateException => "The KMS key is disabled or pending deletion.",
                InvalidCiphertextException or IncorrectKeyException =>
                    "AWS KMS rejected the wrapped key. The value may be damaged.",
                InvalidKeyUsageException => "That key cannot encrypt. Use a symmetric encryption key.",
                _ when ex.ErrorCode == "AccessDeniedException" =>
                    "AWS refused: your identity lacks permission to use this key.",
                _ when ex.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden
                    || ex.ErrorCode is "UnrecognizedClientException" or "ExpiredTokenException" =>
                    "AWS rejected your sign-in. Run 'aws sso login' or refresh your credentials.",
                _ => $"AWS KMS error ({ex.ErrorCode}).",
            }, ex);
        }
        catch (AmazonClientException ex) // no credentials, or an expired SSO session
        {
            throw new KeyServiceException(
                "Could not sign in to AWS. Run 'aws sso login' or 'aws configure', then try again.", ex);
        }
        catch (HttpRequestException ex)
        {
            throw new KeyServiceException("Could not reach AWS KMS. Check the region and the network.", ex);
        }
        catch (OperationCanceledException ex)
        {
            throw new KeyServiceException("Could not reach AWS KMS in time.", ex);
        }
    }
}
