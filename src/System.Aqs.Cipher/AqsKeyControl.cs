// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
namespace System.Aqs.Control;

public enum AqsKeyRole { KeyMaster, Master, Data }
public enum AqsKeyState { Active, DecryptOnly, Revoked, Destroyed }

public sealed record AqsKeyVersion(
    string KeyId,
    long Version,
    AqsKeyRole Role,
    AqsKeyState State,
    string CustodyProvider,
    string ProviderKeyReference,
    string? ParentKeyId,
    long Revision);

public interface IAqsKeyRepository
{
    ValueTask<AqsKeyVersion?> GetActiveAsync(string keyId, CancellationToken cancellationToken);
    ValueTask CommitRotationAsync(AqsKeyVersion? previous, AqsKeyVersion next, CancellationToken cancellationToken);
}

public interface IAqsKeyCustody
{
    string ProviderId { get; }
    ValueTask<string> CreateKeyAsync(AqsKeyRole role, string? parentKeyReference, CancellationToken cancellationToken);
    ValueTask<string> RewrapAsync(AqsKeyVersion current, CancellationToken cancellationToken);
}

public sealed class AqsService(IAqsKeyRepository repository, IAqsKeyCustody custody)
{
    private readonly IAqsKeyRepository _repository = repository ?? throw new ArgumentNullException(nameof(repository));
    private readonly IAqsKeyCustody _custody = custody ?? throw new ArgumentNullException(nameof(custody));

    public async ValueTask<AqsKeyVersion> CreateAsync(
        string keyId, AqsKeyRole role, string? parentKeyReference = null,
        CancellationToken cancellationToken = default)
    {
        ValidateId(keyId);
        var providerRef = await _custody.CreateKeyAsync(role, parentKeyReference, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(providerRef)) throw new InvalidOperationException("Custody provider returned no key reference.");
        var next = new AqsKeyVersion(keyId, 1, role, AqsKeyState.Active, _custody.ProviderId, providerRef, parentKeyReference, 1);
        await _repository.CommitRotationAsync(null, next, cancellationToken).ConfigureAwait(false);
        return next;
    }

    public async ValueTask<AqsKeyVersion> RotateAsync(string keyId, CancellationToken cancellationToken = default)
    {
        ValidateId(keyId);
        var current = await _repository.GetActiveAsync(keyId, cancellationToken).ConfigureAwait(false)
            ?? throw new InvalidOperationException("No active key version exists.");
        var providerRef = await _custody.RewrapAsync(current, cancellationToken).ConfigureAwait(false);
        if (string.IsNullOrWhiteSpace(providerRef)) throw new InvalidOperationException("Custody provider returned no key reference.");
        var next = current with { Version = checked(current.Version + 1), State = AqsKeyState.Active,
            CustodyProvider = _custody.ProviderId, ProviderKeyReference = providerRef, Revision = checked(current.Revision + 1) };
        await _repository.CommitRotationAsync(current with { State = AqsKeyState.DecryptOnly }, next, cancellationToken).ConfigureAwait(false);
        return next;
    }

    private static void ValidateId(string keyId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyId);
        if (keyId.Length > 128 || keyId.Any(char.IsControl)) throw new ArgumentException("Invalid key identifier.", nameof(keyId));
    }
}
