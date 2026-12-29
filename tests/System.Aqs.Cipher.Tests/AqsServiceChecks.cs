// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Control;

namespace System.Aqs.Cipher.Tests;

internal static class AqsServiceChecks
{
    public static void RunAll()
    {
        CreateAndRotate();
        InvalidIdDoesNotCallCustody();
        EmptyCustodyReferenceIsRejected();
        RepositoryFailurePropagates();
    }

    private static void CreateAndRotate()
    {
        var repository = new MemoryRepository();
        var custody = new TestCustody();
        var service = new AqsService(repository, custody);
        var first = service.CreateAsync("tenant/data", AqsKeyRole.Data, "mk-v1").AsTask().GetAwaiter().GetResult();
        Check(first.Version == 1 && first.State == AqsKeyState.Active, "Key create state/version mismatch.");
        var second = service.RotateAsync(first.KeyId).AsTask().GetAwaiter().GetResult();
        Check(second.Version == 2 && second.State == AqsKeyState.Active, "Rotation did not activate version 2.");
        Check(repository.Previous?.State == AqsKeyState.DecryptOnly, "Prior version is not decrypt-only.");
        Check(custody.CreateCalls == 1 && custody.RewrapCalls == 1, "Unexpected custody operation counts.");
    }

    private static void InvalidIdDoesNotCallCustody()
    {
        var custody = new TestCustody();
        var service = new AqsService(new MemoryRepository(), custody);
        Expect<ArgumentException>(() => service.CreateAsync("bad\nkey", AqsKeyRole.Data).AsTask().GetAwaiter().GetResult());
        Check(custody.CreateCalls == 0, "Invalid key ID reached custody provider.");
    }

    private static void EmptyCustodyReferenceIsRejected()
    {
        var repository = new MemoryRepository();
        var custody = new TestCustody { CreateReference = " " };
        var service = new AqsService(repository, custody);
        Expect<InvalidOperationException>(() => service.CreateAsync("key-1", AqsKeyRole.Master).AsTask().GetAwaiter().GetResult());
        Check(repository.CommitCalls == 0, "Empty provider reference was persisted.");
    }

    private static void RepositoryFailurePropagates()
    {
        var repository = new MemoryRepository { FailCommit = true };
        var service = new AqsService(repository, new TestCustody());
        Expect<IOException>(() => service.CreateAsync("key-1", AqsKeyRole.Master).AsTask().GetAwaiter().GetResult());
        Check(repository.Active is null, "Failed repository commit changed state.");
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }

    private static void Expect<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new InvalidOperationException($"Expected {typeof(T).Name}.");
    }

    private sealed class MemoryRepository : IAqsKeyRepository
    {
        public AqsKeyVersion? Active { get; private set; }
        public AqsKeyVersion? Previous { get; private set; }
        public int CommitCalls { get; private set; }
        public bool FailCommit { get; init; }

        public ValueTask<AqsKeyVersion?> GetActiveAsync(string keyId, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return ValueTask.FromResult(Active is { State: AqsKeyState.Active } current && current.KeyId == keyId ? current : null);
        }

        public ValueTask CommitRotationAsync(AqsKeyVersion? previous, AqsKeyVersion next, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (FailCommit) throw new IOException("Simulated storage failure.");
            if (previous is null)
            {
                if (Active is not null) throw new InvalidOperationException("Key already exists.");
            }
            else if (Active is null || Active.KeyId != previous.KeyId || Active.Version != previous.Version ||
                     Active.Revision != previous.Revision || previous.State != AqsKeyState.DecryptOnly)
            {
                throw new InvalidOperationException("Stale key version.");
            }
            Previous = previous;
            Active = next;
            CommitCalls++;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class TestCustody : IAqsKeyCustody
    {
        public string ProviderId => "test-provider";
        public string CreateReference { get; init; } = "ref-created";
        public int CreateCalls { get; private set; }
        public int RewrapCalls { get; private set; }

        public ValueTask<string> CreateKeyAsync(AqsKeyRole role, string? parentKeyReference, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CreateCalls++;
            return ValueTask.FromResult(CreateReference);
        }

        public ValueTask<string> RewrapAsync(AqsKeyVersion current, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            RewrapCalls++;
            return ValueTask.FromResult("ref-rotated");
        }
    }
}
