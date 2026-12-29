// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
namespace System.Aqs.Provider;

using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

public sealed class AqsDecryptor
{
    /// <summary>Authenticates then decrypts an AES-256-GCM-SIV ciphertext, throwing on failure.</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> envelope,
        ReadOnlySpan<byte> associatedData = default)
    {
        byte[] staging = GC.AllocateUninitializedArray<byte>(Math.Max(0, envelope.Length - 16));
        try
        {
            if (!TryOpen(key, nonce, envelope, staging, out int written, associatedData))
                throw new CryptographicException("Ciphertext authentication failed.");
            return staging.AsSpan(0, written).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(staging); }
    }

    public bool TryOpen(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> envelope,
        Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> associatedData = default)
    {
        bytesWritten = 0;
        destination.Clear();
        if (key.Length != 32) throw new ArgumentException("AES-256-GCM-SIV requires a 32-byte key.", nameof(key));
        if (nonce.Length != 12) throw new ArgumentException("AES-GCM-SIV requires a 12-byte nonce.", nameof(nonce));
        if (envelope.Length < 16) return false;
        int plaintextLength = envelope.Length - 16;
        if (destination.Length < plaintextLength) throw new ArgumentException("Destination buffer is too small.", nameof(destination));
        AqsEncryptor.Validate(key, nonce, plaintextLength, associatedData.Length);

        byte[] plaintext = GC.AllocateUninitializedArray<byte>(plaintextLength);
        byte[] authKey = new byte[16];
        byte[] encKey = new byte[32];
        Span<byte> expectedTag = stackalloc byte[16];
        try
        {
            using var aes = AqsEncryptor.CreateAes(key);
            DeriveKeys(aes, nonce, authKey, encKey);
            ReadOnlySpan<byte> suppliedTag = envelope[^16..];
            AqsEncryptor.CryptCtr(aes, encKey, suppliedTag, envelope[..plaintextLength], plaintext);
            AqsEncryptor.ComputeTag(aes, authKey, encKey, nonce, plaintext, associatedData, expectedTag);
            if (!CryptographicOperations.FixedTimeEquals(expectedTag, suppliedTag))
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }
            plaintext.CopyTo(destination);
            bytesWritten = plaintextLength;
            return true;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
            CryptographicOperations.ZeroMemory(authKey);
            CryptographicOperations.ZeroMemory(encKey);
            CryptographicOperations.ZeroMemory(expectedTag);
        }
    }

    private static void DeriveKeys(System.Security.Cryptography.Aes aes, ReadOnlySpan<byte> nonce,
        Span<byte> authKey, Span<byte> encKey)
    {
        Span<byte> block = stackalloc byte[16];
        Span<byte> encrypted = stackalloc byte[16];
        try
        {
            nonce.CopyTo(block[4..]);
            for (uint i = 0; i < 6; i++)
            {
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32LittleEndian(block, i);
                AqsEncryptor.EncryptBlock(aes, block, encrypted);
                Span<byte> destination = i < 2 ? authKey.Slice((int)i * 8, 8) : encKey.Slice(((int)i - 2) * 8, 8);
                encrypted[..8].CopyTo(destination);
            }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(authKey);
            CryptographicOperations.ZeroMemory(encKey);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(block);
            CryptographicOperations.ZeroMemory(encrypted);
        }
    }
}

/// <summary>Opens the versioned AQS-CS-2 envelope after the key service selects the expected key version.</summary>
public sealed class AqsEnvelopeDecryptor
{
    private readonly AdvancedQuantumCipherStandard _candidate;
    private readonly byte _profileMarker;

    public AqsEnvelopeDecryptor() : this(2) { }

    internal AqsEnvelopeDecryptor(byte profileMarker)
    {
        if (profileMarker is not (2 or 3 or 11 or 12 or 13 or 14 or 15 or 16 or 17 or 18 or 19 or 20 or 21 or 22)) throw new ArgumentOutOfRangeException(nameof(profileMarker));
        _profileMarker = profileMarker;
        _candidate = new AdvancedQuantumCipherStandard($"AQS-CS-{profileMarker}");
    }

    public bool TryOpen(ReadOnlySpan<byte> kemSharedSecret, string expectedKeyId, ulong expectedKeyEpoch,
        ReadOnlySpan<byte> expectedTranscriptHash, ReadOnlySpan<byte> envelope, Span<byte> destination,
        out int bytesWritten, ReadOnlySpan<byte> applicationAad = default)
    {
        bytesWritten = 0;
        destination.Clear();
        if (!AqsCipher.TryParseHeader(envelope, _profileMarker, expectedKeyId, expectedKeyEpoch, expectedTranscriptHash,
                out int headerLength, out ReadOnlySpan<byte> nonce)) return false;
        byte[] boundAad = AqsCipher.JoinAad(envelope[..headerLength], applicationAad);
        try
        {
            return _candidate.TryOpen(kemSharedSecret, expectedTranscriptHash, expectedKeyEpoch,
                nonce, envelope[headerLength..], destination, out bytesWritten, boundAad);
        }
        finally { CryptographicOperations.ZeroMemory(boundAad); }
    }

    /// <summary>Opens with record keys already derived for the current traffic-key generation.</summary>
    internal bool TryOpenWithKeys(ReadOnlySpan<byte> aeadKey, ReadOnlySpan<byte> commitmentKey, string expectedKeyId,
        ulong expectedKeyEpoch, ReadOnlySpan<byte> expectedTranscriptHash, ReadOnlySpan<byte> envelope,
        Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> applicationAad)
    {
        bytesWritten = 0;
        destination.Clear();
        if (!AqsCipher.TryParseHeader(envelope, _profileMarker, expectedKeyId, expectedKeyEpoch, expectedTranscriptHash,
                out int headerLength, out ReadOnlySpan<byte> nonce)) return false;
        byte[] boundAad = AqsCipher.JoinAad(envelope[..headerLength], applicationAad);
        try
        {
            return _candidate.TryOpenWithKeys(aeadKey, commitmentKey, expectedTranscriptHash, expectedKeyEpoch,
                nonce, envelope[headerLength..], destination, out bytesWritten, boundAad);
        }
        finally { CryptographicOperations.ZeroMemory(boundAad); }
    }

    /// <summary>Authenticates then decrypts a versioned envelope, throwing on failure.</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> kemSharedSecret, string expectedKeyId, ulong expectedKeyEpoch,
        ReadOnlySpan<byte> expectedTranscriptHash, ReadOnlySpan<byte> envelope,
        ReadOnlySpan<byte> applicationAad = default)
    {
        byte[] staging = GC.AllocateUninitializedArray<byte>(envelope.Length);
        try
        {
            if (!TryOpen(kemSharedSecret, expectedKeyId, expectedKeyEpoch, expectedTranscriptHash,
                    envelope, staging, out int written, applicationAad))
                throw new CryptographicException("AQS envelope authentication or context validation failed.");
            return staging.AsSpan(0, written).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(staging); }
    }
}
