// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Text;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Algorithms;

/// <summary>AES-256-GCM-SIV (RFC 8452), for use with a 32-byte per-profile key.</summary>
/// <remarks>
/// This implements the published AEAD construction; it does not add CMT-4 or PQ key establishment.
/// The AES primitive is supplied by the .NET 10 cryptographic provider.
/// </remarks>
public sealed class AqsEncryptor
{
    private const int KeySize = 32;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    /// <summary>Encrypts and authenticates plaintext, returning ciphertext followed by its tag.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
        => Seal(key, nonce, plaintext, associatedData);

    public byte[] Seal(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData = default)
    {
        Validate(key, nonce, plaintext.Length, associatedData.Length);
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(plaintext.Length + TagSize));
        Span<byte> tag = result.AsSpan(plaintext.Length, TagSize);
        using var aes = CreateAes(key);
        DeriveRecordKeys(aes, nonce, out byte[] authKey, out byte[] encKey);
        try
        {
            ComputeTag(aes, authKey, encKey, nonce, plaintext, associatedData, tag);
            CryptCtr(aes, encKey, tag, plaintext, result.AsSpan(0, plaintext.Length));
            return result;
        }
        catch
        {
            CryptographicOperations.ZeroMemory(result);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(authKey);
            CryptographicOperations.ZeroMemory(encKey);
        }
    }

    internal static void Validate(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, int plaintextLength, int aadLength)
    {
        if (key.Length != KeySize) throw new ArgumentException("AES-256-GCM-SIV requires a 32-byte key.", nameof(key));
        if (nonce.Length != NonceSize) throw new ArgumentException("AES-GCM-SIV requires a 12-byte nonce.", nameof(nonce));
        if (plaintextLength > int.MaxValue - TagSize)
            throw new ArgumentOutOfRangeException(nameof(plaintextLength), "Ciphertext length cannot be represented by a managed array.");
    }

    internal static Aes CreateAes(ReadOnlySpan<byte> key)
    {
        Aes aes = Aes.Create();
        try
        {
            // No Mode is set: this object is only the AES block function of GCM-SIV (RFC 8452), used through
            // EncryptEcb for key derivation, the tag and the counter keystream. Data is never encrypted in ECB mode.
            aes.Padding = PaddingMode.None;
            SetAesKey(aes, key);
            return aes;
        }
        catch
        {
            aes.Dispose();
            throw;
        }
    }

    /// <summary>Assigns a key while clearing the temporary managed copy immediately.</summary>
    internal static void SetAesKey(Aes aes, ReadOnlySpan<byte> key)
    {
        byte[] temporaryKey = key.ToArray();
        try { aes.Key = temporaryKey; }
        finally { CryptographicOperations.ZeroMemory(temporaryKey); }
    }

    internal static void EncryptBlock(Aes aes, ReadOnlySpan<byte> input, Span<byte> output)
        => aes.EncryptEcb(input, output, PaddingMode.None);

    private static void DeriveRecordKeys(Aes aes, ReadOnlySpan<byte> nonce, out byte[] authKey, out byte[] encKey)
    {
        authKey = new byte[16];
        encKey = new byte[32];
        Span<byte> block = stackalloc byte[16];
        Span<byte> encrypted = stackalloc byte[16];
        try
        {
            nonce.CopyTo(block[4..]);
            for (uint i = 0; i < 6; i++)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(block, i);
                EncryptBlock(aes, block, encrypted);
                Span<byte> destination = i < 2 ? authKey.AsSpan((int)i * 8, 8) : encKey.AsSpan(((int)i - 2) * 8, 8);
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

    internal static void ComputeTag(Aes aes, ReadOnlySpan<byte> authKey, ReadOnlySpan<byte> encKey,
        ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> aad, Span<byte> tag)
    {
        SetAesKey(aes, encKey);
        Span<byte> state = stackalloc byte[16];
        Span<byte> h = stackalloc byte[16];
        try
        {
            authKey.CopyTo(h);
            Polyval(h, state, aad, plaintext);
            for (int i = 0; i < NonceSize; i++) state[i] ^= nonce[i];
            state[15] &= 0x7f;
            EncryptBlock(aes, state, tag);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(h);
        }
    }

    internal static void Polyval(ReadOnlySpan<byte> h, Span<byte> result, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext)
    {
        if (System.Aqs.Provider.AqsPolyvalClmul.IsSupported)
            System.Aqs.Provider.AqsPolyvalClmul.Polyval(h, result, aad, plaintext);
        else
            PolyvalScalar(h, result, aad, plaintext);
    }

    /// <summary>Portable bit-serial POLYVAL (CS-8 kernel); fallback and differential-test oracle.</summary>
    internal static void PolyvalScalar(ReadOnlySpan<byte> h, Span<byte> result, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext)
    {
        Span<byte> hReverse = stackalloc byte[16];
        Span<byte> hGhash = stackalloc byte[16];
        Span<byte> state = stackalloc byte[16];
        Span<byte> block = stackalloc byte[16];
        try
        {
            h.CopyTo(hReverse);
            hReverse.Reverse();
            MultiplyXGhash(hReverse, hGhash);
            ProcessPadded(aad, hGhash, state, block);
            ProcessPadded(plaintext, hGhash, state, block);
            BinaryPrimitives.WriteUInt64LittleEndian(block, checked((ulong)aad.Length * 8));
            BinaryPrimitives.WriteUInt64LittleEndian(block[8..], checked((ulong)plaintext.Length * 8));
            GhashBlock(state, hGhash, block);
            state.CopyTo(result);
            result.Reverse();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(hReverse);
            CryptographicOperations.ZeroMemory(hGhash);
            CryptographicOperations.ZeroMemory(state);
            CryptographicOperations.ZeroMemory(block);
        }
    }

    private static void ProcessPadded(ReadOnlySpan<byte> input, ReadOnlySpan<byte> h, Span<byte> state, Span<byte> block)
    {
        while (!input.IsEmpty)
        {
            block.Clear();
            int count = Math.Min(16, input.Length);
            input[..count].CopyTo(block);
            GhashBlock(state, h, block);
            input = input[count..];
        }
    }

    internal static void GhashBlock(Span<byte> state, ReadOnlySpan<byte> h, ReadOnlySpan<byte> block)
    {
        ulong xHigh = BinaryPrimitives.ReadUInt64BigEndian(state) ^ BinaryPrimitives.ReadUInt64LittleEndian(block[8..]);
        ulong xLow = BinaryPrimitives.ReadUInt64BigEndian(state[8..]) ^ BinaryPrimitives.ReadUInt64LittleEndian(block);
        ulong vHigh = BinaryPrimitives.ReadUInt64BigEndian(h);
        ulong vLow = BinaryPrimitives.ReadUInt64BigEndian(h[8..]);
        ulong zHigh = 0;
        ulong zLow = 0;

        for (int bit = 0; bit < 64; bit++)
        {
            ulong mask = 0UL - (xHigh >> 63);
            zHigh ^= vHigh & mask;
            zLow ^= vLow & mask;
            xHigh <<= 1;

            ulong reductionMask = 0UL - (vLow & 1UL);
            vLow = (vLow >> 1) | (vHigh << 63);
            vHigh = (vHigh >> 1) ^ (0xe100000000000000UL & reductionMask);
        }

        for (int bit = 0; bit < 64; bit++)
        {
            ulong mask = 0UL - (xLow >> 63);
            zHigh ^= vHigh & mask;
            zLow ^= vLow & mask;
            xLow <<= 1;

            ulong reductionMask = 0UL - (vLow & 1UL);
            vLow = (vLow >> 1) | (vHigh << 63);
            vHigh = (vHigh >> 1) ^ (0xe100000000000000UL & reductionMask);
        }

        BinaryPrimitives.WriteUInt64BigEndian(state, zHigh);
        BinaryPrimitives.WriteUInt64BigEndian(state[8..], zLow);
    }

    /// <summary>Byte-oriented reference multiplier retained for randomized differential tests.</summary>
    internal static void GhashBlockReference(Span<byte> state, ReadOnlySpan<byte> h, ReadOnlySpan<byte> block)
    {
        Span<byte> z = stackalloc byte[16];
        Span<byte> v = stackalloc byte[16];
        for (int i = 0; i < 16; i++) { state[i] ^= block[15 - i]; v[i] = h[i]; }
        for (int bit = 0; bit < 128; bit++)
        {
            int mask = -((state[bit >> 3] >> (7 - (bit & 7))) & 1);
            for (int j = 0; j < 16; j++) z[j] ^= (byte)(v[j] & mask);
            int lsb = v[15] & 1;
            for (int j = 15; j > 0; j--) v[j] = (byte)((v[j] >> 1) | ((v[j - 1] & 1) << 7));
            v[0] >>= 1;
            v[0] ^= (byte)(0xe1 & -lsb);
        }
        for (int i = 0; i < 16; i++) state[i] = z[i];
        CryptographicOperations.ZeroMemory(z);
        CryptographicOperations.ZeroMemory(v);
    }

    private static void MultiplyXGhash(ReadOnlySpan<byte> input, Span<byte> output)
    {
        int lsb = input[15] & 1;
        for (int i = 15; i > 0; i--) output[i] = (byte)((input[i] >> 1) | ((input[i - 1] & 1) << 7));
        output[0] = (byte)((input[0] >> 1) ^ (0xe1 & -lsb));
    }

    internal static void CryptCtr(Aes aes, ReadOnlySpan<byte> key, ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> input, Span<byte> output, int counterBatchBlocks = 128)
    {
        const int MaxCounterBatchBlocks = 256;
        if (counterBatchBlocks is < 1 or > MaxCounterBatchBlocks)
            throw new ArgumentOutOfRangeException(nameof(counterBatchBlocks), "CTR batch size must be 1-256 blocks.");
        if (tag.Length != 16)
            throw new ArgumentException("AES-GCM-SIV CTR requires a 16-byte synthetic tag.", nameof(tag));
        if (output.Length < input.Length)
            throw new ArgumentException("CTR output must be at least as long as input.", nameof(output));

        Span<byte> initialCounter = stackalloc byte[16];
        int totalBlocks = (int)(((long)input.Length + 15) / 16);
        int allocatedBatchBlocks = Math.Min(counterBatchBlocks, totalBlocks);
        Span<byte> counters = stackalloc byte[allocatedBatchBlocks * 16];
        Span<byte> stream = stackalloc byte[allocatedBatchBlocks * 16];
        try
        {
            byte[] aesKey = key.ToArray();
            try { aes.Key = aesKey; }
            finally { CryptographicOperations.ZeroMemory(aesKey); }

            tag.CopyTo(initialCounter);
            initialCounter[15] |= 0x80;
            uint counterValue = BinaryPrimitives.ReadUInt32LittleEndian(initialCounter);
            int offset = 0;
            while (offset < input.Length)
            {
                int remaining = input.Length - offset;
                int batchBlocks = Math.Min(counterBatchBlocks, (int)(((long)remaining + 15) / 16));
                int batchBytes = batchBlocks * 16;
                for (int block = 0; block < batchBlocks; block++)
                {
                    Span<byte> counterBlock = counters.Slice(block * 16, 16);
                    initialCounter.CopyTo(counterBlock);
                    BinaryPrimitives.WriteUInt32LittleEndian(counterBlock,
                        unchecked(counterValue + (uint)block));
                }

                aes.EncryptEcb(counters[..batchBytes], stream[..batchBytes], PaddingMode.None);
                int bytesThisBatch = Math.Min(remaining, batchBytes);
                XorInto(input.Slice(offset, bytesThisBatch), stream[..bytesThisBatch], output.Slice(offset, bytesThisBatch));

                offset += bytesThisBatch;
                counterValue = unchecked(counterValue + (uint)batchBlocks);
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(initialCounter);
            CryptographicOperations.ZeroMemory(counters);
            CryptographicOperations.ZeroMemory(stream);
        }
    }

    /// <summary>
    /// destination = a XOR b, using the widest available SIMD registers and then a scalar tail.
    /// It is data-independent: there are no branches on values, only on lengths. Optimization round 13.
    /// </summary>
    internal static void XorInto(ReadOnlySpan<byte> a, ReadOnlySpan<byte> b, Span<byte> destination)
    {
        if (b.Length < a.Length || destination.Length < a.Length)
            throw new ArgumentException("XOR operands must cover the input length.");
        int i = 0;
        int vectorBytes = System.Numerics.Vector<byte>.Count;
        if (System.Numerics.Vector.IsHardwareAccelerated)
        {
            for (; i <= a.Length - vectorBytes; i += vectorBytes)
            {
                var x = new System.Numerics.Vector<byte>(a.Slice(i, vectorBytes));
                var y = new System.Numerics.Vector<byte>(b.Slice(i, vectorBytes));
                (x ^ y).CopyTo(destination.Slice(i, vectorBytes));
            }
        }
        for (; i < a.Length; i++) destination[i] = (byte)(a[i] ^ b[i]);
    }
}

/// <summary>
/// Research-only AQS protocol candidate: transcript/epoch-bound HKDF-SHA-512 key schedule,
/// AES-256-GCM-SIV, and a separate HMAC-SHA-512 envelope commitment. The caller must supply
/// the output of an authenticated, specified KEM protocol; this type does not implement ML-KEM.
/// </summary>
public sealed class AdvancedQuantumCipherStandard
{
    private const int CommitmentTagSize = 32;
    private readonly byte[] _profileLabel;
    private readonly byte[] _aeadKeyInfoLabel;
    private readonly byte[] _commitmentKeyInfoLabel;
    private readonly byte[] _commitmentDomain;
    private readonly HashAlgorithmName _commitmentHash;
    private readonly bool _useKmac;
    // The record-layer extract customization is profile-specific, so two KMAC profiles never derive the same
    // record key from the same inputs. Empty for the HMAC profiles, which do not use it.
    private readonly byte[] _recordExtractCustomization;

    public AdvancedQuantumCipherStandard() : this("AQS-CS-2") { }

    internal AdvancedQuantumCipherStandard(string profileId)
    {
        if (profileId is not ("AQS-CS-2" or "AQS-CS-3" or "AQS-CS-11" or "AQS-CS-12" or "AQS-CS-13" or "AQS-CS-14" or "AQS-CS-15" or "AQS-CS-16" or "AQS-CS-17" or "AQS-CS-18" or "AQS-CS-19" or "AQS-CS-20" or "AQS-CS-21" or "AQS-CS-22"))
            throw new ArgumentOutOfRangeException(nameof(profileId));
        _profileLabel = Encoding.ASCII.GetBytes(profileId);
        _aeadKeyInfoLabel = Encoding.ASCII.GetBytes($"{profileId} record key AES-256-GCM-SIV");
        // CS-13 and later (optimization round 13) use full-length HMAC-SHA-256 for the 256-bit commitment tag:
        // the same tag length and collision bound as truncated HMAC-SHA-512, and faster on SHA-NI hosts.
        bool sha256Commitment = profileId is "AQS-CS-13" or "AQS-CS-14" or "AQS-CS-15" or "AQS-CS-16";
        // CS-17 (Gap B) derives record keys and computes the commitment tag with KMAC256 instead of HMAC-SHA-2,
        // so no AQS profile above the handshake keeps a SHA-2 dependency. The record wire format is unchanged:
        // same nonce, same body, same 32-byte tag in the same position. Only the two functions differ.
        _useKmac = profileId is "AQS-CS-17" or "AQS-CS-18" or "AQS-CS-19" or "AQS-CS-20" or "AQS-CS-21" or "AQS-CS-22";
        _recordExtractCustomization = _useKmac ? Encoding.ASCII.GetBytes($"{profileId} record extract v1") : [];
        _commitmentHash = sha256Commitment ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512;
        _commitmentKeyInfoLabel = Encoding.ASCII.GetBytes(_useKmac
            ? $"{profileId} envelope commitment KMAC256"
            : sha256Commitment
            ? $"{profileId} envelope commitment HMAC-SHA-256"
            : $"{profileId} envelope commitment HMAC-SHA-512");
        _commitmentDomain = Encoding.ASCII.GetBytes($"{profileId} envelope commitment v1");
    }

    public byte[] Seal(ReadOnlySpan<byte> kemSharedSecret, ReadOnlySpan<byte> transcriptHash,
        ulong keyEpoch, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> applicationAad = default)
    {
        ValidateInputs(kemSharedSecret, transcriptHash, nonce, applicationAad.Length);
        DeriveKeys(kemSharedSecret, transcriptHash, keyEpoch, out byte[] aeadKey, out byte[] commitmentKey);
        try { return SealWithKeys(aeadKey, commitmentKey, transcriptHash, keyEpoch, nonce, plaintext, applicationAad); }
        finally
        {
            CryptographicOperations.ZeroMemory(aeadKey);
            CryptographicOperations.ZeroMemory(commitmentKey);
        }
    }

    /// <summary>Seal with caller-held record keys (32-byte AEAD key and 32-byte commitment key).</summary>
    internal byte[] SealWithKeys(ReadOnlySpan<byte> aeadKey, ReadOnlySpan<byte> commitmentKey,
        ReadOnlySpan<byte> transcriptHash, ulong keyEpoch, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> applicationAad)
    {
        ValidateKeyedInputs(aeadKey, commitmentKey, transcriptHash, nonce, applicationAad.Length);
        byte[] aad = BuildAssociatedData(transcriptHash, keyEpoch, applicationAad);
        byte[] aeadBody = [];
        try
        {
            aeadBody = new AqsEncryptor().Seal(aeadKey, nonce, plaintext, aad);
            byte[] result = GC.AllocateUninitializedArray<byte>(checked(aeadBody.Length + CommitmentTagSize));
            aeadBody.CopyTo(result, 0);
            ComputeCommitmentTag(commitmentKey, nonce, aad, aeadBody, result.AsSpan(aeadBody.Length));
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aad);
            CryptographicOperations.ZeroMemory(aeadBody);
        }
    }

    /// <summary>Encrypts and authenticates a record using this explicitly selected profile.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> kemSharedSecret, ReadOnlySpan<byte> transcriptHash,
        ulong keyEpoch, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> applicationAad = default)
        => Seal(kemSharedSecret, transcriptHash, keyEpoch, nonce, plaintext, applicationAad);

    public bool TryOpen(ReadOnlySpan<byte> kemSharedSecret, ReadOnlySpan<byte> transcriptHash,
        ulong keyEpoch, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> envelope,
        Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> applicationAad = default)
    {
        bytesWritten = 0;
        destination.Clear();
        ValidateInputs(kemSharedSecret, transcriptHash, nonce, applicationAad.Length);
        if (envelope.Length < 16 + CommitmentTagSize) return false;
        DeriveKeys(kemSharedSecret, transcriptHash, keyEpoch, out byte[] aeadKey, out byte[] commitmentKey);
        try
        {
            return TryOpenWithKeys(aeadKey, commitmentKey, transcriptHash, keyEpoch, nonce, envelope,
                destination, out bytesWritten, applicationAad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aeadKey);
            CryptographicOperations.ZeroMemory(commitmentKey);
        }
    }

    /// <summary>Verify the commitment tag, then AEAD-open, with caller-held record keys.</summary>
    internal bool TryOpenWithKeys(ReadOnlySpan<byte> aeadKey, ReadOnlySpan<byte> commitmentKey,
        ReadOnlySpan<byte> transcriptHash, ulong keyEpoch, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> envelope,
        Span<byte> destination, out int bytesWritten, ReadOnlySpan<byte> applicationAad)
    {
        bytesWritten = 0;
        destination.Clear();
        ValidateKeyedInputs(aeadKey, commitmentKey, transcriptHash, nonce, applicationAad.Length);
        if (envelope.Length < 16 + CommitmentTagSize) return false;
        int aeadBodyLength = envelope.Length - CommitmentTagSize;
        ReadOnlySpan<byte> aeadBody = envelope[..aeadBodyLength];
        ReadOnlySpan<byte> suppliedCommitmentTag = envelope[aeadBodyLength..];
        byte[] aad = BuildAssociatedData(transcriptHash, keyEpoch, applicationAad);
        Span<byte> expectedCommitmentTag = stackalloc byte[CommitmentTagSize];
        try
        {
            ComputeCommitmentTag(commitmentKey, nonce, aad, aeadBody, expectedCommitmentTag);
            if (!CryptographicOperations.FixedTimeEquals(expectedCommitmentTag, suppliedCommitmentTag)) return false;
            return new System.Aqs.Provider.AqsDecryptor().TryOpen(
                aeadKey, nonce, aeadBody, destination, out bytesWritten, aad);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(aad);
            CryptographicOperations.ZeroMemory(expectedCommitmentTag);
        }
    }

    private static void ValidateKeyedInputs(ReadOnlySpan<byte> aeadKey, ReadOnlySpan<byte> commitmentKey,
        ReadOnlySpan<byte> transcriptHash, ReadOnlySpan<byte> nonce, int aadLength)
    {
        if (aeadKey.Length != 32 || commitmentKey.Length != 32) throw new ArgumentException("Record keys must be 32 bytes.");
        if (transcriptHash.Length != 64) throw new ArgumentException("Transcript hash must be 64 bytes (SHA-512).", nameof(transcriptHash));
        if (nonce.Length != 12) throw new ArgumentException("AES-GCM-SIV requires a 12-byte nonce.", nameof(nonce));
        if (aadLength > int.MaxValue - 89) throw new ArgumentOutOfRangeException(nameof(aadLength));
    }

    /// <summary>Derives the record AEAD and commitment keys for a traffic key (spec section 6.1).</summary>
    internal void DeriveRecordKeys(ReadOnlySpan<byte> trafficKey, ReadOnlySpan<byte> transcriptHash, ulong epoch,
        out byte[] aeadKey, out byte[] commitmentKey) => DeriveKeys(trafficKey, transcriptHash, epoch, out aeadKey, out commitmentKey);

    private static void ValidateInputs(ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> transcriptHash,
        ReadOnlySpan<byte> nonce, int aadLength)
    {
        if (sharedSecret.Length < 32) throw new ArgumentException("KEM shared secret must contain at least 32 bytes.", nameof(sharedSecret));
        if (transcriptHash.Length != 64) throw new ArgumentException("Transcript hash must be 64 bytes (SHA-512).", nameof(transcriptHash));
        if (nonce.Length != 12) throw new ArgumentException("AES-GCM-SIV requires a 12-byte nonce.", nameof(nonce));
        if (aadLength > int.MaxValue - 89) throw new ArgumentOutOfRangeException(nameof(aadLength));
    }

    private void DeriveKeys(ReadOnlySpan<byte> sharedSecret, ReadOnlySpan<byte> transcriptHash,
        ulong epoch, out byte[] aeadKey, out byte[] commitmentKey)
    {
        byte[] prk = _useKmac
            ? Kmac256.HashData(transcriptHash, sharedSecret, 64, _recordExtractCustomization)
            : HMACSHA512.HashData(transcriptHash, sharedSecret);
        try
        {
            aeadKey = ExpandKey(prk, _aeadKeyInfoLabel, epoch);
            commitmentKey = ExpandKey(prk, _commitmentKeyInfoLabel, epoch);
        }
        finally { CryptographicOperations.ZeroMemory(prk); }
    }



    private byte[] ExpandKey(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> label, ulong epoch)
    {
        if (_useKmac)
        {
            Span<byte> epochBytes = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64BigEndian(epochBytes, epoch);
            return Kmac256.HashData(prk, epochBytes, 32, label);
        }
        return ExpandKeyHmac(prk, label, epoch);
    }

    private static byte[] ExpandKeyHmac(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> label, ulong epoch)
    {
        byte[] info = GC.AllocateUninitializedArray<byte>(checked(label.Length + sizeof(ulong) + 1));
        label.CopyTo(info);
        BinaryPrimitives.WriteUInt64BigEndian(info.AsSpan(label.Length), epoch);
        info[^1] = 1;
        byte[] block = HMACSHA512.HashData(prk, info);
        byte[] key = block[..32];
        CryptographicOperations.ZeroMemory(info);
        CryptographicOperations.ZeroMemory(block);
        return key;
    }

    private void ComputeCommitmentTag(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> aad, ReadOnlySpan<byte> aeadBody, Span<byte> destination)
    {
        Span<byte> length = stackalloc byte[sizeof(ulong)];
        if (_useKmac)
        {
            using var kmac = new Kmac256(key, _commitmentDomain);
            kmac.AppendData(nonce);
            BinaryPrimitives.WriteUInt64BigEndian(length, checked((ulong)aad.Length));
            kmac.AppendData(length);
            kmac.AppendData(aad);
            BinaryPrimitives.WriteUInt64BigEndian(length, checked((ulong)aeadBody.Length));
            kmac.AppendData(length);
            kmac.AppendData(aeadBody);
            byte[] kmacTag = kmac.GetHashAndReset(CommitmentTagSize);
            kmacTag.CopyTo(destination);
            CryptographicOperations.ZeroMemory(kmacTag);
            CryptographicOperations.ZeroMemory(length);
            return;
        }
        using IncrementalHash hmac = IncrementalHash.CreateHMAC(_commitmentHash, key);
        hmac.AppendData(_commitmentDomain);
        hmac.AppendData(nonce);
        BinaryPrimitives.WriteUInt64BigEndian(length, checked((ulong)aad.Length));
        hmac.AppendData(length);
        hmac.AppendData(aad);
        BinaryPrimitives.WriteUInt64BigEndian(length, checked((ulong)aeadBody.Length));
        hmac.AppendData(length);
        hmac.AppendData(aeadBody);
        byte[] fullTag = hmac.GetHashAndReset();
        fullTag.AsSpan(0, CommitmentTagSize).CopyTo(destination);
        CryptographicOperations.ZeroMemory(fullTag);
        CryptographicOperations.ZeroMemory(length);
    }

    private byte[] BuildAssociatedData(ReadOnlySpan<byte> transcriptHash, ulong epoch, ReadOnlySpan<byte> applicationAad)
    {
        byte[] aad = GC.AllocateUninitializedArray<byte>(checked(_profileLabel.Length + transcriptHash.Length + sizeof(ulong) + sizeof(ulong) + applicationAad.Length));
        int offset = 0;
        _profileLabel.CopyTo(aad, offset); offset += _profileLabel.Length;
        transcriptHash.CopyTo(aad.AsSpan(offset)); offset += transcriptHash.Length;
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(offset), epoch); offset += sizeof(ulong);
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(offset), checked((ulong)applicationAad.Length)); offset += sizeof(ulong);
        applicationAad.CopyTo(aad.AsSpan(offset));
        return aad;
    }
}

/// <summary>Versioned research envelope for AQS-CS-2.</summary>
/// <remarks>This is an Advanced Quantum-Safe Cryptography protocol composition, not a proven novel block/stream cipher.</remarks>
public sealed class AqsCipher
{
    private static readonly byte[] Magic = "AQSC"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private const int FixedHeaderLength = 93;
    private const int MaxKeyIdBytes = 128;
    private readonly AdvancedQuantumCipherStandard _candidate;
    private readonly byte _profileMarker;

    public AqsCipher() : this(2) { }

    internal AqsCipher(byte profileMarker)
    {
        if (profileMarker is not (2 or 3 or 11 or 12 or 13 or 14 or 15 or 16 or 17 or 18 or 19 or 20 or 21 or 22)) throw new ArgumentOutOfRangeException(nameof(profileMarker));
        _profileMarker = profileMarker;
        _candidate = new AdvancedQuantumCipherStandard($"AQS-CS-{profileMarker}");
    }

    internal AdvancedQuantumCipherStandard Candidate => _candidate;

    /// <summary>Seals with record keys already derived for the current traffic-key generation.</summary>
    internal byte[] SealWithKeys(ReadOnlySpan<byte> aeadKey, ReadOnlySpan<byte> commitmentKey, string keyId, ulong keyEpoch,
        ReadOnlySpan<byte> transcriptHash, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        byte[] keyIdBytes = StrictUtf8.GetBytes(keyId);
        if (keyIdBytes.Length is 0 or > MaxKeyIdBytes) throw new ArgumentOutOfRangeException(nameof(keyId), "Key ID must encode to 1-128 UTF-8 bytes.");
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] header = BuildHeader(keyIdBytes, keyEpoch, transcriptHash, nonce, _profileMarker);
        byte[] boundAad = JoinAad(header, applicationAad);
        try
        {
            byte[] body = _candidate.SealWithKeys(aeadKey, commitmentKey, transcriptHash, keyEpoch, nonce, plaintext, boundAad);
            byte[] envelope = GC.AllocateUninitializedArray<byte>(checked(header.Length + body.Length));
            header.CopyTo(envelope, 0);
            body.CopyTo(envelope, header.Length);
            CryptographicOperations.ZeroMemory(body);
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(boundAad);
        }
    }

    public byte[] Seal(ReadOnlySpan<byte> kemSharedSecret, string keyId, ulong keyEpoch,
        ReadOnlySpan<byte> transcriptHash, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        byte[] keyIdBytes = StrictUtf8.GetBytes(keyId);
        if (keyIdBytes.Length is 0 or > MaxKeyIdBytes) throw new ArgumentOutOfRangeException(nameof(keyId), "Key ID must encode to 1-128 UTF-8 bytes.");
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] header = BuildHeader(keyIdBytes, keyEpoch, transcriptHash, nonce, _profileMarker);
        byte[] boundAad = JoinAad(header, applicationAad);
        try
        {
            byte[] body = _candidate.Seal(kemSharedSecret, transcriptHash, keyEpoch, nonce, plaintext, boundAad);
            byte[] envelope = GC.AllocateUninitializedArray<byte>(checked(header.Length + body.Length));
            header.CopyTo(envelope, 0);
            body.CopyTo(envelope, header.Length);
            CryptographicOperations.ZeroMemory(body);
            return envelope;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(nonce);
            CryptographicOperations.ZeroMemory(boundAad);
        }
    }

    /// <summary>Encrypts plaintext and returns its versioned authenticated envelope.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> kemSharedSecret, string keyId, ulong keyEpoch,
        ReadOnlySpan<byte> transcriptHash, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
        => Seal(kemSharedSecret, keyId, keyEpoch, transcriptHash, plaintext, applicationAad);

    internal static bool TryParseHeader(ReadOnlySpan<byte> envelope, byte expectedProfileMarker,
        string expectedKeyId, ulong expectedEpoch,
        ReadOnlySpan<byte> expectedTranscriptHash, out int headerLength, out ReadOnlySpan<byte> nonce)
    {
        headerLength = 0;
        nonce = default;
        if (envelope.Length < FixedHeaderLength + 16 + 32 || expectedTranscriptHash.Length != 64) return false;
        if (!envelope[..4].SequenceEqual(Magic) || envelope[4] != 1 || envelope[5] != 0 || envelope[6] != expectedProfileMarker) return false;
        ulong epoch = BinaryPrimitives.ReadUInt64BigEndian(envelope[7..15]);
        int keyIdLength = BinaryPrimitives.ReadUInt16BigEndian(envelope[15..17]);
        if (keyIdLength is 0 or > MaxKeyIdBytes) return false;
        int actualHeaderLength = checked(FixedHeaderLength + keyIdLength);
        if (envelope.Length < actualHeaderLength + 16 + 32) return false;
        byte[] expectedId = StrictUtf8.GetBytes(expectedKeyId);
        try
        {
            if (epoch != expectedEpoch || expectedId.Length != keyIdLength ||
                !CryptographicOperations.FixedTimeEquals(envelope.Slice(17, keyIdLength), expectedId)) return false;
        }
        finally { CryptographicOperations.ZeroMemory(expectedId); }
        int nonceOffset = 17 + keyIdLength;
        if (!CryptographicOperations.FixedTimeEquals(envelope.Slice(nonceOffset + 12, 64), expectedTranscriptHash)) return false;
        headerLength = actualHeaderLength;
        nonce = envelope.Slice(nonceOffset, 12);
        return true;
    }

    internal static byte[] JoinAad(ReadOnlySpan<byte> header, ReadOnlySpan<byte> applicationAad)
    {
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(header.Length + sizeof(ulong) + applicationAad.Length));
        header.CopyTo(result);
        BinaryPrimitives.WriteUInt64BigEndian(result.AsSpan(header.Length), checked((ulong)applicationAad.Length));
        applicationAad.CopyTo(result.AsSpan(header.Length + sizeof(ulong)));
        return result;
    }

    private static byte[] BuildHeader(ReadOnlySpan<byte> keyId, ulong epoch, ReadOnlySpan<byte> transcriptHash,
        ReadOnlySpan<byte> nonce, byte profileMarker)
    {
        if (transcriptHash.Length != 64) throw new ArgumentException("Transcript hash must be 64 bytes (SHA-512).", nameof(transcriptHash));
        byte[] header = GC.AllocateUninitializedArray<byte>(checked(FixedHeaderLength + keyId.Length));
        Magic.CopyTo(header, 0);
        header[4] = 1;
        header[5] = 0;
        header[6] = profileMarker;
        BinaryPrimitives.WriteUInt64BigEndian(header.AsSpan(7), epoch);
        BinaryPrimitives.WriteUInt16BigEndian(header.AsSpan(15), checked((ushort)keyId.Length));
        keyId.CopyTo(header.AsSpan(17));
        int nonceOffset = 17 + keyId.Length;
        nonce.CopyTo(header.AsSpan(nonceOffset));
        transcriptHash.CopyTo(header.AsSpan(nonceOffset + 12));
        return header;
    }
}

/// <summary>Canonical AQS-CS-3 offer containing an ephemeral P-256 public key and ML-KEM-768 ciphertext.</summary>
public sealed class AqsCs3Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH3"u8;
    private readonly byte[] _classicalPublicKey;
    private readonly byte[] _mlKemCiphertext;

    internal AqsCs3Offer(byte[] classicalPublicKey, byte[] mlKemCiphertext)
    {
        _classicalPublicKey = classicalPublicKey;
        _mlKemCiphertext = mlKemCiphertext;
    }

    public byte[] Export()
    {
        byte[] encoded = GC.AllocateUninitializedArray<byte>(checked(10 + _classicalPublicKey.Length + _mlKemCiphertext.Length));
        Magic.CopyTo(encoded);
        encoded[4] = 1;
        encoded[5] = 1; // Suite 1: P-256 ECDH + ML-KEM-768.
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(6), checked((ushort)_classicalPublicKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(8), checked((ushort)_mlKemCiphertext.Length));
        _classicalPublicKey.CopyTo(encoded, 10);
        _mlKemCiphertext.CopyTo(encoded, 10 + _classicalPublicKey.Length);
        return encoded;
    }

    public static AqsCs3Offer Import(ReadOnlySpan<byte> encoded)
    {
        const int headerLength = 10;
        if (encoded.Length < headerLength || !encoded[..4].SequenceEqual(Magic) || encoded[4] != 1 || encoded[5] != 1)
            throw new CryptographicException("Invalid AQS-CS-3 offer header or suite.");
        int classicalLength = BinaryPrimitives.ReadUInt16BigEndian(encoded[6..8]);
        int kemLength = BinaryPrimitives.ReadUInt16BigEndian(encoded[8..10]);
        if (classicalLength is < 32 or > 512 || kemLength != MLKemAlgorithm.MLKem768.CiphertextSizeInBytes ||
            encoded.Length != headerLength + classicalLength + kemLength)
            throw new CryptographicException("Invalid AQS-CS-3 offer lengths.");
        return new AqsCs3Offer(encoded.Slice(headerLength, classicalLength).ToArray(),
            encoded.Slice(headerLength + classicalLength, kemLength).ToArray());
    }

    internal ReadOnlySpan<byte> ClassicalPublicKey => _classicalPublicKey;
    internal ReadOnlySpan<byte> MlKemCiphertext => _mlKemCiphertext;
}

/// <summary>
/// Client half of the AQS-CS-3 hybrid key establishment. Peer identity and server public-key
/// authentication must be established by the caller before this API is used.
/// </summary>
public sealed class AqsCs3ClientHandshake : IDisposable
{
    private readonly byte[] _clientToServerRoot;
    private readonly byte[] _serverToClientRoot;
    private readonly byte[] _clientConfirmationKey;
    private readonly byte[] _serverConfirmationKey;
    private readonly byte[] _transcriptHash;
    private readonly ulong _epoch;
    private bool _disposed;

    private AqsCs3ClientHandshake(byte[] clientToServerRoot, byte[] serverToClientRoot,
        byte[] clientConfirmationKey,
        byte[] serverConfirmationKey, byte[] transcriptHash, ulong epoch, byte[] offer)
    {
        _clientToServerRoot = clientToServerRoot;
        _serverToClientRoot = serverToClientRoot;
        _clientConfirmationKey = clientConfirmationKey;
        _serverConfirmationKey = serverConfirmationKey;
        _transcriptHash = transcriptHash;
        _epoch = epoch;
        Offer = offer;
    }

    public byte[] Offer { get; }

    public static AqsCs3ClientHandshake Start(ReadOnlySpan<byte> serverMlKem768Spki,
        ReadOnlySpan<byte> serverP256Spki, ReadOnlySpan<byte> protocolContext, ulong epoch = 1)
    {
        AqsCs3KeySchedule.ValidateContext(protocolContext);
        AqsCs3KeySchedule.ValidateServerPublicKeySizes(serverMlKem768Spki, serverP256Spki);
        if (!MLKem.IsSupported) throw new PlatformNotSupportedException("The .NET provider does not support ML-KEM.");

#pragma warning disable SYSLIB5006 // .NET marks ML-KEM SPKI import/export as evaluation APIs.
        using MLKem serverKem = MLKem.ImportSubjectPublicKeyInfo(serverMlKem768Spki);
#pragma warning restore SYSLIB5006
        if (serverKem.Algorithm != MLKemAlgorithm.MLKem768)
            throw new CryptographicException("AQS-CS-3 requires ML-KEM-768.");
        using ECDiffieHellman serverClassical = ECDiffieHellman.Create();
        serverClassical.ImportSubjectPublicKeyInfo(serverP256Spki, out int classicalBytesRead);
        if (classicalBytesRead != serverP256Spki.Length || !AqsCs3KeySchedule.IsP256(serverClassical))
            throw new CryptographicException("AQS-CS-3 requires a canonical P-256 server public key.");

        using ECDiffieHellman clientClassical = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] clientClassicalSpki = clientClassical.ExportSubjectPublicKeyInfo();
        byte[] kemCiphertext = new byte[MLKemAlgorithm.MLKem768.CiphertextSizeInBytes];
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[]? transcriptHash = null;
        AqsCs3KeySet? keys = null;
        try
        {
            serverKem.Encapsulate(kemCiphertext, kemSecret);
            classicalSecret = clientClassical.DeriveRawSecretAgreement(serverClassical.PublicKey);
            var offer = new AqsCs3Offer(clientClassicalSpki, kemCiphertext);
            byte[] offerEncoding = offer.Export();
            transcriptHash = AqsCs3KeySchedule.ComputeTranscriptHash(
                protocolContext, serverMlKem768Spki, serverP256Spki, offerEncoding);
            keys = AqsCs3KeySchedule.Derive(kemSecret, classicalSecret, transcriptHash, epoch);
            CryptographicOperations.ZeroMemory(offerEncoding);
            return new AqsCs3ClientHandshake(keys.ClientToServerRoot, keys.ServerToClientRoot,
                keys.ClientConfirmationKey, keys.ServerConfirmationKey, transcriptHash, epoch, offer.Export());
        }
        catch
        {
            if (transcriptHash is not null) CryptographicOperations.ZeroMemory(transcriptHash);
            keys?.Clear();
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
            CryptographicOperations.ZeroMemory(kemCiphertext);
        }
    }

    public byte[] CreateClientConfirmation()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        return AqsCs3KeySchedule.Confirmation(_clientConfirmationKey, "client", _transcriptHash);
    }

    public AqsCs3Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] expected = AqsCs3KeySchedule.Confirmation(_serverConfirmationKey, "server", _transcriptHash);
        try
        {
            if (serverConfirmation.Length != expected.Length ||
                !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-3 server key confirmation failed.");
            var session = new AqsCs3Session(_clientToServerRoot, _serverToClientRoot,
                _transcriptHash, _epoch, isClient: true);
            Dispose();
            return session;
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_clientToServerRoot);
        CryptographicOperations.ZeroMemory(_serverToClientRoot);
        CryptographicOperations.ZeroMemory(_clientConfirmationKey);
        CryptographicOperations.ZeroMemory(_serverConfirmationKey);
        CryptographicOperations.ZeroMemory(_transcriptHash);
    }
}

/// <summary>Server result after client key confirmation has succeeded.</summary>
public sealed class AqsCs3ServerAcceptance : IDisposable
{
    internal AqsCs3ServerAcceptance(AqsCs3Session session, byte[] confirmation)
    {
        Session = session;
        ServerConfirmation = confirmation;
    }

    public AqsCs3Session Session { get; }
    public byte[] ServerConfirmation { get; }
    public void Dispose() => Session.Dispose();
}

/// <summary>Server half of the AQS-CS-3 hybrid key establishment.</summary>
public static class AqsCs3ServerHandshake
{
    public static AqsCs3ServerAcceptance Accept(MLKem serverMlKem768Key,
        ECDiffieHellman serverP256Key, ReadOnlySpan<byte> serverMlKem768Spki,
        ReadOnlySpan<byte> serverP256Spki, ReadOnlySpan<byte> encodedOffer,
        ReadOnlySpan<byte> protocolContext, ReadOnlySpan<byte> clientConfirmation, ulong epoch = 1)
    {
        ArgumentNullException.ThrowIfNull(serverMlKem768Key);
        ArgumentNullException.ThrowIfNull(serverP256Key);
        AqsCs3KeySchedule.ValidateContext(protocolContext);
        AqsCs3KeySchedule.ValidateServerPublicKeySizes(serverMlKem768Spki, serverP256Spki);
        if (!MLKem.IsSupported || serverMlKem768Key.Algorithm != MLKemAlgorithm.MLKem768 ||
            !AqsCs3KeySchedule.IsP256(serverP256Key))
            throw new CryptographicException("AQS-CS-3 requires supported ML-KEM-768 and P-256 keys.");

#pragma warning disable SYSLIB5006 // .NET marks ML-KEM SPKI import/export as evaluation APIs.
        byte[] actualKemSpki = serverMlKem768Key.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] actualClassicalSpki = serverP256Key.ExportSubjectPublicKeyInfo();
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(actualKemSpki, serverMlKem768Spki) ||
                !CryptographicOperations.FixedTimeEquals(actualClassicalSpki, serverP256Spki))
                throw new CryptographicException("AQS-CS-3 server public keys do not match the private keys.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actualKemSpki);
            CryptographicOperations.ZeroMemory(actualClassicalSpki);
        }

        AqsCs3Offer offer = AqsCs3Offer.Import(encodedOffer);
        using ECDiffieHellman clientClassical = ECDiffieHellman.Create();
        clientClassical.ImportSubjectPublicKeyInfo(offer.ClassicalPublicKey, out int clientKeyBytesRead);
        if (clientKeyBytesRead != offer.ClassicalPublicKey.Length || !AqsCs3KeySchedule.IsP256(clientClassical))
            throw new CryptographicException("AQS-CS-3 offer does not contain a canonical P-256 public key.");

        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[] transcriptHash = AqsCs3KeySchedule.ComputeTranscriptHash(
            protocolContext, serverMlKem768Spki, serverP256Spki, encodedOffer);
        AqsCs3KeySet? keys = null;
        try
        {
            serverMlKem768Key.Decapsulate(offer.MlKemCiphertext, kemSecret);
            classicalSecret = serverP256Key.DeriveRawSecretAgreement(clientClassical.PublicKey);
            keys = AqsCs3KeySchedule.Derive(kemSecret, classicalSecret, transcriptHash, epoch);
            byte[] expectedClient = AqsCs3KeySchedule.Confirmation(keys.ClientConfirmationKey, "client", transcriptHash);
            try
            {
                if (clientConfirmation.Length != expectedClient.Length ||
                    !CryptographicOperations.FixedTimeEquals(expectedClient, clientConfirmation))
                    throw new CryptographicException("AQS-CS-3 client key confirmation failed.");
            }
            finally { CryptographicOperations.ZeroMemory(expectedClient); }

            byte[] serverConfirmation = AqsCs3KeySchedule.Confirmation(keys.ServerConfirmationKey, "server", transcriptHash);
            var session = new AqsCs3Session(keys.ClientToServerRoot, keys.ServerToClientRoot,
                transcriptHash, epoch, isClient: false);
            keys.Clear();
            return new AqsCs3ServerAcceptance(session, serverConfirmation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
            CryptographicOperations.ZeroMemory(transcriptHash);
            keys?.Clear();
        }
    }
}

/// <summary>Authenticated record context for a completed AQS-CS-3 hybrid handshake.</summary>
public sealed class AqsCs3Session : IDisposable
{
    private readonly object _sync = new();
    private readonly byte[] _clientToServerRoot;
    private readonly byte[] _serverToClientRoot;
    private readonly byte[] _transcriptHash;
    private readonly ulong _epoch;
    private readonly bool _isClient;
    private readonly AqsCipher _encryptor;
    private readonly System.Aqs.Provider.AqsEnvelopeDecryptor _decryptor;
    private bool _disposed;

    internal AqsCs3Session(ReadOnlySpan<byte> clientToServerRoot, ReadOnlySpan<byte> serverToClientRoot,
        ReadOnlySpan<byte> transcriptHash, ulong epoch, bool isClient, byte profileMarker = 3)
    {
        _clientToServerRoot = clientToServerRoot.ToArray();
        _serverToClientRoot = serverToClientRoot.ToArray();
        _transcriptHash = transcriptHash.ToArray();
        _epoch = epoch;
        _isClient = isClient;
        _encryptor = new AqsCipher(profileMarker);
        _decryptor = new System.Aqs.Provider.AqsEnvelopeDecryptor(profileMarker);
    }

    public byte[] Seal(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ReadOnlySpan<byte> sendKey = _isClient ? _clientToServerRoot : _serverToClientRoot;
            return _encryptor.Seal(sendKey, keyId, _epoch, _transcriptHash, plaintext, applicationAad);
        }
    }

    /// <summary>Encrypts and authenticates a session record.</summary>
    public byte[] Encrypt(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
        => Seal(keyId, plaintext, applicationAad);

    public bool TryOpen(string expectedKeyId, ReadOnlySpan<byte> envelope, Span<byte> destination,
        out int bytesWritten, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ReadOnlySpan<byte> receiveKey = _isClient ? _serverToClientRoot : _clientToServerRoot;
            return _decryptor.TryOpen(receiveKey, expectedKeyId, _epoch,
                _transcriptHash, envelope, destination, out bytesWritten, applicationAad);
        }
    }

    /// <summary>Authenticates then decrypts a record, throwing if verification fails.</summary>
    public byte[] Decrypt(string expectedKeyId, ReadOnlySpan<byte> envelope,
        ReadOnlySpan<byte> applicationAad = default)
    {
        byte[] staging = GC.AllocateUninitializedArray<byte>(envelope.Length);
        try
        {
            if (!TryOpen(expectedKeyId, envelope, staging, out int written, applicationAad))
                throw new CryptographicException("AQS record authentication failed.");
            return staging.AsSpan(0, written).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(staging); }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            CryptographicOperations.ZeroMemory(_clientToServerRoot);
            CryptographicOperations.ZeroMemory(_serverToClientRoot);
            CryptographicOperations.ZeroMemory(_transcriptHash);
        }
    }
}

/// <summary>
/// AQS-CS-4 ordered-record layer. It requires exactly the next sequence number per direction,
/// binds that number and framing header into the underlying authenticated record AAD, and never
/// wraps sequence numbers. A new CS-3 handshake/session is required after process/session loss.
/// </summary>
public sealed class AqsCs4Session : IDisposable
{
    private const int FrameHeaderSize = 12;
    public const int MaximumRecordPlaintextLength = 16 * 1024 * 1024;
    public const int MaximumApplicationAadLength = 65_520;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQF4"u8;
    private readonly object _sync = new();
    private readonly AqsCs3Session _session;
    private ulong _sendSequence;
    private ulong _receiveSequence;
    private bool _sendExhausted;
    private bool _receiveExhausted;
    private bool _disposed;

    /// <summary>Wraps a completed CS-3 session. Ownership transfers to this CS-4 wrapper.</summary>
    public AqsCs4Session(AqsCs3Session establishedSession) =>
        _session = establishedSession ?? throw new ArgumentNullException(nameof(establishedSession));

    /// <summary>Returns AQF4 || uint64_be(sequence) || authenticated CS-3 record.</summary>
    public byte[] Seal(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            ValidateRecordLengths(plaintext.Length, applicationAad.Length);
            if (_sendExhausted) throw new CryptographicException("AQS-CS-4 send sequence exhausted; establish a new session.");
            Span<byte> frameHeader = stackalloc byte[FrameHeaderSize];
            FrameMagic.CopyTo(frameHeader);
            BinaryPrimitives.WriteUInt64BigEndian(frameHeader[4..], _sendSequence);
            byte[] boundAad = BuildBoundAad(frameHeader, applicationAad);
            try
            {
                byte[] inner = _session.Seal(keyId, plaintext, boundAad);
                byte[] frame = GC.AllocateUninitializedArray<byte>(checked(FrameHeaderSize + inner.Length));
                frameHeader.CopyTo(frame);
                inner.CopyTo(frame, FrameHeaderSize);
                CryptographicOperations.ZeroMemory(inner);
                AdvanceSendSequence();
                return frame;
            }
            finally { CryptographicOperations.ZeroMemory(boundAad); }
        }
    }

    /// <summary>Encrypts and authenticates a framed session record.</summary>
    public byte[] Encrypt(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
        => Seal(keyId, plaintext, applicationAad);

    /// <summary>Opens only the exact next record. Replay, reordering, and changed sequence headers fail closed.</summary>
    public bool TryOpen(string expectedKeyId, ReadOnlySpan<byte> frame, Span<byte> destination,
        out int bytesWritten, ReadOnlySpan<byte> applicationAad = default)
    {
        bytesWritten = 0;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (applicationAad.Length > MaximumApplicationAadLength || frame.Length > MaximumFrameLength)
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }
            if (_receiveExhausted || frame.Length <= FrameHeaderSize ||
                !frame[..4].SequenceEqual(FrameMagic) ||
                BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(4, sizeof(ulong))) != _receiveSequence)
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }

            byte[] boundAad = BuildBoundAad(frame[..FrameHeaderSize], applicationAad);
            try
            {
                if (!_session.TryOpen(expectedKeyId, frame[FrameHeaderSize..], destination,
                    out bytesWritten, boundAad)) return false;
                if (_receiveSequence == ulong.MaxValue) _receiveExhausted = true;
                else _receiveSequence++;
                return true;
            }
            finally { CryptographicOperations.ZeroMemory(boundAad); }
        }
    }

    /// <summary>Authenticates then decrypts the next framed record, throwing on invalid input.</summary>
    public byte[] Decrypt(string expectedKeyId, ReadOnlySpan<byte> frame,
        ReadOnlySpan<byte> applicationAad = default)
    {
        if (applicationAad.Length > MaximumApplicationAadLength || frame.Length > MaximumFrameLength)
            throw new CryptographicException("AQS record exceeds the CS-4 record/AAD limit.");
        byte[] staging = GC.AllocateUninitializedArray<byte>(frame.Length);
        try
        {
            if (!TryOpen(expectedKeyId, frame, staging, out int written, applicationAad))
                throw new CryptographicException("AQS record authentication or sequence validation failed.");
            return staging.AsSpan(0, written).ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(staging); }
    }

    public void Dispose()
    {
        lock (_sync)
        {
            if (_disposed) return;
            _disposed = true;
            _session.Dispose();
        }
    }

    private void AdvanceSendSequence()
    {
        if (_sendSequence == ulong.MaxValue) _sendExhausted = true;
        else _sendSequence++;
    }

    private static byte[] BuildBoundAad(ReadOnlySpan<byte> frameHeader, ReadOnlySpan<byte> applicationAad)
    {
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(FrameHeaderSize + sizeof(uint) + applicationAad.Length));
        frameHeader.CopyTo(result);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(FrameHeaderSize), checked((uint)applicationAad.Length));
        applicationAad.CopyTo(result.AsSpan(FrameHeaderSize + sizeof(uint)));
        return result;
    }

    private static void ValidateRecordLengths(int plaintextLength, int applicationAadLength)
    {
        if (plaintextLength is < 0 or > MaximumRecordPlaintextLength)
            throw new ArgumentOutOfRangeException(nameof(plaintextLength), "AQS record plaintext exceeds 16 MiB.");
        if (applicationAadLength is < 0 or > MaximumApplicationAadLength)
            throw new ArgumentOutOfRangeException(nameof(applicationAadLength), "AQS application AAD exceeds 65,520 bytes.");
    }
}

/// <summary>Authenticated AQS-CS-5 client handshake using an externally trusted ML-DSA-65 server key.</summary>
public sealed class AqsCs5ClientHandshake : IDisposable
{
    private readonly AqsCs3ClientHandshake _inner;
    private readonly byte[] _expectedServerMldsaSpki;
    private readonly byte[] _serverMlKemSpki;
    private readonly byte[] _serverP256Spki;
    private readonly byte[] _protocolContext;
    private bool _serverAuthenticated;
    private bool _disposed;

    private AqsCs5ClientHandshake(AqsCs3ClientHandshake inner, ReadOnlySpan<byte> expectedServerMldsaSpki,
        ReadOnlySpan<byte> serverMlKemSpki, ReadOnlySpan<byte> serverP256Spki, ReadOnlySpan<byte> protocolContext)
    {
        _inner = inner;
        _expectedServerMldsaSpki = expectedServerMldsaSpki.ToArray();
        _serverMlKemSpki = serverMlKemSpki.ToArray();
        _serverP256Spki = serverP256Spki.ToArray();
        _protocolContext = protocolContext.ToArray();
    }

    public byte[] Offer => _inner.Offer.ToArray();

    public static AqsCs5ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa65Spki,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> protocolContext, ulong epoch = 1)
    {
        AqsCs5Signature.ValidateProviderAndKeySize(trustedServerMldsa65Spki);
        AqsCs3ClientHandshake inner = AqsCs3ClientHandshake.Start(
            serverMlKem768Spki, serverP256Spki, protocolContext, epoch);
        return new AqsCs5ClientHandshake(inner, trustedServerMldsa65Spki,
            serverMlKem768Spki, serverP256Spki, protocolContext);
    }

    /// <summary>Verifies the pinned ML-DSA-65 key's signature over the complete CS-3 transcript.</summary>
    public byte[] VerifyServerAndCreateClientConfirmation(ReadOnlySpan<byte> serverSignature)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI import as evaluation-purpose API.
        using MLDsa serverKey = MLDsa.ImportSubjectPublicKeyInfo(_expectedServerMldsaSpki);
#pragma warning restore SYSLIB5006
        if (serverKey.Algorithm != MLDsaAlgorithm.MLDsa65)
            throw new CryptographicException("AQS-CS-5 requires an ML-DSA-65 authentication key.");
        byte[] transcriptHash = AqsCs3KeySchedule.ComputeTranscriptHash(
            _protocolContext, _serverMlKemSpki, _serverP256Spki, _inner.Offer);
        byte[] signedMessage = AqsCs5Signature.BuildSignedMessage(transcriptHash);
        try
        {
            if (!serverKey.VerifyData(signedMessage, serverSignature, []))
                throw new CryptographicException("AQS-CS-5 server authentication failed.");
            _serverAuthenticated = true;
            return _inner.CreateClientConfirmation();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(transcriptHash);
            CryptographicOperations.ZeroMemory(signedMessage);
        }
    }

    public AqsCs4Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_serverAuthenticated) throw new CryptographicException("AQS-CS-5 server identity must be verified first.");
        return new AqsCs4Session(_inner.Complete(serverConfirmation));
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _inner.Dispose();
        CryptographicOperations.ZeroMemory(_expectedServerMldsaSpki);
        CryptographicOperations.ZeroMemory(_serverMlKemSpki);
        CryptographicOperations.ZeroMemory(_serverP256Spki);
        CryptographicOperations.ZeroMemory(_protocolContext);
    }
}

/// <summary>Server signing and acceptance operations for AQS-CS-5.</summary>
public static class AqsCs5ServerHandshake
{
    public static byte[] CreateAuthenticationSignature(MLDsa serverMldsa65PrivateKey,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, ReadOnlySpan<byte> protocolContext)
    {
        ArgumentNullException.ThrowIfNull(serverMldsa65PrivateKey);
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI export as evaluation-purpose API.
        byte[] serverAuthSpki = serverMldsa65PrivateKey.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        try { AqsCs5Signature.ValidateProviderAndKeySize(serverAuthSpki); }
        finally { CryptographicOperations.ZeroMemory(serverAuthSpki); }
        if (serverMldsa65PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa65)
            throw new CryptographicException("AQS-CS-5 requires an ML-DSA-65 authentication key.");
        AqsCs3KeySchedule.ValidateContext(protocolContext);
        _ = AqsCs3Offer.Import(offer);
        byte[] transcriptHash = AqsCs3KeySchedule.ComputeTranscriptHash(
            protocolContext, serverMlKem768Spki, serverP256Spki, offer);
        byte[] signedMessage = AqsCs5Signature.BuildSignedMessage(transcriptHash);
        try { return serverMldsa65PrivateKey.SignData(signedMessage, []); }
        finally
        {
            CryptographicOperations.ZeroMemory(transcriptHash);
            CryptographicOperations.ZeroMemory(signedMessage);
        }
    }

    public static AqsCs5ServerAcceptance Accept(MLKem serverMlKem768Key, ECDiffieHellman serverP256Key,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, ReadOnlySpan<byte> protocolContext,
        ReadOnlySpan<byte> clientConfirmation, ulong epoch = 1)
    {
        AqsCs3ServerAcceptance inner = AqsCs3ServerHandshake.Accept(serverMlKem768Key, serverP256Key,
            serverMlKem768Spki, serverP256Spki, offer, protocolContext, clientConfirmation, epoch);
        return new AqsCs5ServerAcceptance(new AqsCs4Session(inner.Session), inner.ServerConfirmation.ToArray());
    }
}

public sealed class AqsCs5ServerAcceptance(AqsCs4Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs4Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

internal static class AqsCs5Signature
{
    internal static void ValidateProviderAndKeySize(ReadOnlySpan<byte> publicKeySpki)
    {
        if (!MLDsa.IsSupported) throw new PlatformNotSupportedException("The .NET provider does not support ML-DSA.");
        if (publicKeySpki.Length is < 64 or > 8192)
            throw new CryptographicException("AQS-CS-5 ML-DSA-65 public-key encoding length is invalid.");
    }

    internal static byte[] BuildSignedMessage(ReadOnlySpan<byte> transcriptHash)
    {
        ReadOnlySpan<byte> domain = "AQS-CS-5 server authentication ML-DSA-65 v1"u8;
        byte[] message = GC.AllocateUninitializedArray<byte>(checked(domain.Length + transcriptHash.Length));
        domain.CopyTo(message);
        transcriptHash.CopyTo(message.AsSpan(domain.Length));
        return message;
    }
}

/// <summary>Client half of AQS-CS-6 mutual ML-DSA-65 transcript authentication.</summary>
public sealed class AqsCs6ClientHandshake : IDisposable
{
    private readonly AqsCs5ClientHandshake _inner;
    private readonly byte[] _serverMlKemSpki;
    private readonly byte[] _serverP256Spki;
    private readonly byte[] _protocolContext;
    private bool _clientProofCreated;
    private bool _disposed;

    private AqsCs6ClientHandshake(AqsCs5ClientHandshake inner, ReadOnlySpan<byte> serverMlKemSpki,
        ReadOnlySpan<byte> serverP256Spki, ReadOnlySpan<byte> protocolContext)
    {
        _inner = inner;
        _serverMlKemSpki = serverMlKemSpki.ToArray();
        _serverP256Spki = serverP256Spki.ToArray();
        _protocolContext = protocolContext.ToArray();
    }

    public byte[] Offer => _inner.Offer;

    public static AqsCs6ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa65Spki,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> protocolContext, ulong epoch = 1) =>
        new(AqsCs5ClientHandshake.Start(trustedServerMldsa65Spki, serverMlKem768Spki,
                serverP256Spki, protocolContext, epoch),
            serverMlKem768Spki, serverP256Spki, protocolContext);

    /// <summary>Checks server authentication, then signs the same transcript with the client's ML-DSA-65 key.</summary>
    public AqsCs6ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverSignature,
        MLDsa clientMldsa65PrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientMldsa65PrivateKey);
        if (_clientProofCreated) throw new InvalidOperationException("AQS-CS-6 client proof was already created.");
        if (clientMldsa65PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa65)
            throw new CryptographicException("AQS-CS-6 requires an ML-DSA-65 client authentication key.");

        byte[] confirmation = _inner.VerifyServerAndCreateClientConfirmation(serverSignature);
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI export as evaluation-purpose API.
        byte[] clientAuthSpki = clientMldsa65PrivateKey.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] transcriptHash = AqsCs3KeySchedule.ComputeTranscriptHash(
            _protocolContext, _serverMlKemSpki, _serverP256Spki, _inner.Offer);
        byte[] signedMessage = AqsCs6Signature.BuildClientMessage(clientAuthSpki, transcriptHash);
        try
        {
            byte[] signature = clientMldsa65PrivateKey.SignData(signedMessage, []);
            _clientProofCreated = true;
            return new AqsCs6ClientProof(clientAuthSpki.ToArray(), signature, confirmation);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(confirmation);
            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientAuthSpki);
            CryptographicOperations.ZeroMemory(transcriptHash);
            CryptographicOperations.ZeroMemory(signedMessage);
        }
    }

    public AqsCs4Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_clientProofCreated) throw new CryptographicException("AQS-CS-6 client authentication must complete first.");
        return _inner.Complete(serverConfirmation);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _inner.Dispose();
        CryptographicOperations.ZeroMemory(_serverMlKemSpki);
        CryptographicOperations.ZeroMemory(_serverP256Spki);
        CryptographicOperations.ZeroMemory(_protocolContext);
    }
}

public sealed class AqsCs6ClientProof(byte[] clientAuthenticationSpki, byte[] clientSignature,
    byte[] clientConfirmation) : IDisposable
{
    public byte[] ClientAuthenticationSpki { get; } = clientAuthenticationSpki;
    public byte[] ClientSignature { get; } = clientSignature;
    public byte[] ClientConfirmation { get; } = clientConfirmation;

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ClientAuthenticationSpki);
        CryptographicOperations.ZeroMemory(ClientSignature);
        CryptographicOperations.ZeroMemory(ClientConfirmation);
    }
}

/// <summary>Server verifies an independently trusted client key before accepting the CS-3 key confirmation.</summary>
public static class AqsCs6ServerHandshake
{
    public static AqsCs6ServerAcceptance Accept(MLKem serverMlKem768Key, ECDiffieHellman serverP256Key,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, ReadOnlySpan<byte> protocolContext,
        ReadOnlySpan<byte> trustedClientMldsa65Spki, ReadOnlySpan<byte> clientSignature,
        ReadOnlySpan<byte> clientConfirmation, ulong epoch = 1)
    {
        AqsCs5Signature.ValidateProviderAndKeySize(trustedClientMldsa65Spki);
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI import as evaluation-purpose API.
        using MLDsa clientKey = MLDsa.ImportSubjectPublicKeyInfo(trustedClientMldsa65Spki);
#pragma warning restore SYSLIB5006
        if (clientKey.Algorithm != MLDsaAlgorithm.MLDsa65)
            throw new CryptographicException("AQS-CS-6 requires an ML-DSA-65 client authentication key.");
        AqsCs3KeySchedule.ValidateContext(protocolContext);
        byte[] transcriptHash = AqsCs3KeySchedule.ComputeTranscriptHash(
            protocolContext, serverMlKem768Spki, serverP256Spki, offer);
        byte[] signedMessage = AqsCs6Signature.BuildClientMessage(trustedClientMldsa65Spki, transcriptHash);
        try
        {
            if (!clientKey.VerifyData(signedMessage, clientSignature, []))
                throw new CryptographicException("AQS-CS-6 client authentication failed.");
        }
        finally
        {
            CryptographicOperations.ZeroMemory(transcriptHash);
            CryptographicOperations.ZeroMemory(signedMessage);
        }

        AqsCs5ServerAcceptance accepted = AqsCs5ServerHandshake.Accept(serverMlKem768Key, serverP256Key,
            serverMlKem768Spki, serverP256Spki, offer, protocolContext, clientConfirmation, epoch);
        return new AqsCs6ServerAcceptance(accepted.Session, accepted.ServerConfirmation.ToArray());
    }
}

public sealed class AqsCs6ServerAcceptance(AqsCs4Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs4Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

internal static class AqsCs6Signature
{
    internal static byte[] BuildClientMessage(ReadOnlySpan<byte> clientAuthSpki, ReadOnlySpan<byte> transcriptHash)
    {
        ReadOnlySpan<byte> domain = "AQS-CS-6 client authentication ML-DSA-65 v1"u8;
        byte[] keyId = SHA512.HashData(clientAuthSpki);
        byte[] message = GC.AllocateUninitializedArray<byte>(checked(domain.Length + sizeof(uint) + keyId.Length + transcriptHash.Length));
        domain.CopyTo(message);
        BinaryPrimitives.WriteUInt32BigEndian(message.AsSpan(domain.Length), checked((uint)keyId.Length));
        keyId.CopyTo(message, domain.Length + sizeof(uint));
        transcriptHash.CopyTo(message.AsSpan(domain.Length + sizeof(uint) + keyId.Length));
        CryptographicOperations.ZeroMemory(keyId);
        return message;
    }
}

/// <summary>
/// Canonical CS-7 handshake context. The context is authenticated by both CS-6 signatures and
/// key confirmation. The server must issue a fresh unpredictable challenge and retain its state
/// in the replay store until it is consumed or expires.
/// </summary>
public sealed class AqsCs7HandshakeContext
{
    private const int FixedHeaderSize = 65;
    private const int ChallengeLength = 32;
    private const long MaximumLifetimeSeconds = 300;
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private readonly byte[] _challenge;
    private readonly byte[] _clientIdentity;
    private readonly byte[] _serverIdentity;

    private AqsCs7HandshakeContext(string clientIdentity, string serverIdentity, ReadOnlySpan<byte> challenge,
        ulong epoch, long issuedAt, long expiresAt)
    {
        ValidateIdentity(clientIdentity, nameof(clientIdentity));
        ValidateIdentity(serverIdentity, nameof(serverIdentity));
        if (challenge.Length != ChallengeLength)
            throw new ArgumentException("AQS-CS-7 challenges must be exactly 32 bytes.", nameof(challenge));
        if (epoch == 0) throw new ArgumentOutOfRangeException(nameof(epoch), "AQS-CS-7 epoch must be nonzero.");
        if (issuedAt < 0 || expiresAt <= issuedAt || expiresAt - issuedAt > MaximumLifetimeSeconds)
            throw new ArgumentOutOfRangeException(nameof(expiresAt), "AQS-CS-7 challenge lifetime must be 1-300 seconds.");

        ClientIdentity = clientIdentity;
        ServerIdentity = serverIdentity;
        Epoch = epoch;
        IssuedAtUtc = DateTimeOffset.FromUnixTimeSeconds(issuedAt);
        ExpiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(expiresAt);
        _challenge = challenge.ToArray();
        _clientIdentity = StrictUtf8.GetBytes(clientIdentity);
        _serverIdentity = StrictUtf8.GetBytes(serverIdentity);
        if (_clientIdentity.Length > ushort.MaxValue || _serverIdentity.Length > ushort.MaxValue)
            throw new ArgumentOutOfRangeException(nameof(clientIdentity), "UTF-8 identity fields must fit in uint16 lengths.");
    }

    public string ClientIdentity { get; }
    public string ServerIdentity { get; }
    public ulong Epoch { get; }
    public DateTimeOffset IssuedAtUtc { get; }
    public DateTimeOffset ExpiresAtUtc { get; }
    public byte[] Challenge => _challenge.ToArray();

    /// <summary>Exports the canonical AQS7 context bytes for transport to the peer.</summary>
    public byte[] Export() => ToProtocolContext();

    /// <summary>Creates a fresh server challenge. The caller still must register it with its replay store.</summary>
    public static AqsCs7HandshakeContext Create(string clientIdentity, string serverIdentity,
        ulong epoch, TimeSpan? lifetime = null)
    {
        TimeSpan actualLifetime = lifetime ?? TimeSpan.FromMinutes(2);
        if (actualLifetime <= TimeSpan.Zero || actualLifetime > TimeSpan.FromSeconds(MaximumLifetimeSeconds))
            throw new ArgumentOutOfRangeException(nameof(lifetime), "Challenge lifetime must be greater than zero and at most five minutes.");
        long issuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        long expiresAt = checked(issuedAt + (long)Math.Ceiling(actualLifetime.TotalSeconds));
        byte[] challenge = RandomNumberGenerator.GetBytes(ChallengeLength);
        try { return new AqsCs7HandshakeContext(clientIdentity, serverIdentity, challenge, epoch, issuedAt, expiresAt); }
        finally { CryptographicOperations.ZeroMemory(challenge); }
    }

    /// <summary>Parses the exact canonical AQS7 v1 wire context; unknown versions and trailing bytes fail.</summary>
    public static AqsCs7HandshakeContext Parse(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length < FixedHeaderSize || !encoded[..4].SequenceEqual("AQS7"u8) || encoded[4] != 1)
            throw new CryptographicException("AQS-CS-7 context header or version is invalid.");
        ulong epoch = BinaryPrimitives.ReadUInt64BigEndian(encoded[5..13]);
        long issuedAt = BinaryPrimitives.ReadInt64BigEndian(encoded[13..21]);
        long expiresAt = BinaryPrimitives.ReadInt64BigEndian(encoded[21..29]);
        ReadOnlySpan<byte> challenge = encoded.Slice(29, ChallengeLength);
        int clientLength = BinaryPrimitives.ReadUInt16BigEndian(encoded[61..63]);
        int serverLength = BinaryPrimitives.ReadUInt16BigEndian(encoded[63..65]);
        if (clientLength is 0 or > 512 || serverLength is 0 or > 512 ||
            encoded.Length != FixedHeaderSize + clientLength + serverLength)
            throw new CryptographicException("AQS-CS-7 identity lengths are invalid.");

        try
        {
            string client = StrictUtf8.GetString(encoded.Slice(FixedHeaderSize, clientLength));
            string server = StrictUtf8.GetString(encoded.Slice(FixedHeaderSize + clientLength, serverLength));
            var context = new AqsCs7HandshakeContext(client, server, challenge, epoch, issuedAt, expiresAt);
            byte[] canonical = context.ToProtocolContext();
            try
            {
                if (!CryptographicOperations.FixedTimeEquals(canonical, encoded))
                    throw new CryptographicException("AQS-CS-7 context encoding is not canonical.");
            }
            finally { CryptographicOperations.ZeroMemory(canonical); }
            return context;
        }
        catch (ArgumentException ex)
        {
            throw new CryptographicException("AQS-CS-7 context fields are invalid.", ex);
        }
    }

    /// <summary>
    /// Returns the canonical context bytes to send to the peer and bind into CS-6 signatures,
    /// transcript hash, key confirmation, and record key schedule.
    /// </summary>
    public byte[] ToProtocolContext()
    {
        byte[] encoded = GC.AllocateUninitializedArray<byte>(checked(FixedHeaderSize + _clientIdentity.Length + _serverIdentity.Length));
        "AQS7"u8.CopyTo(encoded);
        encoded[4] = 1;
        BinaryPrimitives.WriteUInt64BigEndian(encoded.AsSpan(5), Epoch);
        BinaryPrimitives.WriteInt64BigEndian(encoded.AsSpan(13), IssuedAtUtc.ToUnixTimeSeconds());
        BinaryPrimitives.WriteInt64BigEndian(encoded.AsSpan(21), ExpiresAtUtc.ToUnixTimeSeconds());
        _challenge.CopyTo(encoded, 29);
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(61), checked((ushort)_clientIdentity.Length));
        BinaryPrimitives.WriteUInt16BigEndian(encoded.AsSpan(63), checked((ushort)_serverIdentity.Length));
        _clientIdentity.CopyTo(encoded, FixedHeaderSize);
        _serverIdentity.CopyTo(encoded, FixedHeaderSize + _clientIdentity.Length);
        return encoded;
    }

    internal bool IsAcceptableAt(DateTimeOffset nowUtc)
    {
        long now = nowUtc.ToUniversalTime().ToUnixTimeSeconds();
        return now >= IssuedAtUtc.ToUnixTimeSeconds() - 30 && now < ExpiresAtUtc.ToUnixTimeSeconds();
    }

    private static void ValidateIdentity(string identity, string parameterName)
    {
        ArgumentNullException.ThrowIfNull(identity, parameterName);
        if (identity.Length == 0 || !identity.IsNormalized(NormalizationForm.FormC))
            throw new ArgumentException("Identity must be nonempty UTF-8 text in Unicode NFC form.", parameterName);
        int byteLength = StrictUtf8.GetByteCount(identity);
        if (byteLength is 0 or > 512)
            throw new ArgumentOutOfRangeException(parameterName, "UTF-8 identity must be 1-512 bytes.");
    }
}

/// <summary>
/// Atomic challenge lifecycle contract. Before sending a context, the server MUST durably issue it
/// with <see cref="TryIssue"/>. During acceptance, production implementations MUST verify the exact
/// issued context is unexpired and not consumed, then durably claim its challenge in one transaction
/// shared by every accepting server. Challenges are globally one-use, even if a caller presents the
/// same challenge with altered context. Implementations should use an authoritative backend clock
/// rather than trusting caller time after clock rollback. A process-local cache is insufficient after
/// restart/failover.
/// </summary>
public interface IAqsCs7ReplayStore
{
    /// <summary>Atomically records a newly issued context before it is sent to the client.</summary>
    bool TryIssue(AqsCs7HandshakeContext context);

    /// <summary>Atomically verifies exact issuance/freshness and consumes the challenge once.</summary>
    bool TryConsume(AqsCs7HandshakeContext context);
}

/// <summary>Client half of CS-7: typed identity/epoch/freshness context around the CS-6 handshake.</summary>
public sealed class AqsCs7ClientHandshake : IDisposable
{
    private readonly AqsCs6ClientHandshake _inner;
    private readonly AqsCs7HandshakeContext _context;
    private bool _proofCreated;
    private bool _disposed;

    private AqsCs7ClientHandshake(AqsCs6ClientHandshake inner, AqsCs7HandshakeContext context)
    {
        _inner = inner;
        _context = context;
    }

    public byte[] Offer => _inner.Offer;

    public static AqsCs7ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa65Spki,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        byte[] encodedContext = context.ToProtocolContext();
        try
        {
            AqsCs6ClientHandshake inner = AqsCs6ClientHandshake.Start(trustedServerMldsa65Spki,
                serverMlKem768Spki, serverP256Spki, encodedContext, context.Epoch);
            return new AqsCs7ClientHandshake(inner, context);
        }
        finally { CryptographicOperations.ZeroMemory(encodedContext); }
    }

    public AqsCs7ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverSignature,
        MLDsa clientMldsa65PrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_proofCreated) throw new InvalidOperationException("AQS-CS-7 client proof was already created.");
        AqsCs6ClientProof proof = _inner.VerifyServerAndCreateClientProof(serverSignature, clientMldsa65PrivateKey);
        try
        {
            _proofCreated = true;
            return new AqsCs7ClientProof(_context.ToProtocolContext(), proof);
        }
        catch
        {
            proof.Dispose();
            throw;
        }
    }

    public AqsCs4Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_proofCreated) throw new CryptographicException("AQS-CS-7 client proof must be created first.");
        return _inner.Complete(serverConfirmation);
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _inner.Dispose();
    }
}

/// <summary>Client proof carrying the exact canonical context that was signed by CS-6.</summary>
public sealed class AqsCs7ClientProof(byte[] protocolContext, AqsCs6ClientProof proof) : IDisposable
{
    public byte[] ProtocolContext { get; } = protocolContext;
    public byte[] ClientAuthenticationSpki => proof.ClientAuthenticationSpki;
    public byte[] ClientSignature => proof.ClientSignature;
    public byte[] ClientConfirmation => proof.ClientConfirmation;

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ProtocolContext);
        proof.Dispose();
    }
}

/// <summary>Server CS-7 acceptance: verify context and CS-6 authentication, then atomically consume the challenge.</summary>
public static class AqsCs7ServerHandshake
{
    public static AqsCs7ServerAcceptance Accept(MLKem serverMlKem768Key, ECDiffieHellman serverP256Key,
        ReadOnlySpan<byte> serverMlKem768Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, AqsCs7HandshakeContext expectedContext,
        ReadOnlySpan<byte> trustedClientMldsa65Spki, AqsCs7ClientProof proof,
        IAqsCs7ReplayStore replayStore)
    {
        ArgumentNullException.ThrowIfNull(expectedContext);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        if (!expectedContext.IsAcceptableAt(nowUtc))
            throw new CryptographicException("AQS-CS-7 challenge is not yet valid or has expired.");

        byte[] expectedBytes = expectedContext.ToProtocolContext();
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(expectedBytes, proof.ProtocolContext))
                throw new CryptographicException("AQS-CS-7 context does not match the server-issued challenge.");
        }
        finally { CryptographicOperations.ZeroMemory(expectedBytes); }

        AqsCs6ServerAcceptance accepted = AqsCs6ServerHandshake.Accept(serverMlKem768Key, serverP256Key,
            serverMlKem768Spki, serverP256Spki, offer, proof.ProtocolContext,
            trustedClientMldsa65Spki, proof.ClientSignature, proof.ClientConfirmation, expectedContext.Epoch);
        try
        {
            if (!replayStore.TryConsume(expectedContext))
                throw new CryptographicException("AQS-CS-7 challenge was unknown, expired, or already consumed.");
            return new AqsCs7ServerAcceptance(accepted.Session, accepted.ServerConfirmation.ToArray());
        }
        catch
        {
            accepted.Dispose();
            throw;
        }
    }
}

public sealed class AqsCs7ServerAcceptance(AqsCs4Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs4Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

/// <summary>Canonical CS-11 offer: P-256 ECDH plus ML-KEM-1024, with an explicit suite byte.</summary>
public sealed class AqsCs11Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH11"u8;
    private readonly byte[] _p256Spki;
    private readonly byte[] _kemCiphertext;

    internal AqsCs11Offer(byte[] p256Spki, byte[] kemCiphertext)
    {
        _p256Spki = p256Spki;
        _kemCiphertext = kemCiphertext;
    }

    public byte[] Export()
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(11 + _p256Spki.Length + _kemCiphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 11; // Exact suite: ML-KEM-1024 + P-256. No fallback identifier is accepted.
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)_p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)_kemCiphertext.Length));
        _p256Spki.CopyTo(bytes, 11);
        _kemCiphertext.CopyTo(bytes, 11 + _p256Spki.Length);
        return bytes;
    }

    internal static AqsCs11Offer Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 11 || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 11)
            throw new CryptographicException("AQS-CS-11 offer has an invalid header or suite; downgrade is rejected.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[7..9]);
        int kemLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[9..11]);
        if (p256Length is < 32 or > 512 || kemLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            bytes.Length != 11 + p256Length + kemLength)
            throw new CryptographicException("AQS-CS-11 offer lengths do not match ML-KEM-1024.");
        return new AqsCs11Offer(bytes.Slice(11, p256Length).ToArray(), bytes.Slice(11 + p256Length, kemLength).ToArray());
    }

    internal ReadOnlySpan<byte> P256Spki => _p256Spki;
    internal ReadOnlySpan<byte> KemCiphertext => _kemCiphertext;
}

/// <summary>
/// Entry point for establishing new AQS sessions. The default new-session profile is CS-16: ephemeral
/// ephemeral ML-KEM-1024 and P-256 key agreement with forward secrecy, a dual-PRF extract over the KEM and ECDH
/// secrets plus a cross-session continuity chain and an optional external PSK, mutual ML-DSA-87 authentication,
/// CS-13 healing key updates, a key-committing record layer, enforced per-phase usage limits, and a key exporter.
/// No method takes a downgrade or fallback parameter. Earlier profiles are separate and never negotiated:
/// CS-15 starts through <see cref="AqsCs15ClientHandshake.Start"/>, CS-14 through
/// <see cref="AqsCs14ClientHandshake.Start"/>, CS-13 through
/// <see cref="AqsCs13ClientHandshake.Start"/>, CS-12 through <see cref="AqsCs12ClientHandshake.Start"/>,
/// and CS-11 through the four-argument overload below.
/// Legacy record reading remains a separate, explicit operation through profile-specific APIs.
/// </summary>
public static class AqsSessionBootstrap
{
    public const string DefaultNewSessionProfile = "AQS-CS-17";

    /// <summary>
    /// Starts a CS-17 client handshake (default profile for new sessions). Pass the continuity chain stored for
    /// this server to get cross-session strengthening; pass null to run stateless, which matches CS-14.
    /// <para>
    /// CS-17 is the only profile that depends on a third-party cryptographic library, for X448 and HQC-256.
    /// A deployment that will not take that dependency should call <c>AqsCs16ClientHandshake.Start</c>, which
    /// has the same signature with CS-16 types and uses only the .NET base class library.
    /// </para>
    /// </summary>
    public static AqsCs17ClientHandshake StartClient(ReadOnlySpan<byte> trustedServerMldsa87Spki,
        ReadOnlySpan<byte> clientMldsa87Spki, AqsCs7HandshakeContext context,
        AqsCs17ContinuityChain? chain = null, AqsCs17Psk? psk = null)
        => AqsCs17ClientHandshake.Start(trustedServerMldsa87Spki, clientMldsa87Spki, context, chain, psk);

    /// <summary>Explicitly starts a CS-11 client handshake (AQS-SPEC-CS11-001 v1.1).</summary>
    /// <remarks>
    /// <para><b>Legacy write path.</b> This profile is retained for reading existing sessions and for peers
    /// that have not migrated; it is not removed, because its vectors, its decryptors and its downgrade-rejection
    /// tests are the evidence that the current profiles are sound, and because an envelope written under it must
    /// stay readable. Starting a <i>new</i> session under it is what is being retired. Use
    /// <c>AqsSessionBootstrap.StartClient</c> (AQS-CS-17) or <c>AqsCs16ClientHandshake.Start</c> (AQS-CS-16,
    /// base-class-library only) instead. Server-side entry points are deliberately left without this warning so a
    /// server can keep answering unmigrated clients during a migration.</para>
    /// </remarks>
    [Obsolete("AQS-CS-11 is legacy for new sessions. Read paths and servers are unaffected; start new sessions with AqsSessionBootstrap.StartClient (AQS-CS-17) or AqsCs16ClientHandshake.Start (AQS-CS-16, BCL-only). Suppress AQSLEGACY only where a legacy peer must be reached.", false, DiagnosticId = "AQSLEGACY")]
    public static AqsCs11ClientHandshake StartClient(ReadOnlySpan<byte> trustedServerMldsa87Spki,
        ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        AqsCs7HandshakeContext context)
        => AqsCs11ClientHandshake.Start(trustedServerMldsa87Spki, serverMlKem1024Spki,
            serverP256Spki, context);
}

/// <summary>CS-11 client handshake. It accepts only ML-KEM-1024 and ML-DSA-87 keys.</summary>
public sealed class AqsCs11ClientHandshake : IDisposable
{
    private readonly byte[] _serverMldsa87Spki;
    private readonly byte[] _serverKemSpki;
    private readonly byte[] _serverP256Spki;
    private readonly byte[] _context;
    private readonly byte[] _transcript;
    private readonly byte[] _c2s;
    private readonly byte[] _s2c;
    private readonly byte[] _clientConfirmKey;
    private readonly byte[] _serverConfirmKey;
    private readonly ulong _epoch;
    private bool _serverAuthenticated;
    private bool _disposed;

    private AqsCs11ClientHandshake(byte[] serverMldsa87Spki, byte[] serverKemSpki, byte[] serverP256Spki,
        byte[] context, byte[] transcript, AqsCs11KeySet keys, ulong epoch, byte[] offer)
    {
        _serverMldsa87Spki = serverMldsa87Spki;
        _serverKemSpki = serverKemSpki;
        _serverP256Spki = serverP256Spki;
        _context = context;
        _transcript = transcript;
        _c2s = keys.C2S;
        _s2c = keys.S2C;
        _clientConfirmKey = keys.ClientConfirm;
        _serverConfirmKey = keys.ServerConfirm;
        _epoch = epoch;
        Offer = offer;
    }

    public byte[] Offer { get; }

    /// <remarks>
    /// <para><b>Legacy write path.</b> This profile is retained for reading existing sessions and for peers
    /// that have not migrated; it is not removed, because its vectors, its decryptors and its downgrade-rejection
    /// tests are the evidence that the current profiles are sound, and because an envelope written under it must
    /// stay readable. Starting a <i>new</i> session under it is what is being retired. Use
    /// <c>AqsSessionBootstrap.StartClient</c> (AQS-CS-17) or <c>AqsCs16ClientHandshake.Start</c> (AQS-CS-16,
    /// base-class-library only) instead. Server-side entry points are deliberately left without this warning so a
    /// server can keep answering unmigrated clients during a migration.</para>
    /// </remarks>
    [Obsolete("AQS-CS-11 is legacy for new sessions. Read paths and servers are unaffected; start new sessions with AqsSessionBootstrap.StartClient (AQS-CS-17) or AqsCs16ClientHandshake.Start (AQS-CS-16, BCL-only). Suppress AQSLEGACY only where a legacy peer must be reached.", false, DiagnosticId = "AQSLEGACY")]
    public static AqsCs11ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa87Spki,
        ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        AqsCs11Validation.ValidateMldsa87Spki(trustedServerMldsa87Spki);
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-11 server public-key encoding length is invalid.");

#pragma warning disable SYSLIB5006
        using MLKem kem = MLKem.ImportSubjectPublicKeyInfo(serverMlKem1024Spki);
#pragma warning restore SYSLIB5006
        if (kem.Algorithm != MLKemAlgorithm.MLKem1024)
            throw new CryptographicException("AQS-CS-11 requires ML-KEM-1024; downgrade is rejected.");
        using ECDiffieHellman serverP256 = ECDiffieHellman.Create();
        serverP256.ImportSubjectPublicKeyInfo(serverP256Spki, out int read);
        if (read != serverP256Spki.Length || !AqsCs3KeySchedule.IsP256(serverP256))
            throw new CryptographicException("AQS-CS-11 requires a canonical P-256 server key.");

        using ECDiffieHellman clientP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] clientP256Spki = clientP256.ExportSubjectPublicKeyInfo();
        byte[] kemCiphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[] contextBytes = context.ToProtocolContext();
        byte[]? transcript = null;
        AqsCs11KeySet? keys = null;
        try
        {
            kem.Encapsulate(kemCiphertext, kemSecret);
            classicalSecret = clientP256.DeriveRawSecretAgreement(serverP256.PublicKey);
            byte[] offer = new AqsCs11Offer(clientP256Spki, kemCiphertext).Export();
            transcript = AqsCs11KeySchedule.Transcript(contextBytes, serverMlKem1024Spki, serverP256Spki, offer);
            keys = AqsCs11KeySchedule.Derive(kemSecret, classicalSecret, transcript, context.Epoch);
            var result = new AqsCs11ClientHandshake(trustedServerMldsa87Spki.ToArray(), serverMlKem1024Spki.ToArray(),
                serverP256Spki.ToArray(), contextBytes, transcript, keys, context.Epoch, offer);
            keys = null;
            contextBytes = [];
            transcript = null;
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kemCiphertext);
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
            CryptographicOperations.ZeroMemory(clientP256Spki);
            CryptographicOperations.ZeroMemory(contextBytes);
            if (transcript is not null) CryptographicOperations.ZeroMemory(transcript);
            keys?.Clear();
        }
    }

    public AqsCs11ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverSignature,
        MLDsa clientMldsa87PrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientMldsa87PrivateKey);
        if (_serverAuthenticated) throw new InvalidOperationException("AQS-CS-11 server was already authenticated.");
        if (clientMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-11 requires ML-DSA-87 client authentication.");
#pragma warning disable SYSLIB5006
        using MLDsa serverKey = MLDsa.ImportSubjectPublicKeyInfo(_serverMldsa87Spki);
#pragma warning restore SYSLIB5006
        if (serverKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-11 requires ML-DSA-87 server authentication.");
        byte[] serverMessage = AqsCs11KeySchedule.SignatureMessage("server", _transcript);
        byte[] clientMessage = AqsCs11KeySchedule.SignatureMessage("client", _transcript);
        try
        {
            if (!serverKey.VerifyData(serverMessage, serverSignature, []))
                throw new CryptographicException("AQS-CS-11 server authentication failed.");
            _serverAuthenticated = true;
            byte[] clientSignature = clientMldsa87PrivateKey.SignData(clientMessage, []);
            byte[] confirmation = AqsCs11KeySchedule.Confirmation(_clientConfirmKey, "client", _transcript);
            return new AqsCs11ClientProof(_context.ToArray(), clientSignature, confirmation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(serverMessage);
            CryptographicOperations.ZeroMemory(clientMessage);
        }
    }

    public byte[] CreateClientConfirmation()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_serverAuthenticated) throw new CryptographicException("Authenticate the CS-11 server first.");
        return AqsCs11KeySchedule.Confirmation(_clientConfirmKey, "client", _transcript);
    }

    public AqsCs4Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_serverAuthenticated) throw new CryptographicException("Authenticate the CS-11 server first.");
        byte[] expected = AqsCs11KeySchedule.Confirmation(_serverConfirmKey, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-11 server key confirmation failed.");
            var session = new AqsCs4Session(new AqsCs3Session(_c2s, _s2c, _transcript, _epoch, true, 11));
            Dispose();
            return session;
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_serverMldsa87Spki);
        CryptographicOperations.ZeroMemory(_serverKemSpki);
        CryptographicOperations.ZeroMemory(_serverP256Spki);
        CryptographicOperations.ZeroMemory(_context);
        CryptographicOperations.ZeroMemory(_transcript);
        CryptographicOperations.ZeroMemory(_c2s);
        CryptographicOperations.ZeroMemory(_s2c);
        CryptographicOperations.ZeroMemory(_clientConfirmKey);
        CryptographicOperations.ZeroMemory(_serverConfirmKey);
    }
}

public sealed class AqsCs11ClientProof(byte[] protocolContext, byte[] signature, byte[] confirmation) : IDisposable
{
    public byte[] ProtocolContext { get; } = protocolContext;
    public byte[] Signature { get; } = signature;
    public byte[] Confirmation { get; } = confirmation;
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ProtocolContext);
        CryptographicOperations.ZeroMemory(Signature);
        CryptographicOperations.ZeroMemory(Confirmation);
    }
}

public sealed class AqsCs11ServerAcceptance(AqsCs4Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs4Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

/// <summary>CS-11 server operations; the API only accepts the exact 1024/87 suite.</summary>
public static class AqsCs11ServerHandshake
{
    public static byte[] CreateServerSignature(MLDsa serverMldsa87PrivateKey,
        ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(serverMldsa87PrivateKey);
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (serverMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-11 requires ML-DSA-87 server authentication.");
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-11 server public-key encoding length is invalid.");
        _ = AqsCs11Offer.Import(offer);
        byte[] contextBytes = context.ToProtocolContext();
        byte[] transcript = AqsCs11KeySchedule.Transcript(contextBytes, serverMlKem1024Spki, serverP256Spki, offer);
        byte[] message = AqsCs11KeySchedule.SignatureMessage("server", transcript);
        try { return serverMldsa87PrivateKey.SignData(message, []); }
        finally
        {
            CryptographicOperations.ZeroMemory(contextBytes);
            CryptographicOperations.ZeroMemory(transcript);
            CryptographicOperations.ZeroMemory(message);
        }
    }

    public static AqsCs11ServerAcceptance Accept(MLKem serverMlKem1024Key, ECDiffieHellman serverP256Key,
        ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext expectedContext,
        ReadOnlySpan<byte> trustedClientMldsa87Spki, AqsCs11ClientProof proof,
        IAqsCs7ReplayStore replayStore)
    {
        ArgumentNullException.ThrowIfNull(serverMlKem1024Key);
        ArgumentNullException.ThrowIfNull(serverP256Key);
        ArgumentNullException.ThrowIfNull(expectedContext);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        AqsCs11Validation.RequireProviders();
        if (serverMlKem1024Key.Algorithm != MLKemAlgorithm.MLKem1024 || !AqsCs3KeySchedule.IsP256(serverP256Key))
            throw new CryptographicException("AQS-CS-11 requires ML-KEM-1024 and P-256 keys; downgrade is rejected.");
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-11 server public-key encoding length is invalid.");
        if (!expectedContext.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-11 challenge is invalid or expired.");
        AqsCs11Validation.ValidateMldsa87Spki(trustedClientMldsa87Spki);
        AqsCs11Offer offer = AqsCs11Offer.Import(offerBytes);
        using ECDiffieHellman clientP256 = ECDiffieHellman.Create();
        clientP256.ImportSubjectPublicKeyInfo(offer.P256Spki, out int read);
        if (read != offer.P256Spki.Length || !AqsCs3KeySchedule.IsP256(clientP256))
            throw new CryptographicException("AQS-CS-11 offer contains an invalid P-256 key.");

#pragma warning disable SYSLIB5006
        byte[] actualKemSpki = serverMlKem1024Key.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] actualP256Spki = serverP256Key.ExportSubjectPublicKeyInfo();
        byte[] expectedContextBytes = expectedContext.ToProtocolContext();
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[]? transcript = null;
        AqsCs11KeySet? keys = null;
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(actualKemSpki, serverMlKem1024Spki) ||
                !CryptographicOperations.FixedTimeEquals(actualP256Spki, serverP256Spki) ||
                !CryptographicOperations.FixedTimeEquals(expectedContextBytes, proof.ProtocolContext))
                throw new CryptographicException("AQS-CS-11 public keys or issued context do not match.");
            transcript = AqsCs11KeySchedule.Transcript(proof.ProtocolContext, serverMlKem1024Spki,
                serverP256Spki, offerBytes);
            byte[] clientMessage = AqsCs11KeySchedule.SignatureMessage("client", transcript);
#pragma warning disable SYSLIB5006
            using MLDsa clientAuth = MLDsa.ImportSubjectPublicKeyInfo(trustedClientMldsa87Spki);
#pragma warning restore SYSLIB5006
            try
            {
                if (clientAuth.Algorithm != MLDsaAlgorithm.MLDsa87 ||
                    !clientAuth.VerifyData(clientMessage.AsSpan(), proof.Signature.AsSpan(), ReadOnlySpan<byte>.Empty))
                    throw new CryptographicException("AQS-CS-11 client authentication failed.");
            }
            finally { CryptographicOperations.ZeroMemory(clientMessage); }

            serverMlKem1024Key.Decapsulate(offer.KemCiphertext, kemSecret);
            classicalSecret = serverP256Key.DeriveRawSecretAgreement(clientP256.PublicKey);
            keys = AqsCs11KeySchedule.Derive(kemSecret, classicalSecret, transcript, expectedContext.Epoch);
            byte[] expectedClient = AqsCs11KeySchedule.Confirmation(keys.ClientConfirm, "client", transcript);
            try
            {
                if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                    throw new CryptographicException("AQS-CS-11 client key confirmation failed.");
            }
            finally { CryptographicOperations.ZeroMemory(expectedClient); }

            if (!replayStore.TryConsume(expectedContext))
                throw new CryptographicException("AQS-CS-11 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs11KeySchedule.Confirmation(keys.ServerConfirm, "server", transcript);
            var session = new AqsCs4Session(new AqsCs3Session(keys.C2S, keys.S2C, transcript, expectedContext.Epoch, false, 11));
            return new AqsCs11ServerAcceptance(session, serverConfirmation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(actualKemSpki);
            CryptographicOperations.ZeroMemory(actualP256Spki);
            CryptographicOperations.ZeroMemory(expectedContextBytes);
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
            if (transcript is not null) CryptographicOperations.ZeroMemory(transcript);
            keys?.Clear();
        }
    }
}

internal static class AqsCs11Validation
{
    internal static void RequireProviders()
    {
        if (!MLKem.IsSupported || !MLDsa.IsSupported)
            throw new PlatformNotSupportedException("AQS-CS-11 requires platform ML-KEM and ML-DSA providers.");
    }

    internal static void ValidateMldsa87Spki(ReadOnlySpan<byte> spki)
    {
        if (spki.Length is < 64 or > 8192) throw new CryptographicException("AQS-CS-11 ML-DSA-87 key encoding length is invalid.");
#pragma warning disable SYSLIB5006
        using MLDsa key = MLDsa.ImportSubjectPublicKeyInfo(spki);
#pragma warning restore SYSLIB5006
        if (key.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-11 requires ML-DSA-87; downgrade is rejected.");
    }
}

internal sealed class AqsCs11KeySet(byte[] c2s, byte[] s2c, byte[] clientConfirm, byte[] serverConfirm)
{
    internal byte[] C2S { get; } = c2s;
    internal byte[] S2C { get; } = s2c;
    internal byte[] ClientConfirm { get; } = clientConfirm;
    internal byte[] ServerConfirm { get; } = serverConfirm;
    internal void Clear()
    {
        CryptographicOperations.ZeroMemory(C2S);
        CryptographicOperations.ZeroMemory(S2C);
        CryptographicOperations.ZeroMemory(ClientConfirm);
        CryptographicOperations.ZeroMemory(ServerConfirm);
    }
}

internal static class AqsCs11KeySchedule
{
    private static ReadOnlySpan<byte> Domain => "AQS-CS-11 transcript ML-KEM-1024 P-256 ML-DSA-87 v1"u8;

    internal static byte[] Transcript(ReadOnlySpan<byte> context, ReadOnlySpan<byte> kemSpki,
        ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> offer)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(Domain);
        Append(hash, context); Append(hash, kemSpki); Append(hash, p256Spki); Append(hash, offer);
        return hash.GetHashAndReset();
    }

    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> classical,
        ReadOnlySpan<byte> transcript, ulong epoch)
    {
        if (kem.Length != MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes || classical.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-11 secret or transcript length is invalid.");
        byte[] ikm = GC.AllocateUninitializedArray<byte>(checked(Domain.Length + 4 + kem.Length + 4 + classical.Length));
        int at = 0;
        Domain.CopyTo(ikm); at += Domain.Length;
        BinaryPrimitives.WriteUInt32BigEndian(ikm.AsSpan(at), checked((uint)kem.Length)); at += 4;
        kem.CopyTo(ikm.AsSpan(at)); at += kem.Length;
        BinaryPrimitives.WriteUInt32BigEndian(ikm.AsSpan(at), checked((uint)classical.Length)); at += 4;
        classical.CopyTo(ikm.AsSpan(at));
        byte[] prk;
        try { prk = HMACSHA512.HashData(transcript, ikm); }
        finally { CryptographicOperations.ZeroMemory(ikm); }
        byte[]? c2s = null;
        byte[]? s2c = null;
        byte[]? clientConfirm = null;
        byte[]? serverConfirm = null;
        try
        {
            c2s = Expand(prk, "client-to-server", epoch);
            s2c = Expand(prk, "server-to-client", epoch);
            clientConfirm = Expand(prk, "client-confirm", epoch);
            serverConfirm = Expand(prk, "server-confirm", epoch);
            return new AqsCs11KeySet(c2s, s2c, clientConfirm, serverConfirm);
        }
        catch
        {
            if (c2s is not null) CryptographicOperations.ZeroMemory(c2s);
            if (s2c is not null) CryptographicOperations.ZeroMemory(s2c);
            if (clientConfirm is not null) CryptographicOperations.ZeroMemory(clientConfirm);
            if (serverConfirm is not null) CryptographicOperations.ZeroMemory(serverConfirm);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(prk); }
    }

    internal static byte[] Confirmation(ReadOnlySpan<byte> key, string role, ReadOnlySpan<byte> transcript)
    {
        byte[] message = SignatureMessage(role, transcript);
        try
        {
            byte[] full = HMACSHA512.HashData(key, message);
            byte[] result = full[..32];
            CryptographicOperations.ZeroMemory(full);
            return result;
        }
        finally { CryptographicOperations.ZeroMemory(message); }
    }

    internal static byte[] SignatureMessage(string role, ReadOnlySpan<byte> transcript)
    {
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-11 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    private static byte[] Expand(ReadOnlySpan<byte> prk, string label, ulong epoch)
    {
        byte[] labelBytes = Encoding.ASCII.GetBytes($"AQS-CS-11 {label}");
        byte[] info = GC.AllocateUninitializedArray<byte>(checked(labelBytes.Length + sizeof(ulong) + 1));
        labelBytes.CopyTo(info, 0);
        BinaryPrimitives.WriteUInt64BigEndian(info.AsSpan(labelBytes.Length), epoch);
        info[^1] = 1;
        try
        {
            byte[] full = HMACSHA512.HashData(prk, info);
            byte[] key = full[..32];
            CryptographicOperations.ZeroMemory(full);
            return key;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(labelBytes);
            CryptographicOperations.ZeroMemory(info);
        }
    }

    private static void Append(IncrementalHash hash, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)data.Length));
        hash.AppendData(length);
        hash.AppendData(data);
        CryptographicOperations.ZeroMemory(length);
    }
}

internal sealed class AqsCs3KeySet(byte[] clientToServerRoot, byte[] serverToClientRoot,
    byte[] clientConfirmationKey, byte[] serverConfirmationKey)
{
    internal byte[] ClientToServerRoot { get; } = clientToServerRoot;
    internal byte[] ServerToClientRoot { get; } = serverToClientRoot;
    internal byte[] ClientConfirmationKey { get; } = clientConfirmationKey;
    internal byte[] ServerConfirmationKey { get; } = serverConfirmationKey;

    internal void Clear()
    {
        CryptographicOperations.ZeroMemory(ClientToServerRoot);
        CryptographicOperations.ZeroMemory(ServerToClientRoot);
        CryptographicOperations.ZeroMemory(ClientConfirmationKey);
        CryptographicOperations.ZeroMemory(ServerConfirmationKey);
    }
}

internal static class AqsCs3KeySchedule
{
    private static readonly byte[] TranscriptDomain = "AQS-CS-3 authenticated transcript v1"u8.ToArray();
    private static readonly byte[] CombinerLabel = "AQS-CS-3 hybrid combiner HKDF-SHA-512"u8.ToArray();

    internal static AqsCs3KeySet Derive(ReadOnlySpan<byte> kemSecret, ReadOnlySpan<byte> classicalSecret,
        ReadOnlySpan<byte> transcriptHash, ulong epoch)
    {
        if (kemSecret.Length != MLKemAlgorithm.MLKem768.SharedSecretSizeInBytes || classicalSecret.Length != 32 ||
            transcriptHash.Length != 64)
            throw new CryptographicException("AQS-CS-3 component-secret or transcript length is invalid.");
        byte[] ikm = GC.AllocateUninitializedArray<byte>(checked(CombinerLabel.Length + 2 + kemSecret.Length + 2 + classicalSecret.Length));
        int offset = 0;
        CombinerLabel.CopyTo(ikm, offset); offset += CombinerLabel.Length;
        BinaryPrimitives.WriteUInt16BigEndian(ikm.AsSpan(offset), checked((ushort)kemSecret.Length)); offset += 2;
        kemSecret.CopyTo(ikm.AsSpan(offset)); offset += kemSecret.Length;
        BinaryPrimitives.WriteUInt16BigEndian(ikm.AsSpan(offset), checked((ushort)classicalSecret.Length)); offset += 2;
        classicalSecret.CopyTo(ikm.AsSpan(offset));
        byte[] prk = HMACSHA512.HashData(transcriptHash, ikm);
        CryptographicOperations.ZeroMemory(ikm);
        try
        {
            byte[] clientToServerRoot = Expand(prk, "traffic client-to-server", transcriptHash, epoch);
            byte[] serverToClientRoot = Expand(prk, "traffic server-to-client", transcriptHash, epoch);
            byte[] clientKey = Expand(prk, "client key confirmation", transcriptHash, epoch);
            byte[] serverKey = Expand(prk, "server key confirmation", transcriptHash, epoch);
            return new AqsCs3KeySet(clientToServerRoot, serverToClientRoot, clientKey, serverKey);
        }
        finally { CryptographicOperations.ZeroMemory(prk); }
    }

    internal static byte[] Confirmation(ReadOnlySpan<byte> key, string role, ReadOnlySpan<byte> transcriptHash)
    {
        ReadOnlySpan<byte> domain = "AQS-CS-3 finished "u8;
        int roleLength = Encoding.ASCII.GetByteCount(role);
        byte[] input = GC.AllocateUninitializedArray<byte>(checked(domain.Length + roleLength + transcriptHash.Length));
        domain.CopyTo(input);
        int offset = domain.Length;
        offset += Encoding.ASCII.GetBytes(role, input.AsSpan(offset));
        transcriptHash.CopyTo(input.AsSpan(offset));
        byte[] full = HMACSHA512.HashData(key, input);
        byte[] confirmation = full[..32];
        CryptographicOperations.ZeroMemory(input);
        CryptographicOperations.ZeroMemory(full);
        return confirmation;
    }

    internal static byte[] ComputeTranscriptHash(ReadOnlySpan<byte> authenticatedContext,
        ReadOnlySpan<byte> serverMlKemSpki, ReadOnlySpan<byte> serverP256Spki, ReadOnlySpan<byte> offer)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(TranscriptDomain);
        AppendLengthPrefixed(hash, authenticatedContext);
        AppendLengthPrefixed(hash, serverMlKemSpki);
        AppendLengthPrefixed(hash, serverP256Spki);
        AppendLengthPrefixed(hash, offer);
        return hash.GetHashAndReset();
    }

    internal static bool IsP256(ECDiffieHellman key)
    {
        ECParameters parameters = key.ExportParameters(false);
        return parameters.Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value && key.KeySize == 256;
    }

    internal static void ValidateContext(ReadOnlySpan<byte> context)
    {
        if (context.Length is 0 or > 65536)
            throw new ArgumentOutOfRangeException(nameof(context), "Authenticated context must be 1-65536 bytes.");
    }

    internal static void ValidateServerPublicKeySizes(ReadOnlySpan<byte> kemSpki, ReadOnlySpan<byte> classicalSpki)
    {
        if (kemSpki.Length is < 64 or > 4096 || classicalSpki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-3 server public-key encoding length is invalid.");
    }

    private static byte[] Expand(ReadOnlySpan<byte> prk, string purpose,
        ReadOnlySpan<byte> transcriptHash, ulong epoch)
    {
        byte[] label = Encoding.ASCII.GetBytes($"AQS-CS-3 {purpose}");
        byte[] info = GC.AllocateUninitializedArray<byte>(checked(label.Length + transcriptHash.Length + sizeof(ulong) + 1));
        label.CopyTo(info, 0);
        transcriptHash.CopyTo(info.AsSpan(label.Length));
        BinaryPrimitives.WriteUInt64BigEndian(info.AsSpan(label.Length + transcriptHash.Length), epoch);
        info[^1] = 1;
        byte[] full = HMACSHA512.HashData(prk, info);
        byte[] key = full[..32];
        CryptographicOperations.ZeroMemory(label);
        CryptographicOperations.ZeroMemory(info);
        CryptographicOperations.ZeroMemory(full);
        return key;
    }

    private static void AppendLengthPrefixed(IncrementalHash hash, ReadOnlySpan<byte> value)
    {
        Span<byte> length = stackalloc byte[sizeof(uint)];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)value.Length));
        hash.AppendData(length);
        hash.AppendData(value);
    }
}
