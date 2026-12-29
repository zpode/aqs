// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Aqs.Provider;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Algorithms;

// AQS-CS-22: KEM-authenticated CS-17, with resumption (spec: docs/AQS-CS-22-Specification.md).
//
// CS-17 already puts two unrelated hard problems under confidentiality (ML-KEM-1024 on module lattices, HQC-256
// on quasi-cyclic codes). Its authentication is ML-DSA-87 alone, so one advance against module lattices lets an
// attacker impersonate a peer in new sessions. CS-20 and CS-21 close that with SLH-DSA, at 50-55x CS-17's cost.
// CS-22 closes it with what CS-17 already carries: KEMs.
//
// FULL MODE. Each peer's identity is three public keys: ML-DSA-87, and static ML-KEM-1024 and HQC-256 keys.
//   - The client encapsulates to the server's two static keys in the offer; the server encapsulates to the
//     client's two static keys in the response. Only the holder of a static private key can recover the secret
//     sent to it, and all four secrets enter the extract, so neither side can derive the session keys, and hence
//     pass key confirmation, without decapsulating under its own static keys.
//   - Both ML-DSA-87 signatures are kept. An impostor must therefore forge ML-DSA-87 AND break the static
//     ML-KEM-1024 AND the static HQC-256 key: lattices and codes, not lattices alone. ML-DSA-87 is kept rather
//     than replaced so the profile still has FIPS 204 entity authentication and a signed transcript.
//   - Static decapsulation is gated behind ML-DSA-87. The client verifies the server's signature before it
//     decapsulates anything under its static keys, and the server verifies the client's signature, in Accept,
//     before it decapsulates the offer's static ciphertexts. A long-lived key therefore never decapsulates a
//     ciphertext from an unauthenticated peer, which removes the chosen-ciphertext oracle that published timing
//     attacks on HQC decoding rely on. An attacker who can forge ML-DSA-87 reopens it; that is defence in depth,
//     not a proof.
//
// RESUMED MODE. A peer pair that already shares a continuity chain may skip every public-key authentication
//   operation: no static encapsulations, no signatures. Fresh ephemeral ML-KEM-1024, HQC-256 and X448 are still
//   used, so forward secrecy and confidentiality are unchanged. Authentication rests on the chain (and the PSK,
//   if configured): the client proves the chain with the binder, both sides prove it with key confirmation. This
//   is the TLS 1.3 PSK-DHE model. A server refuses resumption once a chain has resumed MaximumResumptions times
//   in a row, which forces a periodic full, public-key-authenticated handshake.
//
// The mode byte is in the offer, the share, the chain binder and the transcript, so it cannot be changed in
// flight. Records use the KMAC256 record layer with profile marker 22. (CS-17 to CS-21 sessions use marker 16,
// i.e. CS-16's HMAC record layer, despite CS-17's specification; CS-22 is the first session profile whose
// record layer is checked against an independent reference.)

/// <summary>CS-22 handshake mode, carried in the offer, the share, the binder and the transcript.</summary>
public enum AqsCs22HandshakeMode : byte
{
    /// <summary>Static-KEM plus ML-DSA-87 mutual authentication. Required on first contact.</summary>
    Full = 0,
    /// <summary>Chain-authenticated: no static-key operations and no signatures. Needs an existing chain.</summary>
    Resumed = 1,
}

/// <summary>An external pre-shared key: identity of 1-255 bytes and a 32-byte secret. Dispose to erase the secret.</summary>
public sealed class AqsCs22Psk : IDisposable
{
    private readonly byte[] _key;
    private bool _disposed;

    public AqsCs22Psk(ReadOnlySpan<byte> identity, ReadOnlySpan<byte> key)
    {
        if (identity.Length is < 1 or > 255) throw new ArgumentException("PSK identity must be 1-255 bytes.", nameof(identity));
        if (key.Length != 32) throw new ArgumentException("PSK must be exactly 32 bytes (256 bits).", nameof(key));
        Identity = identity.ToArray();
        _key = key.ToArray();
    }

    public byte[] Identity { get; }

    internal ReadOnlySpan<byte> Key
    {
        get { ObjectDisposedException.ThrowIf(_disposed, this); return _key; }
    }

    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_key);
    }
}

/// <summary>
/// A CS-22 public identity: <c>uint32 len ‖ ML-DSA-87 SPKI ‖ uint32 len ‖ static ML-KEM-1024 encapsulation key ‖
/// uint32 len ‖ static HQC-256 public key</c>, 11,431 bytes. Pin the whole encoding: it is bound into the
/// transcript and the chain identifier, so no part of it can be swapped.
/// </summary>
public static class AqsCs22Identity
{
    /// <summary>Encoded length: 12 + 2,614 + 1,568 + 7,237.</summary>
    public const int Size = 12 + 2614 + 1568 + AqsCs17Hqc.PublicKeySize;

    public static byte[] Encode(ReadOnlySpan<byte> mldsa87Spki, ReadOnlySpan<byte> mlkem1024EncapsulationKey,
        ReadOnlySpan<byte> hqc256PublicKey)
    {
        AqsCs11Validation.ValidateMldsa87Spki(mldsa87Spki);
        if (mlkem1024EncapsulationKey.Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes ||
            hqc256PublicKey.Length != AqsCs17Hqc.PublicKeySize)
            throw new CryptographicException("AQS-CS-22 identity key lengths are invalid.");
        byte[] bytes = GC.AllocateUninitializedArray<byte>(12 + mldsa87Spki.Length + mlkem1024EncapsulationKey.Length +
            hqc256PublicKey.Length);
        int offset = 0;
        foreach (ReadOnlySpan<byte> part in new[] { mldsa87Spki.ToArray(), mlkem1024EncapsulationKey.ToArray(), hqc256PublicKey.ToArray() })
        {
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(offset), checked((uint)part.Length));
            part.CopyTo(bytes.AsSpan(offset + 4));
            offset += 4 + part.Length;
        }
        return bytes;
    }

    /// <summary>Validates an identity encoding and returns its three public keys.</summary>
    internal static Parsed Parse(ReadOnlySpan<byte> identity)
    {
        byte[][] parts = new byte[3][];
        int offset = 0;
        for (int i = 0; i < 3; i++)
        {
            if (identity.Length - offset < 4) throw new CryptographicException("AQS-CS-22 identity is truncated.");
            uint length = BinaryPrimitives.ReadUInt32BigEndian(identity.Slice(offset, 4));
            offset += 4;
            if (length > (uint)(identity.Length - offset)) throw new CryptographicException("AQS-CS-22 identity is truncated.");
            parts[i] = identity.Slice(offset, (int)length).ToArray();
            offset += (int)length;
        }
        if (offset != identity.Length) throw new CryptographicException("AQS-CS-22 identity has trailing bytes.");
        AqsCs11Validation.ValidateMldsa87Spki(parts[0]);
        if (parts[1].Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes || parts[2].Length != AqsCs17Hqc.PublicKeySize)
            throw new CryptographicException("AQS-CS-22 identity key lengths are invalid.");
        return new Parsed(parts[0], parts[1], parts[2]);
    }

    internal sealed record Parsed(byte[] MldsaSpki, byte[] KemEncapsulationKey, byte[] HqcPublicKey);
}

/// <summary>
/// A CS-22 private identity: owns the static ML-KEM-1024 and HQC-256 decapsulation keys and <em>borrows</em> the
/// ML-DSA-87 signing key, which the caller keeps managing and disposing as it does for CS-17. Persist the KEM keys
/// with <see cref="ExportKemPrivateKeys"/>; the output is secret key material and must be stored encrypted.
/// </summary>
public sealed class AqsCs22PrivateIdentity : IDisposable
{
    private const int MlKemSeedSize = 64;
    private static ReadOnlySpan<byte> ExportMagic => "AQSKEM22"u8;
    private MLKem? _kem;
    private AqsCs17Hqc.KeyPair? _hqc;

    private AqsCs22PrivateIdentity(MLDsa signingKey, MLKem kem, AqsCs17Hqc.KeyPair hqc, byte[] publicIdentity)
    {
        SigningKey = signingKey;
        _kem = kem;
        _hqc = hqc;
        PublicIdentity = publicIdentity;
    }

    /// <summary>The ML-DSA-87 signing key this identity borrows.</summary>
    public MLDsa SigningKey { get; }

    /// <summary>The encoded public identity (<see cref="AqsCs22Identity"/>) to give peers to pin.</summary>
    public byte[] PublicIdentity { get; }

    /// <summary>Creates fresh static ML-KEM-1024 and HQC-256 keys alongside an existing ML-DSA-87 signing key.</summary>
    public static AqsCs22PrivateIdentity Generate(MLDsa mldsa87SigningKey)
    {
        ArgumentNullException.ThrowIfNull(mldsa87SigningKey);
        AqsCs11Validation.RequireProviders();
        if (mldsa87SigningKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-22 requires an ML-DSA-87 signing key.");
        MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        AqsCs17Hqc.KeyPair hqc;
        try { hqc = AqsCs17Hqc.KeyPair.Generate(); }
        catch { kem.Dispose(); throw; }
        return Build(mldsa87SigningKey, kem, hqc);
    }

    /// <summary>
    /// Serializes the static KEM keys: <c>"AQSKEM22" ‖ 0x01 ‖ ML-KEM-1024 seed (64) ‖ uint32 len ‖ HQC private key ‖
    /// uint32 len ‖ HQC public key</c>. Store encrypted; erase the buffer afterwards.
    /// </summary>
    public byte[] ExportKemPrivateKeys()
    {
        ObjectDisposedException.ThrowIf(_kem is null || _hqc is null, this);
        byte[] seed = _kem.ExportPrivateSeed();
        byte[] hqcPrivate = _hqc.ExportPrivateKey();
        try
        {
            byte[] bytes = GC.AllocateUninitializedArray<byte>(9 + seed.Length + 8 + hqcPrivate.Length + _hqc.PublicKey.Length);
            ExportMagic.CopyTo(bytes);
            bytes[8] = 1;
            int offset = 9;
            seed.CopyTo(bytes.AsSpan(offset)); offset += seed.Length;
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(offset), (uint)hqcPrivate.Length); offset += 4;
            hqcPrivate.CopyTo(bytes.AsSpan(offset)); offset += hqcPrivate.Length;
            BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(offset), (uint)_hqc.PublicKey.Length); offset += 4;
            _hqc.PublicKey.CopyTo(bytes.AsSpan(offset));
            return bytes;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(seed);
            CryptographicOperations.ZeroMemory(hqcPrivate);
        }
    }

    /// <summary>Rebuilds an identity from <see cref="ExportKemPrivateKeys"/> and the same ML-DSA-87 signing key.</summary>
    public static AqsCs22PrivateIdentity Import(MLDsa mldsa87SigningKey, ReadOnlySpan<byte> kemPrivateKeys)
    {
        ArgumentNullException.ThrowIfNull(mldsa87SigningKey);
        AqsCs11Validation.RequireProviders();
        if (mldsa87SigningKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-22 requires an ML-DSA-87 signing key.");
        if (kemPrivateKeys.Length < 9 + MlKemSeedSize + 8 || !kemPrivateKeys[..8].SequenceEqual(ExportMagic) || kemPrivateKeys[8] != 1)
            throw new CryptographicException("AQS-CS-22 static KEM key export is malformed.");
        int offset = 9;
        ReadOnlySpan<byte> seed = kemPrivateKeys.Slice(offset, MlKemSeedSize); offset += MlKemSeedSize;
        // Compare each length as uint against what remains before narrowing, so a corrupted length is a
        // CryptographicException rather than an OverflowException (found by the CS-22 mutation fuzzer).
        uint rawSk = BinaryPrimitives.ReadUInt32BigEndian(kemPrivateKeys.Slice(offset, 4)); offset += 4;
        if (rawSk > (uint)(kemPrivateKeys.Length - offset - 4)) throw new CryptographicException("AQS-CS-22 static KEM key export is malformed.");
        int skLength = (int)rawSk;
        ReadOnlySpan<byte> sk = kemPrivateKeys.Slice(offset, skLength); offset += skLength;
        uint rawPk = BinaryPrimitives.ReadUInt32BigEndian(kemPrivateKeys.Slice(offset, 4)); offset += 4;
        if (rawPk != (uint)(kemPrivateKeys.Length - offset)) throw new CryptographicException("AQS-CS-22 static KEM key export is malformed.");
        int pkLength = (int)rawPk;
        MLKem kem = MLKem.ImportPrivateSeed(MLKemAlgorithm.MLKem1024, seed);
        AqsCs17Hqc.KeyPair hqc;
        try { hqc = AqsCs17Hqc.KeyPair.Import(sk, kemPrivateKeys.Slice(offset, pkLength)); }
        catch { kem.Dispose(); throw; }
        return Build(mldsa87SigningKey, kem, hqc);
    }

    private static AqsCs22PrivateIdentity Build(MLDsa signingKey, MLKem kem, AqsCs17Hqc.KeyPair hqc)
    {
        try
        {
#pragma warning disable SYSLIB5006
            byte[] spki = signingKey.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
            byte[] ek = kem.ExportEncapsulationKey();
            return new AqsCs22PrivateIdentity(signingKey, kem, hqc, AqsCs22Identity.Encode(spki, ek, hqc.PublicKey));
        }
        catch
        {
            kem.Dispose();
            hqc.Dispose();
            throw;
        }
    }

    internal byte[] DecapsulateMlKem(ReadOnlySpan<byte> ciphertext)
    {
        ObjectDisposedException.ThrowIf(_kem is null, this);
        if (ciphertext.Length != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes)
            throw new CryptographicException("AQS-CS-22 static ML-KEM-1024 ciphertext has the wrong length.");
        byte[] secret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        _kem.Decapsulate(ciphertext, secret);
        return secret;
    }

    internal byte[] DecapsulateHqc(ReadOnlySpan<byte> ciphertext)
    {
        ObjectDisposedException.ThrowIf(_hqc is null, this);
        return _hqc.Decapsulate(ciphertext);
    }

    public void Dispose()
    {
        _kem?.Dispose();
        _kem = null;
        _hqc?.Dispose();
        _hqc = null;
    }
}

/// <summary>
/// Per-peer continuity state, as CS-17's, with one addition: the number of resumed handshakes since the last full
/// one, which the server uses to force periodic public-key re-authentication.
/// <c>chainId = SHA-256("AQS-CS-22 chain id v1" ‖ L(serverIdentity) serverIdentity ‖ L(clientIdentity) clientIdentity)[0..16]</c>.
/// </summary>
public sealed class AqsCs22ContinuityChain : IDisposable
{
    internal const int ChainSize = 32;
    internal const int ChainIdSize = 16;
    internal const int BinderSize = 32;
    private const int ExportSize = 10 + ChainIdSize + 8 + 4 + (2 * ChainSize);

    private readonly byte[] _current = new byte[ChainSize];
    private readonly byte[] _previous = new byte[ChainSize];
    private bool _disposed;

    /// <summary>A chain that has not met this peer yet; its first handshake must be a full one.</summary>
    public AqsCs22ContinuityChain(ReadOnlySpan<byte> serverIdentity, ReadOnlySpan<byte> clientIdentity)
    {
        ChainId = ComputeChainId(serverIdentity, clientIdentity);
    }

    private AqsCs22ContinuityChain(byte[] chainId, ulong index, uint resumptions, ReadOnlySpan<byte> current,
        ReadOnlySpan<byte> previous, bool hasPrevious)
    {
        ChainId = chainId;
        Index = index;
        ResumptionsSinceFull = resumptions;
        current.CopyTo(_current);
        previous.CopyTo(_previous);
        HasChain = index != 0;
        HasPrevious = hasPrevious;
    }

    public byte[] ChainId { get; }

    public ulong Index { get; private set; }

    /// <summary>True once a handshake has contributed to the chain. A peer with a chain refuses chain-less offers.</summary>
    public bool HasChain { get; private set; }

    /// <summary>Resumed handshakes completed since the last full one; reset to 0 by every full handshake.</summary>
    public uint ResumptionsSinceFull { get; private set; }

    internal bool HasPrevious { get; private set; }

    internal static byte[] ComputeChainId(ReadOnlySpan<byte> serverIdentity, ReadOnlySpan<byte> clientIdentity)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("AQS-CS-22 chain id v1"u8);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)serverIdentity.Length));
        hash.AppendData(length);
        hash.AppendData(serverIdentity);
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)clientIdentity.Length));
        hash.AppendData(length);
        hash.AppendData(clientIdentity);
        byte[] full = hash.GetHashAndReset();
        byte[] id = full[..ChainIdSize];
        CryptographicOperations.ZeroMemory(full);
        return id;
    }

    internal ReadOnlySpan<byte> Current
    {
        get { ObjectDisposedException.ThrowIf(_disposed, this); return _current; }
    }

    internal ReadOnlySpan<byte> Previous
    {
        get { ObjectDisposedException.ThrowIf(_disposed, this); return _previous; }
    }

    /// <summary>
    /// Commits the next chain value, exactly as CS-17 does, and updates the resumption count: a full handshake
    /// resets it and a resumed one increments it. When a server recovers through its previous value it may count
    /// one resumption more than the client; the error is in the conservative direction.
    /// </summary>
    /// <summary>Guards every read of the chain that a handshake depends on, and every commit.</summary>
    internal object Sync { get; } = new();

    /// <summary>Incremented by every commit. A handshake records it when it reads the chain and commits only if it is unchanged.</summary>
    internal ulong Version { get; private set; }

    /// <summary>
    /// Commits only if no other handshake has committed since this one read the chain (optimistic concurrency).
    /// Without this, two overlapping handshakes for one peer pair that finish in different orders on the two sides
    /// leave the sides holding different chain values, and every later handshake for the pair is refused.
    /// </summary>
    internal bool TryAdvance(ulong expectedVersion, ReadOnlySpan<byte> usedChain, ulong usedIndex, ReadOnlySpan<byte> next,
        AqsCs22HandshakeMode mode)
    {
        lock (Sync)
        {
            if (Version != expectedVersion) return false;
            Advance(usedChain, usedIndex, next, mode);
            Version++;
            return true;
        }
    }

    private void Advance(ReadOnlySpan<byte> usedChain, ulong usedIndex, ReadOnlySpan<byte> next, AqsCs22HandshakeMode mode)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (next.Length != ChainSize || usedChain.Length != ChainSize)
            throw new CryptographicException("AQS-CS-22 chain value length is invalid.");
        CryptographicOperations.ZeroMemory(_previous);
        usedChain.CopyTo(_previous.AsSpan());
        HasPrevious = usedIndex != 0;
        CryptographicOperations.ZeroMemory(_current);
        next.CopyTo(_current);
        Index = checked(usedIndex + 1);
        HasChain = true;
        ResumptionsSinceFull = mode == AqsCs22HandshakeMode.Full ? 0 : checked(ResumptionsSinceFull + 1);
    }

    /// <summary>
    /// <c>"AQSCHN22" ‖ 0x01 ‖ uint8 flags ‖ chainId ‖ uint64 index ‖ uint32 resumptionsSinceFull ‖ current ‖ previous</c>
    /// (102 bytes). Holds live secrets; store it encrypted at rest.
    /// </summary>
    public byte[] Export()
    {
        lock (Sync) return ExportLocked();
    }

    private byte[] ExportLocked()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] bytes = new byte[ExportSize];
        "AQSCHN22"u8.CopyTo(bytes);
        bytes[8] = 1;
        bytes[9] = (byte)((HasChain ? 1 : 0) | (HasPrevious ? 2 : 0));
        ChainId.CopyTo(bytes.AsSpan(10));
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(10 + ChainIdSize), Index);
        BinaryPrimitives.WriteUInt32BigEndian(bytes.AsSpan(18 + ChainIdSize), ResumptionsSinceFull);
        _current.CopyTo(bytes.AsSpan(22 + ChainIdSize));
        _previous.CopyTo(bytes.AsSpan(22 + ChainIdSize + ChainSize));
        return bytes;
    }

    public static AqsCs22ContinuityChain Import(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> serverIdentity,
        ReadOnlySpan<byte> clientIdentity)
    {
        if (bytes.Length != ExportSize || !bytes[..8].SequenceEqual("AQSCHN22"u8) || bytes[8] != 1 || (bytes[9] & 0xFC) != 0)
            throw new CryptographicException("AQS-CS-22 chain state is malformed.");
        byte[] chainId = ComputeChainId(serverIdentity, clientIdentity);
        if (!CryptographicOperations.FixedTimeEquals(chainId, bytes.Slice(10, ChainIdSize)))
            throw new CryptographicException("AQS-CS-22 chain state belongs to a different identity pair.");
        ulong index = BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(10 + ChainIdSize, 8));
        uint resumptions = BinaryPrimitives.ReadUInt32BigEndian(bytes.Slice(18 + ChainIdSize, 4));
        bool hasChain = (bytes[9] & 1) != 0;
        if (hasChain != (index != 0) || (!hasChain && resumptions != 0))
            throw new CryptographicException("AQS-CS-22 chain state index, flags and counter disagree.");
        return new AqsCs22ContinuityChain(chainId, index, resumptions, bytes.Slice(22 + ChainIdSize, ChainSize),
            bytes.Slice(22 + ChainIdSize + ChainSize, ChainSize), (bytes[9] & 2) != 0);
    }

    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_current);
        CryptographicOperations.ZeroMemory(_previous);
    }
}

/// <summary>
/// CS-22 client offer:
/// <c>AQH22 ‖ 0x01 ‖ 0x16 ‖ uint8 mode ‖ uint16 len(x448) ‖ uint16 len(ek) ‖ uint16 len(hqcPk) ‖
/// uint16 len(authKemCt) ‖ uint16 len(authHqcCt) ‖ uint8 len(pskId) ‖ uint8 chainFlag ‖ uint64 chainIndex ‖
/// x448 ‖ ek ‖ hqcPk ‖ authKemCt ‖ authHqcCt ‖ pskId ‖ binder</c>. The two auth ciphertexts are encapsulations to
/// the server's static ML-KEM-1024 and HQC-256 keys; they are present in full mode and empty in resumed mode.
/// </summary>
public static class AqsCs22Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH22"u8;
    private const int HeaderSize = 28;

    public static byte[] ReadPskIdentity(ReadOnlySpan<byte> offer) => Import(offer).PskIdentity.ToArray();

    public static ulong ReadChainIndex(ReadOnlySpan<byte> offer) => Import(offer).ChainIndex;

    public static AqsCs22HandshakeMode ReadMode(ReadOnlySpan<byte> offer) => Import(offer).Mode;

    internal static byte[] Build(AqsCs22HandshakeMode mode, ReadOnlySpan<byte> x448PublicKey, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> hqcPublicKey, ReadOnlySpan<byte> authKemCiphertext, ReadOnlySpan<byte> authHqcCiphertext,
        ReadOnlySpan<byte> pskIdentity, ulong chainIndex, ReadOnlySpan<byte> chainBinder)
    {
        bool hasChain = !chainBinder.IsEmpty;
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + x448PublicKey.Length + encapsulationKey.Length +
            hqcPublicKey.Length + authKemCiphertext.Length + authHqcCiphertext.Length + pskIdentity.Length + chainBinder.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 22;
        bytes[7] = (byte)mode;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(8), checked((ushort)x448PublicKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(10), checked((ushort)encapsulationKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(12), checked((ushort)hqcPublicKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(14), checked((ushort)authKemCiphertext.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(16), checked((ushort)authHqcCiphertext.Length));
        bytes[18] = checked((byte)pskIdentity.Length);
        bytes[19] = (byte)(hasChain ? 1 : 0);
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(20), chainIndex);
        int offset = HeaderSize;
        foreach (ReadOnlySpan<byte> part in new[] { x448PublicKey.ToArray(), encapsulationKey.ToArray(), hqcPublicKey.ToArray(),
                     authKemCiphertext.ToArray(), authHqcCiphertext.ToArray(), pskIdentity.ToArray(), chainBinder.ToArray() })
        {
            part.CopyTo(bytes.AsSpan(offset));
            offset += part.Length;
        }
        return bytes;
    }

    internal static Parsed Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 22)
            throw new CryptographicException("AQS-CS-22 offer has an invalid header or suite; downgrade is rejected.");
        if (bytes[7] > 1) throw new CryptographicException("AQS-CS-22 offer mode is invalid.");
        var mode = (AqsCs22HandshakeMode)bytes[7];
        int x448Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[8..10]);
        int ekLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[10..12]);
        int hqcLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[12..14]);
        int authKemLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[14..16]);
        int authHqcLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[16..18]);
        int pskLength = bytes[18];
        if (bytes[19] > 1) throw new CryptographicException("AQS-CS-22 offer chain flag is invalid.");
        bool hasChain = bytes[19] == 1;
        ulong chainIndex = BinaryPrimitives.ReadUInt64BigEndian(bytes[20..28]);
        int binderLength = hasChain ? AqsCs22ContinuityChain.BinderSize : 0;
        bool full = mode == AqsCs22HandshakeMode.Full;
        // Full mode carries both static-key encapsulations; resumed mode carries neither and must name a chain.
        if (x448Length != AqsCs17X448.PublicKeySize || ekLength != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes ||
            hqcLength != AqsCs17Hqc.PublicKeySize ||
            authKemLength != (full ? MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes : 0) ||
            authHqcLength != (full ? AqsCs17Hqc.CiphertextSize : 0) ||
            hasChain != (chainIndex != 0) || (!full && !hasChain) ||
            bytes.Length != HeaderSize + x448Length + ekLength + hqcLength + authKemLength + authHqcLength + pskLength + binderLength)
            throw new CryptographicException("AQS-CS-22 offer lengths are invalid.");
        int offset = HeaderSize;
        byte[] Take(int length, ReadOnlySpan<byte> source, ref int at) { byte[] v = source.Slice(at, length).ToArray(); at += length; return v; }
        byte[] x448 = Take(x448Length, bytes, ref offset);
        byte[] ek = Take(ekLength, bytes, ref offset);
        byte[] hqcPk = Take(hqcLength, bytes, ref offset);
        byte[] authKem = Take(authKemLength, bytes, ref offset);
        byte[] authHqc = Take(authHqcLength, bytes, ref offset);
        byte[] pskId = Take(pskLength, bytes, ref offset);
        byte[] binder = Take(binderLength, bytes, ref offset);
        return new Parsed(mode, x448, ek, hqcPk, authKem, authHqc, pskId, chainIndex, binder);
    }

    internal sealed record Parsed(AqsCs22HandshakeMode Mode, byte[] X448PublicKey, byte[] EncapsulationKey, byte[] HqcPublicKey,
        byte[] AuthKemCiphertext, byte[] AuthHqcCiphertext, byte[] PskIdentity, ulong ChainIndex, byte[] ChainBinder);
}

/// <summary>
/// CS-22 server share: <c>AQR22 ‖ 0x01 ‖ 0x16 ‖ uint8 mode ‖ uint16 len(x448) ‖ uint16 len(kemCt) ‖ uint16 len(hqcCt) ‖
/// uint16 len(authKemCt) ‖ uint16 len(authHqcCt) ‖ x448 ‖ kemCt ‖ hqcCt ‖ authKemCt ‖ authHqcCt</c>. The auth
/// ciphertexts are encapsulations to the client's static keys (full mode only). The response is the share
/// followed, in full mode only, by the server's ML-DSA-87 signature.
/// </summary>
internal static class AqsCs22ServerShare
{
    private static ReadOnlySpan<byte> Magic => "AQR22"u8;
    private const int HeaderSize = 18;

    internal static byte[] Build(AqsCs22HandshakeMode mode, ReadOnlySpan<byte> x448PublicKey, ReadOnlySpan<byte> kemCiphertext,
        ReadOnlySpan<byte> hqcCiphertext, ReadOnlySpan<byte> authKemCiphertext, ReadOnlySpan<byte> authHqcCiphertext)
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + x448PublicKey.Length + kemCiphertext.Length +
            hqcCiphertext.Length + authKemCiphertext.Length + authHqcCiphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 22;
        bytes[7] = (byte)mode;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(8), checked((ushort)x448PublicKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(10), checked((ushort)kemCiphertext.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(12), checked((ushort)hqcCiphertext.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(14), checked((ushort)authKemCiphertext.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(16), checked((ushort)authHqcCiphertext.Length));
        int offset = HeaderSize;
        foreach (ReadOnlySpan<byte> part in new[] { x448PublicKey.ToArray(), kemCiphertext.ToArray(), hqcCiphertext.ToArray(),
                     authKemCiphertext.ToArray(), authHqcCiphertext.ToArray() })
        {
            part.CopyTo(bytes.AsSpan(offset));
            offset += part.Length;
        }
        return bytes;
    }

    internal sealed record Parsed(byte[] Share, byte[] X448PublicKey, byte[] KemCiphertext, byte[] HqcCiphertext,
        byte[] AuthKemCiphertext, byte[] AuthHqcCiphertext, byte[] Signature);

    /// <summary>Splits a response, refusing one whose mode differs from the offer's.</summary>
    internal static Parsed Split(ReadOnlySpan<byte> response, AqsCs22HandshakeMode expectedMode)
    {
        if (response.Length < HeaderSize || !response[..5].SequenceEqual(Magic) || response[5] != 1 || response[6] != 22)
            throw new CryptographicException("AQS-CS-22 server response has an invalid header or suite.");
        if (response[7] != (byte)expectedMode)
            throw new CryptographicException("AQS-CS-22 server response mode differs from the offer; downgrade is rejected.");
        bool full = expectedMode == AqsCs22HandshakeMode.Full;
        int x448Length = BinaryPrimitives.ReadUInt16BigEndian(response[8..10]);
        int ctLength = BinaryPrimitives.ReadUInt16BigEndian(response[10..12]);
        int hqcCtLength = BinaryPrimitives.ReadUInt16BigEndian(response[12..14]);
        int authKemLength = BinaryPrimitives.ReadUInt16BigEndian(response[14..16]);
        int authHqcLength = BinaryPrimitives.ReadUInt16BigEndian(response[16..18]);
        int shareLength = HeaderSize + x448Length + ctLength + hqcCtLength + authKemLength + authHqcLength;
        int signatureLength = full ? MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes : 0;
        if (x448Length != AqsCs17X448.PublicKeySize || ctLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            hqcCtLength != AqsCs17Hqc.CiphertextSize ||
            authKemLength != (full ? MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes : 0) ||
            authHqcLength != (full ? AqsCs17Hqc.CiphertextSize : 0) ||
            response.Length != shareLength + signatureLength)
            throw new CryptographicException("AQS-CS-22 server response lengths are invalid.");
        int at = HeaderSize;
        byte[] Take(int length, ReadOnlySpan<byte> source, ref int offset) { byte[] v = source.Slice(offset, length).ToArray(); offset += length; return v; }
        byte[] x448 = Take(x448Length, response, ref at);
        byte[] ct = Take(ctLength, response, ref at);
        byte[] hqcCt = Take(hqcCtLength, response, ref at);
        byte[] authKem = Take(authKemLength, response, ref at);
        byte[] authHqc = Take(authHqcLength, response, ref at);
        return new Parsed(response[..shareLength].ToArray(), x448, ct, hqcCt, authKem, authHqc, response[shareLength..].ToArray());
    }
}

/// <summary>The four static-KEM secrets of a full handshake, or four zero blocks in resumed mode.</summary>
internal sealed class AqsCs22AuthSecrets : IDisposable
{
    internal byte[] ServerKem { get; init; } = new byte[32];
    internal byte[] ServerHqc { get; init; } = new byte[32];
    internal byte[] ClientKem { get; init; } = new byte[32];
    internal byte[] ClientHqc { get; init; } = new byte[32];

    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ServerKem);
        CryptographicOperations.ZeroMemory(ServerHqc);
        CryptographicOperations.ZeroMemory(ClientKem);
        CryptographicOperations.ZeroMemory(ClientHqc);
    }
}

/// <summary>
/// CS-22 client handshake. <see cref="Start"/> builds the offer; in full mode it also encapsulates to the server's
/// static keys. <see cref="VerifyServerAndCreateClientProof"/> verifies the server (signature first, in full mode,
/// before any static decapsulation), derives keys and returns the proof; <see cref="Complete"/> checks the server
/// confirmation, advances the chain and returns the session.
/// </summary>
public sealed class AqsCs22ClientHandshake : IDisposable
{
    private readonly byte[] _serverIdentity;
    private readonly byte[] _clientIdentity;
    private readonly AqsCs22Identity.Parsed _server;
    private readonly byte[] _context;
    private readonly ulong _epoch;
    private readonly byte[] _psk;
    private readonly byte[] _chain;
    private readonly ulong _chainIndex;
    private readonly ulong _chainVersion;
    private readonly AqsCs22ContinuityChain? _chainState;
    private readonly AqsCs22AuthSecrets _auth;
    private MLKem? _ephemeralKem;
    private AqsCs17Hqc.KeyPair? _ephemeralHqc;
    private AqsCs17X448.KeyPair? _ephemeralX448;
    private byte[]? _transcript;
    private AqsCs11KeySet? _keys;
    private byte[]? _root;
    private byte[]? _exporter;
    private byte[]? _chainNext;
    private bool _disposed;

    private AqsCs22ClientHandshake(AqsCs22HandshakeMode mode, byte[] serverIdentity, byte[] clientIdentity,
        AqsCs22Identity.Parsed server, byte[] context, ulong epoch, byte[] psk, byte[] chain, ulong chainIndex,
        ulong chainVersion, AqsCs22ContinuityChain? chainState, AqsCs22AuthSecrets auth, MLKem kem, AqsCs17Hqc.KeyPair hqc,
        AqsCs17X448.KeyPair x448, byte[] offer)
    {
        Mode = mode;
        _serverIdentity = serverIdentity;
        _clientIdentity = clientIdentity;
        _server = server;
        _context = context;
        _epoch = epoch;
        _psk = psk;
        _chain = chain;
        _chainIndex = chainIndex;
        _chainVersion = chainVersion;
        _chainState = chainState;
        _auth = auth;
        _ephemeralKem = kem;
        _ephemeralHqc = hqc;
        _ephemeralX448 = x448;
        Offer = offer;
    }

    public byte[] Offer { get; }

    public AqsCs22HandshakeMode Mode { get; }

    /// <summary>
    /// Starts a CS-22 handshake to a pinned server identity. <paramref name="mode"/> Resumed needs a
    /// <paramref name="chain"/> that has met this server; a server may still refuse it (limit reached), in which
    /// case the caller starts again in full mode.
    /// </summary>
    public static AqsCs22ClientHandshake Start(ReadOnlySpan<byte> trustedServerIdentity, ReadOnlySpan<byte> clientIdentity,
        AqsCs7HandshakeContext context, AqsCs22ContinuityChain? chain = null, AqsCs22Psk? psk = null,
        AqsCs22HandshakeMode mode = AqsCs22HandshakeMode.Full)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (mode is not (AqsCs22HandshakeMode.Full or AqsCs22HandshakeMode.Resumed)) throw new ArgumentOutOfRangeException(nameof(mode));
        AqsCs22Identity.Parsed server = AqsCs22Identity.Parse(trustedServerIdentity);
        AqsCs22Identity.Parse(clientIdentity);
        if (chain is not null && !CryptographicOperations.FixedTimeEquals(chain.ChainId,
                AqsCs22ContinuityChain.ComputeChainId(trustedServerIdentity, clientIdentity)))
            throw new CryptographicException("AQS-CS-22 chain belongs to a different identity pair.");
        byte[] chainKey = new byte[AqsCs22ContinuityChain.ChainSize];
        ulong chainIndex = 0, chainVersion = 0;
        if (chain is not null)
            lock (chain.Sync)
            {
                if (chain.HasChain) { chain.Current.CopyTo(chainKey); chainIndex = chain.Index; }
                chainVersion = chain.Version;
            }
        if (mode == AqsCs22HandshakeMode.Resumed && chainIndex == 0)
            throw new CryptographicException("AQS-CS-22 resumption needs a continuity chain that has met this server.");
        byte[] pskKey = new byte[32];
        if (psk is not null) psk.Key.CopyTo(pskKey);
        MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        AqsCs17Hqc.KeyPair? hqc = null;
        AqsCs17X448.KeyPair? x448 = null;
        byte[] binder = [];
        byte[] authKemCt = [], authHqcCt = [];
        var auth = new AqsCs22AuthSecrets();
        try
        {
            hqc = AqsCs17Hqc.KeyPair.Generate();
            x448 = AqsCs17X448.KeyPair.Generate();
            byte[] ek = kem.ExportEncapsulationKey();
            if (mode == AqsCs22HandshakeMode.Full)
            {
                // Encapsulate to the server's static keys: only the real server can recover these two secrets.
                using MLKem serverStatic = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, server.KemEncapsulationKey);
                authKemCt = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
                serverStatic.Encapsulate(authKemCt, auth.ServerKem);
                (authHqcCt, byte[] hqcSecret) = AqsCs17Hqc.Encapsulate(server.HqcPublicKey);
                hqcSecret.CopyTo(auth.ServerHqc, 0);
                CryptographicOperations.ZeroMemory(hqcSecret);
            }
            ReadOnlySpan<byte> pskIdentity = psk is null ? default : psk.Identity;
            if (chainIndex != 0)
                binder = AqsCs22KeySchedule.ChainBinder(chainKey, chain!.ChainId, chainIndex, mode, ek, x448.PublicKey,
                    hqc.PublicKey, authKemCt, authHqcCt, pskIdentity);
            byte[] offer = AqsCs22Offer.Build(mode, x448.PublicKey, ek, hqc.PublicKey, authKemCt, authHqcCt, pskIdentity,
                chainIndex, binder);
            return new AqsCs22ClientHandshake(mode, trustedServerIdentity.ToArray(), clientIdentity.ToArray(), server,
                context.ToProtocolContext(), context.Epoch, pskKey, chainKey, chainIndex, chainVersion, chain, auth, kem, hqc, x448, offer);
        }
        catch
        {
            kem.Dispose();
            hqc?.Dispose();
            x448?.Dispose();
            auth.Dispose();
            CryptographicOperations.ZeroMemory(pskKey);
            CryptographicOperations.ZeroMemory(chainKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(binder); }
    }

    /// <summary>
    /// Verifies the server response and returns the client proof. Full mode needs the client's private identity:
    /// the server's ML-DSA-87 signature is verified <em>before</em> the client decapsulates anything under its
    /// static keys. Resumed mode needs none and makes no signature.
    /// </summary>
    public AqsCs22ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverResponse, AqsCs22PrivateIdentity? clientIdentity)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_keys is not null) throw new InvalidOperationException("AQS-CS-22 server was already authenticated.");
        bool full = Mode == AqsCs22HandshakeMode.Full;
        if (full)
        {
            ArgumentNullException.ThrowIfNull(clientIdentity);
            if (clientIdentity.PublicIdentity.Length != _clientIdentity.Length ||
                !CryptographicOperations.FixedTimeEquals(clientIdentity.PublicIdentity, _clientIdentity))
                throw new CryptographicException("AQS-CS-22 client private identity does not match the transcript-bound identity.");
        }
        AqsCs22ServerShare.Parsed response = AqsCs22ServerShare.Split(serverResponse, Mode);
        byte[] transcript = AqsCs22KeySchedule.Transcript(_context, _serverIdentity, _clientIdentity, Offer, response.Share);
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] hqcSecret = [], classicalSecret = [];
        byte[]? serverMessage = null, clientMessage = null;
        bool success = false;
        try
        {
            if (full)
            {
                serverMessage = AqsCs22KeySchedule.SignatureMessage("server", transcript);
#pragma warning disable SYSLIB5006
                using MLDsa serverKey = MLDsa.ImportSubjectPublicKeyInfo(_server.MldsaSpki);
#pragma warning restore SYSLIB5006
                if (serverKey.Algorithm != MLDsaAlgorithm.MLDsa87 || !serverKey.VerifyData(serverMessage, response.Signature, ReadOnlySpan<byte>.Empty))
                    throw new CryptographicException("AQS-CS-22 server authentication failed.");
                // Only now, with the share authenticated, decapsulate the ciphertexts addressed to our static keys.
                byte[] clientKem = clientIdentity!.DecapsulateMlKem(response.AuthKemCiphertext);
                byte[] clientHqc = clientIdentity.DecapsulateHqc(response.AuthHqcCiphertext);
                clientKem.CopyTo(_auth.ClientKem, 0);
                clientHqc.CopyTo(_auth.ClientHqc, 0);
                CryptographicOperations.ZeroMemory(clientKem);
                CryptographicOperations.ZeroMemory(clientHqc);
            }
            _ephemeralKem!.Decapsulate(response.KemCiphertext, kemSecret);
            hqcSecret = _ephemeralHqc!.Decapsulate(response.HqcCiphertext);
            classicalSecret = _ephemeralX448!.Agree(response.X448PublicKey);
            _keys = AqsCs22KeySchedule.Derive(kemSecret, hqcSecret, classicalSecret, _psk, _chain, _auth, transcript, _epoch,
                out _root, out _exporter, out _chainNext);
            _transcript = transcript;
            _ephemeralKem.Dispose(); _ephemeralKem = null;
            _ephemeralHqc.Dispose(); _ephemeralHqc = null;
            _ephemeralX448.Dispose(); _ephemeralX448 = null;
            _auth.Dispose();
            CryptographicOperations.ZeroMemory(_psk);
            byte[] signature = [];
            if (full)
            {
                clientMessage = AqsCs22KeySchedule.SignatureMessage("client", transcript);
                signature = clientIdentity!.SigningKey.SignData(clientMessage, []);
            }
            byte[] confirmation = AqsCs22KeySchedule.Confirmation(_keys.ClientConfirm, "client", transcript);
            success = true;
            return new AqsCs22ClientProof(_context.ToArray(), signature, confirmation);
        }
        finally
        {
            if (!success) CryptographicOperations.ZeroMemory(transcript);
            if (serverMessage is not null) CryptographicOperations.ZeroMemory(serverMessage);
            if (clientMessage is not null) CryptographicOperations.ZeroMemory(clientMessage);
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(hqcSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
        }
    }

    public AqsCs22Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_keys is null || _transcript is null || _root is null || _exporter is null || _chainNext is null)
            throw new CryptographicException("Authenticate the CS-22 server first.");
        byte[] expected = AqsCs22KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-22 server key confirmation failed.");
            var session = new AqsCs22Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _epoch, isClient: true);
            if (_chainState is not null && !_chainState.TryAdvance(_chainVersion, _chain, _chainIndex, _chainNext, Mode))
            {
                session.Dispose();
                throw new CryptographicException("AQS-CS-22 continuity chain changed during this handshake (another handshake completed first); start again.");
            }
            Dispose();
            return session;
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _ephemeralKem?.Dispose();
        _ephemeralHqc?.Dispose();
        _ephemeralX448?.Dispose();
        _auth.Dispose();
        CryptographicOperations.ZeroMemory(_psk);
        CryptographicOperations.ZeroMemory(_chain);
        if (_chainNext is not null) CryptographicOperations.ZeroMemory(_chainNext);
        CryptographicOperations.ZeroMemory(_context);
        if (_transcript is not null) CryptographicOperations.ZeroMemory(_transcript);
        if (_root is not null) CryptographicOperations.ZeroMemory(_root);
        if (_exporter is not null) CryptographicOperations.ZeroMemory(_exporter);
        _keys?.Clear();
    }
}

/// <summary>Client proof: the issued context, the client's ML-DSA-87 signature (empty when resumed) and its key confirmation.</summary>
public sealed class AqsCs22ClientProof(byte[] protocolContext, byte[] signature, byte[] confirmation) : IDisposable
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

public sealed class AqsCs22ServerAcceptance(AqsCs22Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs22Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

/// <summary>
/// CS-22 server handshake. <see cref="Respond"/> runs the ephemeral exchange, encapsulates to the client's static
/// keys (full mode) and signs; it does <em>not</em> touch the server's static decapsulation keys.
/// <see cref="Accept"/> verifies the client's ML-DSA-87 signature first, only then decapsulates the offer's static
/// ciphertexts, derives the keys and checks the client's key confirmation. The private identity passed to
/// <see cref="Respond"/> must stay alive until <see cref="Accept"/>.
/// </summary>
public sealed class AqsCs22ServerHandshake : IDisposable
{
    /// <summary>Consecutive resumptions a server accepts before it requires a full handshake.</summary>
    public const int DefaultMaximumResumptions = 32;

    private readonly AqsCs22HandshakeMode _mode;
    private readonly AqsCs7HandshakeContext _context;
    private readonly byte[] _contextBytes;
    private readonly AqsCs22PrivateIdentity _serverIdentity;
    private readonly AqsCs22Identity.Parsed _client;
    private readonly byte[] _transcript;
    private readonly AqsCs22Offer.Parsed _offer;
    private readonly byte[] _kemSecret;
    private readonly byte[] _hqcSecret;
    private readonly byte[] _classicalSecret;
    private readonly byte[] _psk;
    private readonly AqsCs22AuthSecrets _auth;
    private readonly byte[] _chainUsed;
    private readonly ulong _chainUsedIndex;
    private readonly ulong _chainVersion;
    private readonly AqsCs22ContinuityChain? _chainState;
    private bool _disposed;

    private AqsCs22ServerHandshake(AqsCs22HandshakeMode mode, AqsCs7HandshakeContext context, byte[] contextBytes,
        AqsCs22PrivateIdentity serverIdentity, AqsCs22Identity.Parsed client, byte[] transcript, AqsCs22Offer.Parsed offer,
        byte[] kemSecret, byte[] hqcSecret, byte[] classicalSecret, byte[] psk, AqsCs22AuthSecrets auth, byte[] chainUsed,
        ulong chainUsedIndex, ulong chainVersion, AqsCs22ContinuityChain? chainState, byte[] response)
    {
        _mode = mode;
        _context = context;
        _contextBytes = contextBytes;
        _serverIdentity = serverIdentity;
        _client = client;
        _transcript = transcript;
        _offer = offer;
        _kemSecret = kemSecret;
        _hqcSecret = hqcSecret;
        _classicalSecret = classicalSecret;
        _psk = psk;
        _auth = auth;
        _chainUsed = chainUsed;
        _chainUsedIndex = chainUsedIndex;
        _chainVersion = chainVersion;
        _chainState = chainState;
        Response = response;
    }

    /// <summary>Server share, followed in full mode by the server's ML-DSA-87 signature; send it to the client.</summary>
    public byte[] Response { get; }

    public AqsCs22HandshakeMode Mode => _mode;

    public static AqsCs22ServerHandshake Respond(AqsCs22PrivateIdentity serverIdentity, ReadOnlySpan<byte> trustedClientIdentity,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext context, AqsCs22ContinuityChain? chain = null,
        AqsCs22Psk? psk = null, int maximumResumptions = DefaultMaximumResumptions)
    {
        ArgumentNullException.ThrowIfNull(serverIdentity);
        ArgumentNullException.ThrowIfNull(context);
        ArgumentOutOfRangeException.ThrowIfNegative(maximumResumptions);
        AqsCs11Validation.RequireProviders();
        AqsCs22Identity.Parsed client = AqsCs22Identity.Parse(trustedClientIdentity);
        if (!context.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-22 challenge is invalid or expired.");
        AqsCs22Offer.Parsed offer = AqsCs22Offer.Import(offerBytes);
        if ((offer.PskIdentity.Length == 0) != (psk is null) ||
            (psk is not null && (psk.Identity.Length != offer.PskIdentity.Length ||
                                 !CryptographicOperations.FixedTimeEquals(psk.Identity, offer.PskIdentity))))
            throw new CryptographicException("AQS-CS-22 PSK identity does not match the offer.");
        if (chain is not null && !CryptographicOperations.FixedTimeEquals(chain.ChainId,
                AqsCs22ContinuityChain.ComputeChainId(serverIdentity.PublicIdentity, trustedClientIdentity)))
            throw new CryptographicException("AQS-CS-22 chain belongs to a different identity pair.");
        bool full = offer.Mode == AqsCs22HandshakeMode.Full;
        byte[] chainKey;
        ulong chainVersion = 0;
        if (chain is null) chainKey = SelectChain(null, offer);
        else
            lock (chain.Sync)
            {
                chainKey = SelectChain(chain, offer);
                chainVersion = chain.Version;
                if (!full && chain.ResumptionsSinceFull >= (uint)maximumResumptions)
                {
                    CryptographicOperations.ZeroMemory(chainKey);
                    throw new CryptographicException("AQS-CS-22 resumption limit reached; the client must run a full handshake.");
                }
            }

        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] hqcSecret = [], classicalSecret = [];
        byte[] pskKey = new byte[32];
        byte[] contextBytes = context.ToProtocolContext();
        var auth = new AqsCs22AuthSecrets();
        byte[]? transcript = null, message = null;
        bool success = false;
        try
        {
            if (psk is not null) psk.Key.CopyTo(pskKey);
            using MLKem clientKem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, offer.EncapsulationKey);
            using AqsCs17X448.KeyPair serverX448 = AqsCs17X448.KeyPair.Generate();
            byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
            clientKem.Encapsulate(ciphertext, kemSecret);
            (byte[] hqcCiphertext, hqcSecret) = AqsCs17Hqc.Encapsulate(offer.HqcPublicKey);
            classicalSecret = serverX448.Agree(offer.X448PublicKey);
            byte[] authKemCt = [], authHqcCt = [];
            if (full)
            {
                // Encapsulate to the client's static keys: only the real client can recover these two secrets.
                using MLKem clientStatic = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, client.KemEncapsulationKey);
                authKemCt = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
                clientStatic.Encapsulate(authKemCt, auth.ClientKem);
                (authHqcCt, byte[] clientHqc) = AqsCs17Hqc.Encapsulate(client.HqcPublicKey);
                clientHqc.CopyTo(auth.ClientHqc, 0);
                CryptographicOperations.ZeroMemory(clientHqc);
            }
            byte[] share = AqsCs22ServerShare.Build(offer.Mode, serverX448.PublicKey, ciphertext, hqcCiphertext, authKemCt, authHqcCt);
            transcript = AqsCs22KeySchedule.Transcript(contextBytes, serverIdentity.PublicIdentity, trustedClientIdentity, offerBytes, share);
            byte[] response = share;
            if (full)
            {
                message = AqsCs22KeySchedule.SignatureMessage("server", transcript);
                response = [.. share, .. serverIdentity.SigningKey.SignData(message, [])];
            }
            var result = new AqsCs22ServerHandshake(offer.Mode, context, contextBytes, serverIdentity, client, transcript, offer,
                kemSecret, hqcSecret, classicalSecret, pskKey, auth, chainKey, offer.ChainIndex, chainVersion, chain, response);
            success = true;
            return result;
        }
        finally
        {
            if (message is not null) CryptographicOperations.ZeroMemory(message);
            if (!success)
            {
                CryptographicOperations.ZeroMemory(kemSecret);
                CryptographicOperations.ZeroMemory(hqcSecret);
                CryptographicOperations.ZeroMemory(classicalSecret);
                CryptographicOperations.ZeroMemory(pskKey);
                CryptographicOperations.ZeroMemory(chainKey);
                CryptographicOperations.ZeroMemory(contextBytes);
                if (transcript is not null) CryptographicOperations.ZeroMemory(transcript);
                auth.Dispose();
            }
        }
    }

    /// <summary>
    /// Chain selection and binder check, as CS-17, with the mode and the static-key ciphertexts in the binder.
    /// Fail-closed both ways; a resumed offer always names a chain, so a server with no chain refuses it here.
    /// </summary>
    private static byte[] SelectChain(AqsCs22ContinuityChain? chain, AqsCs22Offer.Parsed offer)
    {
        bool offered = offer.ChainIndex != 0;
        bool stored = chain is not null && chain.HasChain;
        if (stored && !offered)
            throw new CryptographicException("AQS-CS-22 offer drops a continuity chain this peer holds; downgrade is rejected.");
        if (!offered) return new byte[AqsCs22ContinuityChain.ChainSize];
        if (!stored)
            throw new CryptographicException("AQS-CS-22 offer claims a continuity chain this peer does not hold.");

        ReadOnlySpan<byte> candidate;
        if (offer.ChainIndex == chain!.Index) candidate = chain.Current;
        else if (chain.HasPrevious && offer.ChainIndex == chain.Index - 1) candidate = chain.Previous;
        else throw new CryptographicException("AQS-CS-22 continuity chain index is out of step; re-enrol the peer.");

        byte[] expected = AqsCs22KeySchedule.ChainBinder(candidate, chain.ChainId, offer.ChainIndex, offer.Mode,
            offer.EncapsulationKey, offer.X448PublicKey, offer.HqcPublicKey, offer.AuthKemCiphertext, offer.AuthHqcCiphertext,
            offer.PskIdentity);
        try
        {
            if (offer.ChainBinder.Length != expected.Length ||
                !CryptographicOperations.FixedTimeEquals(expected, offer.ChainBinder))
                throw new CryptographicException("AQS-CS-22 continuity chain binder is invalid.");
            return candidate.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    /// <summary>
    /// Full mode: verifies the client's ML-DSA-87 signature, and only then decapsulates the two static ciphertexts
    /// from the offer. Both modes: derives the keys, checks the client confirmation, rechecks freshness and consumes
    /// the challenge. A failure leaves the challenge unconsumed.
    /// </summary>
    public AqsCs22ServerAcceptance Accept(AqsCs22ClientProof proof, IAqsCs7ReplayStore replayStore)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        if (proof.ProtocolContext.Length != _contextBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(proof.ProtocolContext, _contextBytes))
            throw new CryptographicException("AQS-CS-22 issued context does not match.");
        bool full = _mode == AqsCs22HandshakeMode.Full;
        byte[]? clientMessage = null, root = null, exporter = null, chainNext = null, expectedClient = null;
        AqsCs11KeySet? keys = null;
        try
        {
            if (full)
            {
                clientMessage = AqsCs22KeySchedule.SignatureMessage("client", _transcript);
#pragma warning disable SYSLIB5006
                using MLDsa clientAuth = MLDsa.ImportSubjectPublicKeyInfo(_client.MldsaSpki);
#pragma warning restore SYSLIB5006
                if (clientAuth.Algorithm != MLDsaAlgorithm.MLDsa87 || !clientAuth.VerifyData(clientMessage, proof.Signature, ReadOnlySpan<byte>.Empty))
                    throw new CryptographicException("AQS-CS-22 client authentication failed.");
                // The client is ML-DSA-authenticated; only now use the static decapsulation keys.
                byte[] serverKem = _serverIdentity.DecapsulateMlKem(_offer.AuthKemCiphertext);
                byte[] serverHqc = _serverIdentity.DecapsulateHqc(_offer.AuthHqcCiphertext);
                serverKem.CopyTo(_auth.ServerKem, 0);
                serverHqc.CopyTo(_auth.ServerHqc, 0);
                CryptographicOperations.ZeroMemory(serverKem);
                CryptographicOperations.ZeroMemory(serverHqc);
            }
            else if (proof.Signature.Length != 0)
                throw new CryptographicException("AQS-CS-22 resumed proof must not carry a signature.");
            keys = AqsCs22KeySchedule.Derive(_kemSecret, _hqcSecret, _classicalSecret, _psk, _chainUsed, _auth, _transcript,
                _context.Epoch, out root, out exporter, out chainNext);
            expectedClient = AqsCs22KeySchedule.Confirmation(keys.ClientConfirm, "client", _transcript);
            if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                throw new CryptographicException("AQS-CS-22 client key confirmation failed.");
            if (!_context.IsAcceptableAt(DateTimeOffset.UtcNow) || !replayStore.TryConsume(_context))
                throw new CryptographicException("AQS-CS-22 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs22KeySchedule.Confirmation(keys.ServerConfirm, "server", _transcript);
            var session = new AqsCs22Session(keys.C2S, keys.S2C, root, exporter, _transcript, _context.Epoch, isClient: false);
            if (_chainState is not null && !_chainState.TryAdvance(_chainVersion, _chainUsed, _chainUsedIndex, chainNext, _mode))
            {
                // The challenge is already consumed, so this handshake cannot be retried; the client starts a new one.
                session.Dispose();
                throw new CryptographicException("AQS-CS-22 continuity chain changed during this handshake (another handshake completed first); start again.");
            }
            Dispose();
            return new AqsCs22ServerAcceptance(session, serverConfirmation);
        }
        finally
        {
            if (clientMessage is not null) CryptographicOperations.ZeroMemory(clientMessage);
            if (expectedClient is not null) CryptographicOperations.ZeroMemory(expectedClient);
            if (root is not null) CryptographicOperations.ZeroMemory(root);
            if (exporter is not null) CryptographicOperations.ZeroMemory(exporter);
            if (chainNext is not null) CryptographicOperations.ZeroMemory(chainNext);
            keys?.Clear();
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_contextBytes);
        CryptographicOperations.ZeroMemory(_transcript);
        CryptographicOperations.ZeroMemory(_kemSecret);
        CryptographicOperations.ZeroMemory(_hqcSecret);
        CryptographicOperations.ZeroMemory(_classicalSecret);
        CryptographicOperations.ZeroMemory(_psk);
        CryptographicOperations.ZeroMemory(_chainUsed);
        _auth.Dispose();
    }
}

internal static class AqsCs22KeySchedule
{
    private static ReadOnlySpan<byte> Domain =>
        "AQS-CS-22 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 static-KEM-auth resumption PSK continuity dual-extract KMAC v1"u8;

    /// <summary>TH = SHA3-512(DOMAIN22 ‖ L(ctx) ctx ‖ L(serverIdentity) ‖ L(clientIdentity) ‖ L(offer) offer ‖ L(share) share).</summary>
    internal static byte[] Transcript(ReadOnlySpan<byte> context, ReadOnlySpan<byte> serverIdentity,
        ReadOnlySpan<byte> clientIdentity, ReadOnlySpan<byte> offer, ReadOnlySpan<byte> serverShare)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512);
        hash.AppendData(Domain);
        Append(hash, context);
        Append(hash, serverIdentity);
        Append(hash, clientIdentity);
        Append(hash, offer);
        Append(hash, serverShare);
        return hash.GetHashAndReset();
    }

    /// <summary>
    /// <c>binder = KMAC256(chain, chainId ‖ uint64 index ‖ uint8 mode ‖ L(ek) ek ‖ L(x448) x448 ‖ L(hqcPk) hqcPk ‖
    /// L(authKemCt) authKemCt ‖ L(authHqcCt) authHqcCt ‖ uint8 pskMode ‖ L(pskId) pskId, 32, "AQS-CS-22 chain binder v1")</c>.
    /// The mode is bound so a full offer cannot be re-labelled as resumed, and the static ciphertexts are bound so
    /// they cannot be swapped in a chain-bearing offer.
    /// </summary>
    internal static byte[] ChainBinder(ReadOnlySpan<byte> chain, ReadOnlySpan<byte> chainId, ulong index, AqsCs22HandshakeMode mode,
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> x448PublicKey, ReadOnlySpan<byte> hqcPublicKey,
        ReadOnlySpan<byte> authKemCiphertext, ReadOnlySpan<byte> authHqcCiphertext, ReadOnlySpan<byte> pskIdentity)
    {
        if (chain.Length != AqsCs22ContinuityChain.ChainSize || chainId.Length != AqsCs22ContinuityChain.ChainIdSize)
            throw new CryptographicException("AQS-CS-22 chain or chain identifier length is invalid.");
        using var mac = new Kmac256(chain, "AQS-CS-22 chain binder v1"u8);
        Span<byte> number = stackalloc byte[8];
        mac.AppendData(chainId);
        BinaryPrimitives.WriteUInt64BigEndian(number, index);
        mac.AppendData(number);
        Span<byte> one = stackalloc byte[1];
        one[0] = (byte)mode;
        mac.AppendData(one);
        Append(mac, encapsulationKey);
        Append(mac, x448PublicKey);
        Append(mac, hqcPublicKey);
        Append(mac, authKemCiphertext);
        Append(mac, authHqcCiphertext);
        one[0] = (byte)(pskIdentity.IsEmpty ? 0 : 1);
        mac.AppendData(one);
        Append(mac, pskIdentity);
        return mac.GetHashAndReset(AqsCs22ContinuityChain.BinderSize);
    }

    /// <summary>The CS-17 dual-PRF extract (M1) with CS-22 customization strings.</summary>
    internal static byte[] Extract(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> transcript)
    {
        byte[] saltKeyed = Kmac256.HashData(transcript, ikm, 64, "AQS-CS-22 extract v1"u8);
        try
        {
            byte[] secretKeyed = Kmac256.HashData(ikm, transcript, 64, "AQS-CS-22 dual extract v1"u8);
            try
            {
                for (int i = 0; i < saltKeyed.Length; i++) saltKeyed[i] ^= secretKeyed[i];
                return saltKeyed;
            }
            finally { CryptographicOperations.ZeroMemory(secretKeyed); }
        }
        catch
        {
            CryptographicOperations.ZeroMemory(saltKeyed);
            throw;
        }
    }

    /// <summary>
    /// <c>IKM = ss_mlkem (32) ‖ ss_hqc (32) ‖ ss_x448 (56) ‖ psk (32) ‖ chain (32) ‖ ss_auth_server_mlkem (32) ‖
    /// ss_auth_server_hqc (32) ‖ ss_auth_client_mlkem (32) ‖ ss_auth_client_hqc (32)</c> = 312 bytes. The first 184
    /// bytes are CS-17's layout. The four auth secrets are 0^32 in resumed mode; the mode is in TH. Keys are
    /// KMAC256(PRK, uint64 epoch, len, "AQS-CS-22 label").
    /// </summary>
    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> hqc, ReadOnlySpan<byte> classical,
        ReadOnlySpan<byte> psk, ReadOnlySpan<byte> chain, AqsCs22AuthSecrets auth, ReadOnlySpan<byte> transcript, ulong epoch,
        out byte[] root, out byte[] exporter, out byte[] chainNext)
        => Derive(kem, hqc, classical, psk, chain, auth.ServerKem, auth.ServerHqc, auth.ClientKem, auth.ClientHqc, transcript,
            epoch, out root, out exporter, out chainNext);

    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> hqc, ReadOnlySpan<byte> classical,
        ReadOnlySpan<byte> psk, ReadOnlySpan<byte> chain, ReadOnlySpan<byte> authServerKem, ReadOnlySpan<byte> authServerHqc,
        ReadOnlySpan<byte> authClientKem, ReadOnlySpan<byte> authClientHqc, ReadOnlySpan<byte> transcript, ulong epoch,
        out byte[] root, out byte[] exporter, out byte[] chainNext)
    {
        if (kem.Length != 32 || hqc.Length != AqsCs17Hqc.SharedSecretSize || classical.Length != AqsCs17X448.SharedSecretSize ||
            psk.Length != 32 || chain.Length != 32 || authServerKem.Length != 32 || authServerHqc.Length != 32 ||
            authClientKem.Length != 32 || authClientHqc.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-22 secret or transcript length is invalid.");
        byte[] ikm = GC.AllocateUninitializedArray<byte>(312);
        kem.CopyTo(ikm);
        hqc.CopyTo(ikm.AsSpan(32));
        classical.CopyTo(ikm.AsSpan(64));
        psk.CopyTo(ikm.AsSpan(120));
        chain.CopyTo(ikm.AsSpan(152));
        authServerKem.CopyTo(ikm.AsSpan(184));
        authServerHqc.CopyTo(ikm.AsSpan(216));
        authClientKem.CopyTo(ikm.AsSpan(248));
        authClientHqc.CopyTo(ikm.AsSpan(280));
        byte[] prk;
        try { prk = Extract(ikm, transcript); }
        finally { CryptographicOperations.ZeroMemory(ikm); }
        byte[]? c2s = null, s2c = null, clientConfirm = null, serverConfirm = null, rootKey = null, next = null;
        try
        {
            c2s = Expand(prk, "client-to-server", epoch);
            s2c = Expand(prk, "server-to-client", epoch);
            clientConfirm = Expand(prk, "client-confirm", epoch);
            serverConfirm = Expand(prk, "server-confirm", epoch);
            rootKey = ExpandFull(prk, "root", epoch);
            next = Expand(prk, "continuity", epoch);
            exporter = ExpandFull(prk, "exporter", epoch);
            root = rootKey;
            chainNext = next;
            return new AqsCs11KeySet(c2s, s2c, clientConfirm, serverConfirm);
        }
        catch
        {
            foreach (byte[]? k in new[] { c2s, s2c, clientConfirm, serverConfirm, rootKey, next })
                if (k is not null) CryptographicOperations.ZeroMemory(k);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(prk); }
    }

    internal static byte[] Confirmation(ReadOnlySpan<byte> key, string role, ReadOnlySpan<byte> transcript)
    {
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-22 {role} key confirmation v1");
        try { return Kmac256.HashData(key, transcript, 32, customization); }
        finally { CryptographicOperations.ZeroMemory(customization); }
    }

    internal static byte[] SignatureMessage(string role, ReadOnlySpan<byte> transcript)
    {
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-22 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    internal static byte[] Ratchet(ReadOnlySpan<byte> trafficKey, ulong epoch, uint phase, ulong nextGeneration)
    {
        Span<byte> info = stackalloc byte[20];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        BinaryPrimitives.WriteUInt32BigEndian(info[8..], phase);
        BinaryPrimitives.WriteUInt64BigEndian(info[12..], nextGeneration);
        byte[] next = Kmac256.HashData(trafficKey, info, 32, "AQS-CS-22 traffic ratchet v1"u8);
        CryptographicOperations.ZeroMemory(info);
        return next;
    }

    private static byte[] ExpandFull(ReadOnlySpan<byte> prk, string label, ulong epoch) => ExpandTo(prk, label, epoch, 64);

    private static byte[] Expand(ReadOnlySpan<byte> prk, string label, ulong epoch) => ExpandTo(prk, label, epoch, 32);

    private static byte[] ExpandTo(ReadOnlySpan<byte> prk, string label, ulong epoch, int length)
    {
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-22 {label}");
        Span<byte> info = stackalloc byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        try { return Kmac256.HashData(prk, info, length, customization); }
        finally { CryptographicOperations.ZeroMemory(customization); }
    }

    /// <summary>Key update p, as CS-17's with CS-22 labels.</summary>
    internal static void KeyUpdate(ReadOnlySpan<byte> previousRoot, ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> transcript, ulong epoch, uint phase, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> ciphertext, out byte[] root, out byte[] c2s, out byte[] s2c)
    {
        if (previousRoot.Length != 64 || sharedSecret.Length != 32 || transcript.Length != 64 || phase == 0)
            throw new CryptographicException("AQS-CS-22 key-update input is invalid.");
        byte[] updateTranscript;
        using (IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            Span<byte> p = stackalloc byte[4];
            hash.AppendData("AQS-CS-22 key update v1"u8);
            hash.AppendData(transcript);
            BinaryPrimitives.WriteUInt32BigEndian(p, phase);
            hash.AppendData(p);
            Append(hash, encapsulationKey);
            Append(hash, ciphertext);
            updateTranscript = hash.GetHashAndReset();
        }
        byte[] mix = GC.AllocateUninitializedArray<byte>(96);
        try
        {
            previousRoot.CopyTo(mix);
            sharedSecret.CopyTo(mix.AsSpan(64));
            root = Kmac256.HashData(updateTranscript, mix, 64, "AQS-CS-22 key update v1"u8);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(mix);
            CryptographicOperations.ZeroMemory(updateTranscript);
        }
        c2s = PhaseKey(root, "client-to-server", epoch, phase);
        s2c = PhaseKey(root, "server-to-client", epoch, phase);
    }

    private static byte[] PhaseKey(ReadOnlySpan<byte> root, string direction, ulong epoch, uint phase)
    {
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-22 {direction} phase");
        Span<byte> info = stackalloc byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        BinaryPrimitives.WriteUInt32BigEndian(info[8..], phase);
        try { return Kmac256.HashData(root, info, 32, customization); }
        finally
        {
            CryptographicOperations.ZeroMemory(info);
            CryptographicOperations.ZeroMemory(customization);
        }
    }

    private static void Append(IncrementalHash hash, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)data.Length));
        hash.AppendData(length);
        hash.AppendData(data);
    }

    private static void Append(Kmac256 mac, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)data.Length));
        mac.AppendData(length);
        mac.AppendData(data);
    }
}

/// <summary>Kind of an opened CS-22 record.</summary>
public enum AqsCs22RecordKind : byte
{
    Application = 0,
    KeyUpdateRequest = 1,
    KeyUpdateResponse = 2,
}

/// <summary>Result of <see cref="AqsCs22Session.Open"/>.</summary>
public sealed class AqsCs22Inbound
{
    internal AqsCs22Inbound(AqsCs22RecordKind kind, byte[] plaintext, byte[]? reply)
    {
        Kind = kind;
        Plaintext = plaintext;
        Reply = reply;
    }

    public AqsCs22RecordKind Kind { get; }

    /// <summary>Application plaintext; empty for key-update records.</summary>
    public byte[] Plaintext { get; }

    /// <summary>For a key-update request opened by the server: the response frame to send back.</summary>
    public byte[]? Reply { get; }
}

/// <summary>
/// AQS-CS-22 ordered session with post-compromise healing.
/// Frame: <c>AQFE || uint64 seq || uint32 phase || uint8 type || AQSC record (profile marker 22)</c>; the
/// 17-byte frame header is in the record AAD. Phase p uses traffic keys derived from root RK_p; within a
/// phase each direction ratchets one way every 2^16 records counted from the phase's first record.
/// The client starts a key update with <see cref="CreateKeyUpdateRequest"/>; the server answers through
/// <see cref="Open"/>. Each side moves its send direction to the new phase right after the response
/// (server: after sealing it; client: after opening it). It moves its receive direction when the first
/// frame of the new phase arrives. A key-update record that authenticates but cannot be processed
/// closes the session.
/// </summary>
public sealed class AqsCs22Session : IDisposable
{
    public const int RatchetIntervalRecords = 1 << 16;

    /// <summary>
    /// M3 defaults: the most records and the most plaintext bytes one direction may seal under a single key phase.
    /// A bare KEM says nothing about how much may be encrypted under the secret it hands over, so CS-22 states it.
    /// Reaching either cap fails closed and requires an explicit key update, which starts a new phase and a new
    /// budget. The byte cap keeps one phase far below the 128-bit block birthday bound of AES-256-GCM-SIV, and the
    /// record cap bounds how many (key, nonce) pairs exist under one phase (see draft-irtf-cfrg-aead-limits).
    /// </summary>
    public const ulong DefaultMaximumRecordsPerPhase = 1UL << 32;
    public const ulong DefaultMaximumBytesPerPhase = 1UL << 40;
    public const int MaximumRecordPlaintextLength = AqsCs4Session.MaximumRecordPlaintextLength;
    public const int MaximumApplicationAadLength = AqsCs4Session.MaximumApplicationAadLength;
    internal const string ControlKeyId = "aqs-cs22-key-update";
    private const int FrameHeaderSize = 17;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQFE"u8;

    private readonly object _sync = new();
    private readonly byte[] _transcript;
    private readonly ulong _epoch;
    private readonly bool _isClient;
    private readonly AqsCipher _cipher = new(22);
    private readonly AqsEnvelopeDecryptor _decryptor = new(22);
    private readonly Direction _send;
    private readonly Direction _receive;
    private readonly ulong _maximumRecordsPerPhase;
    private readonly ulong _maximumBytesPerPhase;
    private byte[] _root;
    private readonly byte[] _exporter;
    private uint _rootPhase;
    private byte[]? _pendingReceiveKey;   // next-phase receive key, waiting for the peer's first new-phase frame
    private MLKem? _pendingDecapsulationKey; // client: outstanding update
    private byte[]? _pendingEncapsulationKey;
    private bool _disposed;

    internal AqsCs22Session(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient,
        ReadOnlySpan<byte> root, ReadOnlySpan<byte> exporter, ReadOnlySpan<byte> transcript, ulong epoch, bool isClient,
        ulong startSequence = 0, ulong maximumRecordsPerPhase = DefaultMaximumRecordsPerPhase,
        ulong maximumBytesPerPhase = DefaultMaximumBytesPerPhase)
    {
        if (maximumRecordsPerPhase == 0 || maximumBytesPerPhase == 0)
            throw new CryptographicException("AQS-CS-22 usage caps must be positive.");
        _maximumRecordsPerPhase = maximumRecordsPerPhase;
        _maximumBytesPerPhase = maximumBytesPerPhase;
        if (clientToServer.Length != 32 || serverToClient.Length != 32 || root.Length != 64 || exporter.Length != 64 ||
            transcript.Length != 64)
            throw new CryptographicException("AQS-CS-22 session key, root, exporter, or transcript length is invalid.");
        _exporter = exporter.ToArray();
        _transcript = transcript.ToArray();
        _epoch = epoch;
        _isClient = isClient;
        _root = root.ToArray();
        _send = new Direction(isClient ? clientToServer : serverToClient, startSequence);
        _receive = new Direction(isClient ? serverToClient : clientToServer, startSequence);
    }

    /// <summary>Send/receive key phases and ratchet generations, for tests and audit.</summary>
    internal (uint SendPhase, uint ReceivePhase, ulong SendGeneration, ulong ReceiveGeneration) State
    {
        get { lock (_sync) return (_send.Phase, _receive.Phase, _send.Generation, _receive.Generation); }
    }

    /// <summary>
    /// Key-agreement output for applications: KMAC256(exporter secret, 0x00 || uint32 len(context) || context,
    /// length, "AQS-CS-22 exporter " || label). Both peers get identical bytes; different labels or contexts give
    /// independent keys. The exporter secret comes from the handshake and is not changed by key updates.
    /// </summary>
    public byte[] ExportKeyingMaterial(string label, ReadOnlySpan<byte> context, int length)
    {
        ArgumentNullException.ThrowIfNull(label);
        if (label.Length is < 1 or > 64 || label.Any(static c => c is < (char)0x21 or > (char)0x7E))
            throw new ArgumentException("Exporter label must be 1-64 printable ASCII characters without spaces.", nameof(label));
        if (length is < 16 or > 1024) throw new ArgumentOutOfRangeException(nameof(length));
        if (context.Length > ushort.MaxValue) throw new ArgumentOutOfRangeException(nameof(context));
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-22 exporter {label}");
            byte[] info = GC.AllocateUninitializedArray<byte>(5 + context.Length);
            info[0] = 0;
            BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(1), (uint)context.Length);
            context.CopyTo(info.AsSpan(5));
            try { return Kmac256.HashData(_exporter, info, length, customization); }
            finally
            {
                CryptographicOperations.ZeroMemory(info);
                CryptographicOperations.ZeroMemory(customization);
            }
        }
    }

    /// <summary>True while a client-initiated key update awaits its response.</summary>
    public bool KeyUpdatePending { get { lock (_sync) return _pendingDecapsulationKey is not null; } }

    public byte[] Seal(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (keyId == ControlKeyId) throw new ArgumentException("This key ID is reserved for CS-22 key updates.", nameof(keyId));
            return SealFrame(AqsCs22RecordKind.Application, keyId, plaintext, applicationAad);
        }
    }

    public byte[] Encrypt(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
        => Seal(keyId, plaintext, applicationAad);

    /// <summary>Client only: starts a key update and returns the request frame to send.</summary>
    public byte[] CreateKeyUpdateRequest()
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!_isClient) throw new InvalidOperationException("Only the CS-22 client initiates key updates.");
            if (_pendingDecapsulationKey is not null) throw new InvalidOperationException("A CS-22 key update is already pending.");
            if (_rootPhase == uint.MaxValue) throw new CryptographicException("AQS-CS-22 key phases exhausted; establish a new session.");
            AqsCs11Validation.RequireProviders();
            MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            byte[] encapsulationKey = key.ExportEncapsulationKey();
            try
            {
                byte[] frame = SealFrame(AqsCs22RecordKind.KeyUpdateRequest, ControlKeyId, encapsulationKey, default);
                _pendingDecapsulationKey = key;
                _pendingEncapsulationKey = encapsulationKey;
                return frame;
            }
            catch
            {
                key.Dispose();
                CryptographicOperations.ZeroMemory(encapsulationKey);
                throw;
            }
        }
    }

    /// <summary>
    /// Authenticates and opens the next frame of any kind. Application records return plaintext. A key-update
    /// request (server side) returns the response frame in <see cref="AqsCs22Inbound.Reply"/>, which the caller must
    /// send next. A key-update response (client side) completes the update. Invalid input throws and releases nothing.
    /// </summary>
    public AqsCs22Inbound Open(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!TryReadHeader(frame, out AqsCs22RecordKind kind, out uint phase))
                throw new CryptographicException("AQS record authentication or sequence validation failed.");
            bool control = kind != AqsCs22RecordKind.Application;
            byte[] plaintext = OpenFrame(frame, kind, phase, control ? ControlKeyId : expectedKeyId,
                control ? default : applicationAad);
            switch (kind)
            {
                case AqsCs22RecordKind.Application:
                    return new AqsCs22Inbound(kind, plaintext, null);
                case AqsCs22RecordKind.KeyUpdateRequest:
                    try { return new AqsCs22Inbound(kind, [], RespondToKeyUpdate(plaintext)); }
                    catch { Terminate(); throw; }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                default:
                    try { CompleteKeyUpdate(plaintext); return new AqsCs22Inbound(kind, [], null); }
                    catch { Terminate(); throw; }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
            }
        }
    }

    /// <summary>Opens the next frame, which must be an application record; throws for key-update records without consuming them.</summary>
    public byte[] Decrypt(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            // The type byte is read before authentication, so an attacker can set it. Refuse with the same exception
            // type as every other refused frame (CS-13 to CS-21 throw InvalidOperationException here, which a caller
            // that catches CryptographicException for bad input does not handle; found by the CS-22 fuzzer).
            if (TryReadHeader(frame, out AqsCs22RecordKind kind, out _) && kind != AqsCs22RecordKind.Application)
                throw new CryptographicException("This CS-22 frame is not an application record; key-update records are processed with Open.");
            return Open(expectedKeyId, frame, applicationAad).Plaintext;
        }
    }

    /// <summary>Opens the next application record into <paramref name="destination"/>; returns false on any failure.</summary>
    public bool TryOpen(string expectedKeyId, ReadOnlySpan<byte> frame, Span<byte> destination,
        out int bytesWritten, ReadOnlySpan<byte> applicationAad = default)
    {
        bytesWritten = 0;
        try
        {
            byte[] plaintext = Decrypt(expectedKeyId, frame, applicationAad);
            try
            {
                if (plaintext.Length > destination.Length) { CryptographicOperations.ZeroMemory(destination); return false; }
                plaintext.CopyTo(destination);
                bytesWritten = plaintext.Length;
                return true;
            }
            finally { CryptographicOperations.ZeroMemory(plaintext); }
        }
        catch (CryptographicException) { CryptographicOperations.ZeroMemory(destination); return false; }
        catch (InvalidOperationException) { CryptographicOperations.ZeroMemory(destination); return false; }
    }

    public void Dispose()
    {
        lock (_sync) Terminate();
    }

    /// <summary>
    /// Erases all key state. Called on dispose and when an authenticated key-update record cannot be
    /// processed: the sequence was consumed, so the session cannot continue safely and is closed.
    /// </summary>
    private void Terminate()
    {
        {
            if (_disposed) return;
            _disposed = true;
            _send.Clear();
            _receive.Clear();
            CryptographicOperations.ZeroMemory(_root);
            CryptographicOperations.ZeroMemory(_exporter);
            CryptographicOperations.ZeroMemory(_transcript);
            if (_pendingReceiveKey is not null) CryptographicOperations.ZeroMemory(_pendingReceiveKey);
            if (_pendingEncapsulationKey is not null) CryptographicOperations.ZeroMemory(_pendingEncapsulationKey);
            _pendingDecapsulationKey?.Dispose();
        }
    }

    // ---- key update ----

    private byte[] RespondToKeyUpdate(byte[] encapsulationKey)
    {
        if (_isClient) throw new CryptographicException("AQS-CS-22 client received a key-update request.");
        if (_pendingReceiveKey is not null || _rootPhase == uint.MaxValue)
            throw new CryptographicException("AQS-CS-22 key update is out of order.");
        if (encapsulationKey.Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes)
            throw new CryptographicException("AQS-CS-22 key-update request has an invalid ML-KEM-1024 key.");
        AqsCs11Validation.RequireProviders();
        using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, encapsulationKey);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] sharedSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        try
        {
            peer.Encapsulate(ciphertext, sharedSecret);
            uint nextPhase = _rootPhase + 1;
            // The response travels under the current send keys; the send direction switches right after it.
            byte[] response = SealFrame(AqsCs22RecordKind.KeyUpdateResponse, ControlKeyId, ciphertext, default);
            ApplyKeyUpdate(encapsulationKey, ciphertext, sharedSecret, nextPhase);
            return response;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            CryptographicOperations.ZeroMemory(ciphertext);
        }
    }

    private void CompleteKeyUpdate(byte[] ciphertext)
    {
        if (!_isClient || _pendingDecapsulationKey is null || _pendingEncapsulationKey is null)
            throw new CryptographicException("AQS-CS-22 unexpected key-update response.");
        if (ciphertext.Length != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes)
            throw new CryptographicException("AQS-CS-22 key-update response has an invalid ciphertext.");
        byte[] sharedSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        try
        {
            _pendingDecapsulationKey.Decapsulate(ciphertext, sharedSecret);
            ApplyKeyUpdate(_pendingEncapsulationKey, ciphertext, sharedSecret, _rootPhase + 1);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(sharedSecret);
            _pendingDecapsulationKey.Dispose();
            _pendingDecapsulationKey = null;
            CryptographicOperations.ZeroMemory(_pendingEncapsulationKey);
            _pendingEncapsulationKey = null;
        }
    }

    /// <summary>Derives RK_p and both phase-p traffic keys, switches the send direction now, and arms the receive switch.</summary>
    internal void ApplyKeyUpdate(ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> sharedSecret, uint phase)
    {
        if (phase != _rootPhase + 1) throw new CryptographicException("AQS-CS-22 key phase must advance by one.");
        AqsCs22KeySchedule.KeyUpdate(_root, sharedSecret, _transcript, _epoch, phase, encapsulationKey, ciphertext,
            out byte[] root, out byte[] c2s, out byte[] s2c);
        CryptographicOperations.ZeroMemory(_root);
        _root = root;
        _rootPhase = phase;
        byte[] sendKey = _isClient ? c2s : s2c;
        byte[] receiveKey = _isClient ? s2c : c2s;
        _send.EnterPhase(sendKey, phase, _send.Sequence);
        CryptographicOperations.ZeroMemory(sendKey);
        _pendingReceiveKey = receiveKey;
    }

    /// <summary>Test hook: seals a record of any type (used to check rejection of malformed control payloads).</summary>
    internal byte[] SealFrameForTest(AqsCs22RecordKind kind, ReadOnlySpan<byte> payload)
    {
        lock (_sync) return SealFrame(kind, ControlKeyId, payload, default);
    }

    // ---- framing ----

    private byte[] SealFrame(AqsCs22RecordKind kind, string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad)
    {
        if (plaintext.Length > MaximumRecordPlaintextLength || applicationAad.Length > MaximumApplicationAadLength)
            throw new CryptographicException("AQS record exceeds the CS-22 record/AAD limit.");
        if (_send.Exhausted) throw new CryptographicException("AQS-CS-22 send sequence exhausted; establish a new session.");
        // M3: fail closed at the phase budget. Checked before the sequence is consumed, so a refused record leaves
        // the session usable: the caller runs a key update, which starts a new phase with a fresh budget.
        //
        // The cap binds application records only. Key-update control records are the way out of a spent phase, so
        // capping them too would make the session fail stuck rather than fail closed: the limit would forbid the
        // one record that clears it. Control records are bounded anyway, since only one update may be outstanding.
        // Their bytes are still counted, which costs nothing because the phase ends immediately after.
        if (kind == AqsCs22RecordKind.Application &&
            (_send.PhaseRecords >= _maximumRecordsPerPhase ||
             _send.PhaseBytes + (ulong)plaintext.Length > _maximumBytesPerPhase))
            throw new CryptographicException(
                "AQS-CS-22 key phase reached its usage limit; run a key update before sealing more records.");
        _send.Advance(this);
        _send.CountUsage(plaintext.Length);
        Span<byte> header = stackalloc byte[FrameHeaderSize];
        WriteHeader(header, _send.Sequence, _send.Phase, kind);
        byte[] boundAad = BuildBoundAad(header, applicationAad);
        try
        {
            byte[] inner = _cipher.SealWithKeys(_send.AeadKey, _send.CommitmentKey, keyId, _epoch, _transcript, plaintext, boundAad);
            byte[] frame = GC.AllocateUninitializedArray<byte>(checked(FrameHeaderSize + inner.Length));
            header.CopyTo(frame);
            inner.CopyTo(frame, FrameHeaderSize);
            CryptographicOperations.ZeroMemory(inner);
            _send.Step();
            return frame;
        }
        finally { CryptographicOperations.ZeroMemory(boundAad); }
    }

    private byte[] OpenFrame(ReadOnlySpan<byte> frame, AqsCs22RecordKind kind, uint phase, string keyId, ReadOnlySpan<byte> applicationAad)
    {
        if (applicationAad.Length > MaximumApplicationAadLength || _receive.Exhausted ||
            BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(4, 8)) != _receive.Sequence)
            throw new CryptographicException("AQS record authentication or sequence validation failed.");
        bool entersPhase = phase != _receive.Phase;
        if (entersPhase && (_pendingReceiveKey is null || phase != _receive.Phase + 1))
            throw new CryptographicException("AQS record authentication or sequence validation failed.");

        // Authenticate under the candidate keys before committing any phase switch.
        Direction candidate = entersPhase ? _receive.Preview(_pendingReceiveKey!, phase) : _receive;
        try
        {
            candidate.Advance(this);
            byte[] boundAad = BuildBoundAad(frame[..FrameHeaderSize], applicationAad);
            byte[] staging = GC.AllocateUninitializedArray<byte>(frame.Length);
            try
            {
                if (!_decryptor.TryOpenWithKeys(candidate.AeadKey, candidate.CommitmentKey, keyId, _epoch, _transcript,
                        frame[FrameHeaderSize..], staging, out int written, boundAad))
                    throw new CryptographicException("AQS record authentication or sequence validation failed.");
                byte[] plaintext = staging.AsSpan(0, written).ToArray();
                if (entersPhase)
                {
                    _receive.Adopt(candidate);
                    CryptographicOperations.ZeroMemory(_pendingReceiveKey!);
                    _pendingReceiveKey = null;
                    candidate = _receive;
                }
                _receive.Step();
                return plaintext;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(staging);
                CryptographicOperations.ZeroMemory(boundAad);
            }
        }
        finally
        {
            if (!ReferenceEquals(candidate, _receive)) candidate.Clear();
        }
    }

    private bool TryReadHeader(ReadOnlySpan<byte> frame, out AqsCs22RecordKind kind, out uint phase)
    {
        kind = default;
        phase = 0;
        if (frame.Length <= FrameHeaderSize || frame.Length > MaximumFrameLength || !frame[..4].SequenceEqual(FrameMagic)) return false;
        byte type = frame[16];
        if (type > 2) return false;
        kind = (AqsCs22RecordKind)type;
        phase = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(12, 4));
        return true;
    }

    private static void WriteHeader(Span<byte> header, ulong sequence, uint phase, AqsCs22RecordKind kind)
    {
        FrameMagic.CopyTo(header);
        BinaryPrimitives.WriteUInt64BigEndian(header[4..], sequence);
        BinaryPrimitives.WriteUInt32BigEndian(header[12..], phase);
        header[16] = (byte)kind;
    }

    private static byte[] BuildBoundAad(ReadOnlySpan<byte> frameHeader, ReadOnlySpan<byte> applicationAad)
    {
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(FrameHeaderSize + sizeof(uint) + applicationAad.Length));
        frameHeader.CopyTo(result);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(FrameHeaderSize), checked((uint)applicationAad.Length));
        applicationAad.CopyTo(result.AsSpan(FrameHeaderSize + sizeof(uint)));
        return result;
    }

    /// <summary>One direction: sequence, phase, phase start, generation, traffic key, cached record keys.</summary>
    private sealed class Direction
    {
        private byte[] _trafficKey;
        private bool _keysValid;

        internal Direction(ReadOnlySpan<byte> initialTrafficKey, ulong startSequence)
        {
            _trafficKey = initialTrafficKey.ToArray();
            Sequence = startSequence;
            PhaseStart = 0;
            AeadKey = [];
            CommitmentKey = [];
        }

        internal ulong Sequence { get; private set; }
        internal uint Phase { get; private set; }
        internal ulong PhaseStart { get; private set; }
        internal ulong Generation { get; private set; }
        internal bool Exhausted { get; private set; }

        /// <summary>M3: records and plaintext bytes used under the current key phase, for the usage caps.</summary>
        internal ulong PhaseRecords { get; private set; }
        internal ulong PhaseBytes { get; private set; }

        /// <summary>Counts one record against this phase's budget. The caller checks the caps first.</summary>
        internal void CountUsage(int plaintextLength)
        {
            PhaseRecords = checked(PhaseRecords + 1);
            PhaseBytes = checked(PhaseBytes + (ulong)plaintextLength);
        }

        private void ResetPhaseUsage()
        {
            PhaseRecords = 0;
            PhaseBytes = 0;
        }
        internal byte[] AeadKey { get; private set; }
        internal byte[] CommitmentKey { get; private set; }

        /// <summary>Ratchets to the generation of the current sequence within the phase, deriving record keys once.</summary>
        internal void Advance(AqsCs22Session owner)
        {
            ulong target = (Sequence - PhaseStart) / RatchetIntervalRecords;
            while (Generation < target)
            {
                byte[] next = AqsCs22KeySchedule.Ratchet(_trafficKey, owner._epoch, Phase, Generation + 1);
                CryptographicOperations.ZeroMemory(_trafficKey);
                _trafficKey = next;
                Generation++;
                ClearRecordKeys();
            }
            if (_keysValid) return;
            owner._cipher.Candidate.DeriveRecordKeys(_trafficKey, owner._transcript, owner._epoch,
                out byte[] aeadKey, out byte[] commitmentKey);
            AeadKey = aeadKey;
            CommitmentKey = commitmentKey;
            _keysValid = true;
        }

        /// <summary>Replaces this direction's key with the first key of a new phase starting at <paramref name="start"/>.</summary>
        internal void EnterPhase(ReadOnlySpan<byte> phaseKey, uint phase, ulong start)
        {
            CryptographicOperations.ZeroMemory(_trafficKey);
            _trafficKey = phaseKey.ToArray();
            Phase = phase;
            PhaseStart = start;
            Generation = 0;
            ResetPhaseUsage();
            ClearRecordKeys();
        }

        /// <summary>A detached copy positioned at the current sequence in a new phase, used to authenticate before switching.</summary>
        internal Direction Preview(ReadOnlySpan<byte> phaseKey, uint phase)
        {
            return new Direction(phaseKey, Sequence) { Phase = phase, PhaseStart = Sequence, Exhausted = Exhausted };
        }

        /// <summary>Takes over a previewed direction's state; the old phase's keys are erased.</summary>
        internal void Adopt(Direction other)
        {
            Clear();
            _trafficKey = other._trafficKey;
            AeadKey = other.AeadKey;
            CommitmentKey = other.CommitmentKey;
            _keysValid = other._keysValid;
            Phase = other.Phase;
            PhaseStart = other.PhaseStart;
            Generation = other.Generation;
            ResetPhaseUsage();
            other._trafficKey = [];
            other.AeadKey = [];
            other.CommitmentKey = [];
            other._keysValid = false;
        }

        internal void Step()
        {
            if (Sequence == ulong.MaxValue) Exhausted = true;
            else Sequence++;
        }

        internal void Clear()
        {
            CryptographicOperations.ZeroMemory(_trafficKey);
            ClearRecordKeys();
        }

        private void ClearRecordKeys()
        {
            CryptographicOperations.ZeroMemory(AeadKey);
            CryptographicOperations.ZeroMemory(CommitmentKey);
            AeadKey = [];
            CommitmentKey = [];
            _keysValid = false;
        }
    }
}
