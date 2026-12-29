// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// AQS-CS-19 authenticates with the composite MLDSA87-ECDSA-P384-SHA512. In .NET 10 the CompositeMLDsa API
// is marked evaluation-only (SYSLIB5006): it can change or be removed. That is a real maturity caveat for
// this profile and is recorded in the specification, not just suppressed here. The suppression is
// file-wide because the composite type appears throughout the handshake.
#pragma warning disable SYSLIB5006
using System.Buffers.Binary;
using System.Aqs.Provider;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Algorithms;

// AQS-CS-19: assumption-footprint reduction (spec: docs/AQS-CS-19-Specification.md).
//
// CS-15 made the combiner's *inputs* diverse: session n >= 2 survives if MLWE holds, OR ECDLP holds, OR the
// continuity chain was never read out of the endpoint. CS-19 attacks what the combiner itself *assumes*, plus two
// properties a bare KEM never supplies. Three mechanisms, none of them a new primitive:
//
// M1. Dual-PRF extract. HKDF-Extract puts the salt in HMAC's key slot, so CS-14/CS-15 key HMAC with the public
//     transcript hash and put the secrets in the message. That is secure only if HMAC is a *dual*-PRF (a PRF in
//     either argument), which is assumed by the TLS 1.3 proofs and has never been proven. CS-19 XORs that term
//     with a second one that keys HMAC with the secret itself, so the schedule no longer *requires* the dual-PRF
//     property: it is secure if HMAC is a PRF in either position. See AqsCs19KeySchedule.Extract.
// M2. Key commitment, specified rather than incidental. The record layer's commitment tag is an HMAC under a key
//     derived from the record key, over length-framed nonce/AAD/ciphertext, and it is checked *before* decryption.
//     That makes a record bind to one key, which AES-256-GCM-SIV and ChaCha20-Poly1305 do not (RFC 9771 vocabulary;
//     the approach of draft-sullivan-cfrg-raae). CS-19 states and tests the property; the construction is CS-2's.
// M3. Enforced usage limits. ML-KEM hands over 32 bytes and says nothing about how much may be encrypted under
//     them. CS-19 caps records and bytes per key phase per direction and fails closed at the cap, requiring an
//     explicit key update (draft-irtf-cfrg-aead-limits).
//
// Carried from CS-15: the continuity chain as a fourth combiner input, with its fail-closed rules, binder and
// one-step recovery. Carried from CS-14: ephemeral ML-KEM-1024 and ephemeral-ephemeral P-256.
//
// NOT fixed here, and stated plainly: ML-KEM-1024 and ML-DSA-87 both rest on module lattices, so one advance
// against MLWE threatens key agreement and authentication together. Anthropic's 2026-11-30 lattice papers give a
// quasi-polynomial quantum algorithm for search Module-LWE at fixed rank; it is galactic at standardized
// parameters, but it is the right reason to want a second foundation. SLH-DSA remains unavailable here
// (SlhDsa.IsSupported = False) and no validated HQC/FrodoKEM provider exists, so true public-key diversity is
// still blocked. An in-house substitute would be new primitive math and is refused.
//
// - Ephemeral ML-KEM-1024 and ephemeral-ephemeral P-256 ECDH (CS-14): handshake keys depend on no long-term
//   key-establishment key, so they keep forward secrecy against later theft of server keys. The server holds only
//   an ML-DSA-87 identity key.
// - Combiner is exactly HKDF-SHA-512 with IKM = ss_kem || ss_ecdh || psk || chain (SP 800-56C two-step form).
// - The chain self-bootstraps on first contact (chain = 0^32, equal to CS-14) and advances from the handshake PRK,
//   so it is forward secure (old values erased) and self-healing: an attacker who reads the chain but misses one
//   later handshake's ephemeral secrets loses it permanently. A stolen static PSK never recovers; a chain does.
// - Continuity is fail-closed: once a peer holds a chain for an identity pair, a chain-less offer is rejected.
// - Optional 256-bit external PSK and the key-agreement exporter are kept from CS-14.
// Session, key updates, ratchet, and HMAC-SHA-256 commitment are CS-13's with CS-19 identifiers.

/// <summary>An external pre-shared key: identity of 1-255 bytes and a 32-byte secret. Dispose to erase the secret.</summary>
public sealed class AqsCs19Psk : IDisposable
{
    private readonly byte[] _key;
    private bool _disposed;

    public AqsCs19Psk(ReadOnlySpan<byte> identity, ReadOnlySpan<byte> key)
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
/// Per-peer continuity state: a 32-byte chain secret that accumulates across handshakes with one identity pair.
/// The application stores one of these per peer and passes it to every handshake; the handshake advances it on
/// success. Hold it as securely as a private key: it is the input that survives a break of ML-KEM and P-256.
/// </summary>
/// <remarks>
/// The chain identifier is derived from the identity pair, so no negotiation is needed:
/// <c>chainId = SHA-256("AQS-CS-19 chain id v1" || L(serverMldsaSpki) serverMldsaSpki || L(clientMldsaSpki) clientMldsaSpki)[0..16]</c>.
/// <para>
/// The server advances on <see cref="AqsCs19ServerHandshake.Accept"/> and the client on
/// <see cref="AqsCs19ClientHandshake.Complete"/>, so the server is never behind the client. The one reachable
/// desynchronization is the server being one ahead, when the client never processed the server confirmation.
/// Each side therefore keeps the previous value as well, and the server accepts an offer naming either its
/// current index or the previous one. Both stored values are erased on <see cref="Dispose"/>.
/// </para>
/// </remarks>
public sealed class AqsCs19ContinuityChain : IDisposable
{
    internal const int ChainSize = 32;
    internal const int ChainIdSize = 16;
    internal const int BinderSize = 32;

    private readonly byte[] _current = new byte[ChainSize];
    private readonly byte[] _previous = new byte[ChainSize];
    private bool _disposed;

    /// <summary>A chain that has not met this peer yet: the first handshake bootstraps it and equals CS-14.</summary>
    public AqsCs19ContinuityChain(ReadOnlySpan<byte> serverCompositeSpki, ReadOnlySpan<byte> clientCompositeSpki)
    {
        ChainId = ComputeChainId(serverCompositeSpki, clientCompositeSpki);
    }

    private AqsCs19ContinuityChain(byte[] chainId, ulong index, ReadOnlySpan<byte> current,
        ReadOnlySpan<byte> previous, bool hasPrevious)
    {
        ChainId = chainId;
        Index = index;
        current.CopyTo(_current);
        previous.CopyTo(_previous);
        HasChain = index != 0;
        HasPrevious = hasPrevious;
    }

    /// <summary>16-byte identifier of this identity pair's chain.</summary>
    public byte[] ChainId { get; }

    /// <summary>Number of handshakes that have contributed to the chain; 0 before first contact.</summary>
    public ulong Index { get; private set; }

    /// <summary>True once a handshake has contributed to the chain. A peer with a chain refuses chain-less offers.</summary>
    public bool HasChain { get; private set; }

    internal bool HasPrevious { get; private set; }

    internal static byte[] ComputeChainId(ReadOnlySpan<byte> serverCompositeSpki, ReadOnlySpan<byte> clientCompositeSpki)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("AQS-CS-19 chain id v1"u8);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)serverCompositeSpki.Length));
        hash.AppendData(length);
        hash.AppendData(serverCompositeSpki);
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)clientCompositeSpki.Length));
        hash.AppendData(length);
        hash.AppendData(clientCompositeSpki);
        byte[] full = hash.GetHashAndReset();
        byte[] id = full[..ChainIdSize];
        CryptographicOperations.ZeroMemory(full);
        return id;
    }

    /// <summary>The chain secret at <see cref="Index"/>, or 0^32 before first contact.</summary>
    internal ReadOnlySpan<byte> Current
    {
        get { ObjectDisposedException.ThrowIf(_disposed, this); return _current; }
    }

    internal ReadOnlySpan<byte> Previous
    {
        get { ObjectDisposedException.ThrowIf(_disposed, this); return _previous; }
    }

    /// <summary>
    /// Commits the next chain value. The new index follows the value that was consumed rather than this side's
    /// own counter, so a server that recovered through <paramref name="usedChain"/> being its previous value lands
    /// on the same index and secret as the client: one recovery resynchronizes the pair. The consumed value is kept
    /// as the previous one, which keeps that recovery available, and the superseded previous value is erased.
    /// </summary>
    /// <summary>Guards every read of the chain that a handshake depends on, and every commit.</summary>
    internal object Sync { get; } = new();

    /// <summary>Incremented by every commit; a handshake commits only if it is unchanged since the handshake read the chain.</summary>
    internal ulong Version { get; private set; }

    /// <summary>
    /// Commits only if no other handshake committed since this one read the chain (optimistic concurrency).
    /// Without it, two overlapping handshakes for one peer pair that finish in different orders on the two sides
    /// leave different chain values, and every later handshake for the pair is refused. Ported from CS-22.
    /// </summary>
    internal bool TryAdvance(ulong expectedVersion, ReadOnlySpan<byte> usedChain, ulong usedIndex, ReadOnlySpan<byte> next)
    {
        lock (Sync)
        {
            if (Version != expectedVersion) return false;
            Advance(usedChain, usedIndex, next);
            Version++;
            return true;
        }
    }

    private void Advance(ReadOnlySpan<byte> usedChain, ulong usedIndex, ReadOnlySpan<byte> next)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (next.Length != ChainSize || usedChain.Length != ChainSize)
            throw new CryptographicException("AQS-CS-19 chain value length is invalid.");
        CryptographicOperations.ZeroMemory(_previous);
        usedChain.CopyTo(_previous.AsSpan());
        HasPrevious = usedIndex != 0;
        CryptographicOperations.ZeroMemory(_current);
        next.CopyTo(_current);
        Index = checked(usedIndex + 1);
        HasChain = true;
    }

    /// <summary>
    /// Serializes the chain so the application can persist it:
    /// <c>"AQSCHN19" || 0x01 || uint8 flags || chainId || uint64 index || current || previous</c>.
    /// The output holds live secrets; store it encrypted at rest and erase the buffer afterwards.
    /// </summary>
    public byte[] Export()
    {
        lock (Sync) return ExportLocked();
    }

    private byte[] ExportLocked()
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        byte[] bytes = new byte[10 + ChainIdSize + 8 + (2 * ChainSize)];
        "AQSCHN19"u8.CopyTo(bytes);
        bytes[8] = 1;
        bytes[9] = (byte)((HasChain ? 1 : 0) | (HasPrevious ? 2 : 0));
        ChainId.CopyTo(bytes.AsSpan(10));
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(10 + ChainIdSize), Index);
        _current.CopyTo(bytes.AsSpan(18 + ChainIdSize));
        _previous.CopyTo(bytes.AsSpan(18 + ChainIdSize + ChainSize));
        return bytes;
    }

    /// <summary>Reads back an <see cref="Export"/> and checks that it belongs to this identity pair.</summary>
    public static AqsCs19ContinuityChain Import(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> serverCompositeSpki,
        ReadOnlySpan<byte> clientCompositeSpki)
    {
        int expected = 10 + ChainIdSize + 8 + (2 * ChainSize);
        if (bytes.Length != expected || !bytes[..8].SequenceEqual("AQSCHN19"u8) || bytes[8] != 1 || (bytes[9] & 0xFC) != 0)
            throw new CryptographicException("AQS-CS-19 chain state is malformed.");
        byte[] chainId = ComputeChainId(serverCompositeSpki, clientCompositeSpki);
        if (!CryptographicOperations.FixedTimeEquals(chainId, bytes.Slice(10, ChainIdSize)))
            throw new CryptographicException("AQS-CS-19 chain state belongs to a different identity pair.");
        ulong index = BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(10 + ChainIdSize, 8));
        bool hasChain = (bytes[9] & 1) != 0;
        if (hasChain != (index != 0))
            throw new CryptographicException("AQS-CS-19 chain state index and flags disagree.");
        return new AqsCs19ContinuityChain(chainId, index, bytes.Slice(18 + ChainIdSize, ChainSize),
            bytes.Slice(18 + ChainIdSize + ChainSize, ChainSize), (bytes[9] & 2) != 0);
    }

    public void Dispose()
    {
        _disposed = true;
        CryptographicOperations.ZeroMemory(_current);
        CryptographicOperations.ZeroMemory(_previous);
    }
}

/// <summary>
/// CS-19 client offer:
/// <c>AQH19 || 0x01 || 0x0F || uint16 len(p256) || uint16 len(ek) || uint8 len(pskId) || uint8 chainFlag ||
/// uint64 chainIndex || p256 || ek || pskId || binder</c>, where the 32-byte binder is present only when
/// <c>chainFlag</c> is 1.
/// </summary>
public static class AqsCs19Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH19"u8;
    private const int HeaderSize = 21;

    /// <summary>Returns the PSK identity named in an offer (empty when the client uses no PSK), so the server can look it up.</summary>
    public static byte[] ReadPskIdentity(ReadOnlySpan<byte> offer) => Import(offer).PskIdentity.ToArray();

    /// <summary>Returns the continuity chain index named in an offer, and 0 when the client offers no chain.</summary>
    public static ulong ReadChainIndex(ReadOnlySpan<byte> offer) => Import(offer).ChainIndex;

    internal static byte[] Build(ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> pskIdentity, ulong chainIndex, ReadOnlySpan<byte> chainBinder)
    {
        bool hasChain = !chainBinder.IsEmpty;
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + p256Spki.Length +
            encapsulationKey.Length + pskIdentity.Length + chainBinder.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 19;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)encapsulationKey.Length));
        bytes[11] = checked((byte)pskIdentity.Length);
        bytes[12] = (byte)(hasChain ? 1 : 0);
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(13), chainIndex);
        int offset = HeaderSize;
        p256Spki.CopyTo(bytes.AsSpan(offset)); offset += p256Spki.Length;
        encapsulationKey.CopyTo(bytes.AsSpan(offset)); offset += encapsulationKey.Length;
        pskIdentity.CopyTo(bytes.AsSpan(offset)); offset += pskIdentity.Length;
        chainBinder.CopyTo(bytes.AsSpan(offset));
        return bytes;
    }

    internal static Parsed Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 19)
            throw new CryptographicException("AQS-CS-19 offer has an invalid header or suite; downgrade is rejected.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[7..9]);
        int ekLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[9..11]);
        int pskLength = bytes[11];
        if (bytes[12] > 1) throw new CryptographicException("AQS-CS-19 offer chain flag is invalid.");
        bool hasChain = bytes[12] == 1;
        ulong chainIndex = BinaryPrimitives.ReadUInt64BigEndian(bytes[13..21]);
        int binderLength = hasChain ? AqsCs19ContinuityChain.BinderSize : 0;
        // A chain-bearing offer must name a started chain, and a chain-less one must not: the two fields cannot disagree.
        if (p256Length is < 32 or > 512 || ekLength != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes ||
            hasChain != (chainIndex != 0) ||
            bytes.Length != HeaderSize + p256Length + ekLength + pskLength + binderLength)
            throw new CryptographicException("AQS-CS-19 offer lengths are invalid.");
        int offset = HeaderSize + p256Length + ekLength;
        return new Parsed(bytes.Slice(HeaderSize, p256Length).ToArray(),
            bytes.Slice(HeaderSize + p256Length, ekLength).ToArray(),
            bytes.Slice(offset, pskLength).ToArray(),
            chainIndex,
            bytes.Slice(offset + pskLength, binderLength).ToArray());
    }

    internal sealed record Parsed(byte[] P256Spki, byte[] EncapsulationKey, byte[] PskIdentity,
        ulong ChainIndex, byte[] ChainBinder);
}

/// <summary>CS-19 server share: <c>AQR19 || 0x01 || 0x0F || uint16 len(p256) || uint16 len(ct) || p256 || ct</c>. The response is share || ML-DSA-87 signature.</summary>
internal static class AqsCs19ServerShare
{
    private static ReadOnlySpan<byte> Magic => "AQR19"u8;
    private const int HeaderSize = 11;

    internal static byte[] Build(ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> ciphertext)
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + p256Spki.Length + ciphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 19;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)ciphertext.Length));
        p256Spki.CopyTo(bytes.AsSpan(HeaderSize));
        ciphertext.CopyTo(bytes.AsSpan(HeaderSize + p256Spki.Length));
        return bytes;
    }

    /// <summary>Splits a response into share, P-256 SPKI, ciphertext and signature.</summary>
    internal static (byte[] Share, byte[] P256Spki, byte[] Ciphertext, byte[] Signature) Split(ReadOnlySpan<byte> response)
    {
        if (response.Length < HeaderSize || !response[..5].SequenceEqual(Magic) || response[5] != 1 || response[6] != 19)
            throw new CryptographicException("AQS-CS-19 server response has an invalid header or suite.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(response[7..9]);
        int ctLength = BinaryPrimitives.ReadUInt16BigEndian(response[9..11]);
        int shareLength = HeaderSize + p256Length + ctLength;
        // Composite signatures are variable length: the ECDSA half is DER encoded, so MLDSA87-ECDSA-P384-SHA512
        // usually lands a few bytes under its 4731-byte maximum. The length therefore has to be carried on the
        // wire. Deriving it by subtraction, the way the fixed-size ML-DSA profiles do, would reject short ones.
        if (p256Length is < 32 or > 512 || ctLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            response.Length < shareLength + 2)
            throw new CryptographicException("AQS-CS-19 server response lengths are invalid.");
        int sigLength = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(shareLength, 2));
        if (sigLength < 64 || sigLength > CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384.MaxSignatureSizeInBytes ||
            response.Length != shareLength + 2 + sigLength)
            throw new CryptographicException("AQS-CS-19 server response signature length is invalid.");
        return (response[..shareLength].ToArray(), response.Slice(HeaderSize, p256Length).ToArray(),
            response.Slice(HeaderSize + p256Length, ctLength).ToArray(), response.Slice(shareLength + 2, sigLength).ToArray());
    }
}

/// <summary>
/// CS-19 client handshake. <see cref="Start"/> creates ephemeral ML-KEM-1024 and P-256 keys and the offer;
/// <see cref="VerifyServerAndCreateClientProof"/> verifies the server response, derives keys, and erases the
/// ephemeral private keys; <see cref="Complete"/> checks the server confirmation, advances the continuity chain,
/// and returns the session. The chain only advances on a completed handshake.
/// </summary>
public sealed class AqsCs19ClientHandshake : IDisposable
{
    private readonly byte[] _serverCompositeSpki;
    private readonly byte[] _clientCompositeSpki;
    private readonly byte[] _context;
    private readonly ulong _epoch;
    private readonly byte[] _psk;
    private readonly byte[] _chain;
    private readonly ulong _chainIndex;
    private ulong _chainVersion;
    private readonly AqsCs19ContinuityChain? _chainState;
    private MLKem? _ephemeralKem;
    private ECDiffieHellman? _ephemeralP256;
    private byte[]? _transcript;
    private AqsCs11KeySet? _keys;
    private byte[]? _root;
    private byte[]? _exporter;
    private byte[]? _chainNext;
    private bool _disposed;

    private AqsCs19ClientHandshake(byte[] serverSpki, byte[] clientSpki, byte[] context, ulong epoch, byte[] psk,
        byte[] chain, ulong chainIndex, AqsCs19ContinuityChain? chainState, MLKem kem, ECDiffieHellman p256, byte[] offer)
    {
        _chainIndex = chainIndex;
        _serverCompositeSpki = serverSpki;
        _clientCompositeSpki = clientSpki;
        _context = context;
        _epoch = epoch;
        _psk = psk;
        _chain = chain;
        _chainState = chainState;
        _ephemeralKem = kem;
        _ephemeralP256 = p256;
        Offer = offer;
    }

    public byte[] Offer { get; }

    /// <summary>
    /// Starts a CS-19 handshake. Pass the stored <paramref name="chain"/> for this server, or null to run without
    /// continuity (first contact for an application that keeps no state; the handshake is then exactly CS-14's).
    /// When the chain has met this peer before, its secret authenticates the offer through a binder and is mixed
    /// into the combiner.
    /// </summary>
    public static AqsCs19ClientHandshake Start(ReadOnlySpan<byte> trustedServerCompositeSpki,
        ReadOnlySpan<byte> clientCompositeSpki, AqsCs7HandshakeContext context,
        AqsCs19ContinuityChain? chain = null, AqsCs19Psk? psk = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        AqsCs19Validation.ValidateCompositeSpki(trustedServerCompositeSpki);
        AqsCs19Validation.ValidateCompositeSpki(clientCompositeSpki);
        if (chain is not null && !CryptographicOperations.FixedTimeEquals(chain.ChainId,
                AqsCs19ContinuityChain.ComputeChainId(trustedServerCompositeSpki, clientCompositeSpki)))
            throw new CryptographicException("AQS-CS-19 chain belongs to a different identity pair.");
        byte[] pskKey = new byte[32];
        if (psk is not null) psk.Key.CopyTo(pskKey);
        byte[] chainKey = new byte[AqsCs19ContinuityChain.ChainSize];
        ulong chainIndexSnapshot = 0, chainVersion = 0;
        if (chain is not null)
            lock (chain.Sync)
            {
                if (chain.HasChain) { chain.Current.CopyTo(chainKey); chainIndexSnapshot = chain.Index; }
                chainVersion = chain.Version;
            }
        MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        ECDiffieHellman p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] ek = kem.ExportEncapsulationKey();
        byte[] p256Spki = p256.ExportSubjectPublicKeyInfo();
        byte[] binder = [];
        try
        {
            ReadOnlySpan<byte> pskIdentity = psk is null ? default : psk.Identity;
            ulong chainIndex = chainIndexSnapshot;
            if (chainIndex != 0)
                binder = AqsCs19KeySchedule.ChainBinder(chainKey, chain!.ChainId, chainIndex, ek, p256Spki, pskIdentity);
            byte[] offer = AqsCs19Offer.Build(p256Spki, ek, pskIdentity, chainIndex, binder);
            var handshake = new AqsCs19ClientHandshake(trustedServerCompositeSpki.ToArray(), clientCompositeSpki.ToArray(),
                context.ToProtocolContext(), context.Epoch, pskKey, chainKey, chainIndex, chain, kem, p256, offer);
            handshake._chainVersion = chainVersion;
            return handshake;
        }
        catch
        {
            kem.Dispose();
            p256.Dispose();
            CryptographicOperations.ZeroMemory(pskKey);
            CryptographicOperations.ZeroMemory(chainKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(binder); }
    }

    public AqsCs19ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverResponse, CompositeMLDsa clientCompositePrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientCompositePrivateKey);
        if (_keys is not null) throw new InvalidOperationException("AQS-CS-19 server was already authenticated.");
        if (clientCompositePrivateKey.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384)
            throw new CryptographicException("AQS-CS-19 requires ML-DSA-87 client authentication.");
        byte[] signerSpki = clientCompositePrivateKey.ExportSubjectPublicKeyInfo();
        using CompositeMLDsa serverKey = CompositeMLDsa.ImportSubjectPublicKeyInfo(_serverCompositeSpki);
        if (signerSpki.Length != _clientCompositeSpki.Length || !CryptographicOperations.FixedTimeEquals(signerSpki, _clientCompositeSpki))
            throw new CryptographicException("AQS-CS-19 client private key does not match the transcript-bound SPKI.");
        var (share, serverP256Spki, ciphertext, signature) = AqsCs19ServerShare.Split(serverResponse);
        byte[] transcript = AqsCs19KeySchedule.Transcript(_context, _serverCompositeSpki, _clientCompositeSpki, Offer, share);
        byte[] serverMessage = AqsCs19KeySchedule.SignatureMessage("server", transcript);
        byte[] clientMessage = AqsCs19KeySchedule.SignatureMessage("client", transcript);
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        bool success = false;
        try
        {
            if (serverKey.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384 || !serverKey.VerifyData(serverMessage, signature, null))
                throw new CryptographicException("AQS-CS-19 server authentication failed.");
            using ECDiffieHellman serverP256 = ECDiffieHellman.Create();
            serverP256.ImportSubjectPublicKeyInfo(serverP256Spki, out int read);
            if (read != serverP256Spki.Length || !AqsCs3KeySchedule.IsP256(serverP256))
                throw new CryptographicException("AQS-CS-19 server response contains an invalid P-256 key.");
            _ephemeralKem!.Decapsulate(ciphertext, kemSecret);
            classicalSecret = _ephemeralP256!.DeriveRawSecretAgreement(serverP256.PublicKey);
            _keys = AqsCs19KeySchedule.Derive(kemSecret, classicalSecret, _psk, _chain, transcript, _epoch,
                out _root, out _exporter, out _chainNext);
            _transcript = transcript;
            // Forward secrecy: the ephemeral private keys and the PSK copy are no longer needed. The chain input
            // is held until Complete, which is when the stored chain may advance past it.
            _ephemeralKem.Dispose(); _ephemeralKem = null;
            _ephemeralP256.Dispose(); _ephemeralP256 = null;
            CryptographicOperations.ZeroMemory(_psk);
            byte[] clientSignature = clientCompositePrivateKey.SignData(clientMessage, null);
            byte[] confirmation = AqsCs19KeySchedule.Confirmation(_keys.ClientConfirm, "client", transcript);
            success = true;
            return new AqsCs19ClientProof(_context.ToArray(), clientSignature, confirmation);
        }
        finally
        {
            if (!success) CryptographicOperations.ZeroMemory(transcript);
            CryptographicOperations.ZeroMemory(signerSpki);
            CryptographicOperations.ZeroMemory(serverMessage);
            CryptographicOperations.ZeroMemory(clientMessage);
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
        }
    }

    public AqsCs19Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_keys is null || _transcript is null || _root is null || _exporter is null || _chainNext is null)
            throw new CryptographicException("Authenticate the CS-19 server first.");
        byte[] expected = AqsCs19KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-19 server key confirmation failed.");
            var session = new AqsCs19Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _epoch, isClient: true);
            // The handshake is confirmed on both sides, so the chain may now advance.
            if (_chainState is not null && !_chainState.TryAdvance(_chainVersion, _chain, _chainIndex, _chainNext))
            {
                session.Dispose();
                throw new CryptographicException("AQS-CS-19 continuity chain changed during this handshake (another handshake completed first); start again.");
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
        _ephemeralP256?.Dispose();
        CryptographicOperations.ZeroMemory(_psk);
        CryptographicOperations.ZeroMemory(_chain);
        if (_chainNext is not null) CryptographicOperations.ZeroMemory(_chainNext);
        CryptographicOperations.ZeroMemory(_serverCompositeSpki);
        CryptographicOperations.ZeroMemory(_clientCompositeSpki);
        CryptographicOperations.ZeroMemory(_context);
        if (_transcript is not null) CryptographicOperations.ZeroMemory(_transcript);
        if (_root is not null) CryptographicOperations.ZeroMemory(_root);
        if (_exporter is not null) CryptographicOperations.ZeroMemory(_exporter);
        _keys?.Clear();
    }
}

public sealed class AqsCs19ClientProof(byte[] protocolContext, byte[] signature, byte[] confirmation) : IDisposable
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

public sealed class AqsCs19ServerAcceptance(AqsCs19Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs19Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

/// <summary>
/// CS-19 server handshake. <see cref="Respond"/> encapsulates to the client's ephemeral ML-KEM-1024 key, runs
/// ephemeral ECDH, signs the transcript, and derives keys; send <see cref="Response"/>. <see cref="Accept"/> then
/// verifies the client proof and consumes the challenge. The server needs only its ML-DSA-87 identity key.
/// </summary>
public sealed class AqsCs19ServerHandshake : IDisposable
{
    private readonly AqsCs7HandshakeContext _context;
    private readonly byte[] _contextBytes;
    private readonly byte[] _clientCompositeSpki;
    private readonly byte[] _transcript;
    private readonly AqsCs11KeySet _keys;
    private readonly byte[] _root;
    private readonly byte[] _exporter;
    private readonly byte[] _chainUsed;
    private readonly ulong _chainUsedIndex;
    private ulong _chainVersion;
    private readonly byte[] _chainNext;
    private readonly AqsCs19ContinuityChain? _chainState;
    private bool _disposed;

    private AqsCs19ServerHandshake(AqsCs7HandshakeContext context, byte[] contextBytes, byte[] clientSpki,
        byte[] transcript, AqsCs11KeySet keys, byte[] root, byte[] exporter, byte[] chainUsed, ulong chainUsedIndex,
        byte[] chainNext, AqsCs19ContinuityChain? chainState, byte[] response)
    {
        _chainUsed = chainUsed;
        _chainUsedIndex = chainUsedIndex;
        _context = context;
        _contextBytes = contextBytes;
        _clientCompositeSpki = clientSpki;
        _transcript = transcript;
        _keys = keys;
        _root = root;
        _exporter = exporter;
        _chainNext = chainNext;
        _chainState = chainState;
        Response = response;
    }

    /// <summary>Server share followed by the server's ML-DSA-87 signature; send it to the client.</summary>
    public byte[] Response { get; }

    public static AqsCs19ServerHandshake Respond(CompositeMLDsa serverCompositePrivateKey, ReadOnlySpan<byte> trustedClientCompositeSpki,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext context,
        AqsCs19ContinuityChain? chain = null, AqsCs19Psk? psk = null)
    {
        ArgumentNullException.ThrowIfNull(serverCompositePrivateKey);
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (serverCompositePrivateKey.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384)
            throw new CryptographicException("AQS-CS-19 requires ML-DSA-87 server authentication.");
        AqsCs19Validation.ValidateCompositeSpki(trustedClientCompositeSpki);
        if (!context.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-19 challenge is invalid or expired.");
        AqsCs19Offer.Parsed offer = AqsCs19Offer.Import(offerBytes);
        // PSK mode must match exactly; there is no fallback between PSK and non-PSK handshakes.
        if ((offer.PskIdentity.Length == 0) != (psk is null) ||
            (psk is not null && (psk.Identity.Length != offer.PskIdentity.Length ||
                                 !CryptographicOperations.FixedTimeEquals(psk.Identity, offer.PskIdentity))))
            throw new CryptographicException("AQS-CS-19 PSK identity does not match the offer.");
        byte[] chainKey;
        ulong chainVersion = 0;
        if (chain is null) chainKey = SelectChain(null, offer);
        else
            lock (chain.Sync)
            {
                chainKey = SelectChain(chain, offer);
                chainVersion = chain.Version;
            }
        using MLKem clientKem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, offer.EncapsulationKey);
        using ECDiffieHellman clientP256 = ECDiffieHellman.Create();
        clientP256.ImportSubjectPublicKeyInfo(offer.P256Spki, out int read);
        if (read != offer.P256Spki.Length || !AqsCs3KeySchedule.IsP256(clientP256))
            throw new CryptographicException("AQS-CS-19 offer contains an invalid P-256 key.");

        using ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[] pskKey = new byte[32];
        byte[] contextBytes = context.ToProtocolContext();
        byte[] serverSpki = serverCompositePrivateKey.ExportSubjectPublicKeyInfo();
        byte[]? transcript = null, message = null, root = null, exporter = null, chainNext = null;
        AqsCs11KeySet? keys = null;
        try
        {
            if (psk is not null) psk.Key.CopyTo(pskKey);
            clientKem.Encapsulate(ciphertext, kemSecret);
            classicalSecret = serverP256.DeriveRawSecretAgreement(clientP256.PublicKey);
            byte[] share = AqsCs19ServerShare.Build(serverP256.ExportSubjectPublicKeyInfo(), ciphertext);
            transcript = AqsCs19KeySchedule.Transcript(contextBytes, serverSpki, trustedClientCompositeSpki, offerBytes, share);
            message = AqsCs19KeySchedule.SignatureMessage("server", transcript);
            byte[] signature = serverCompositePrivateKey.SignData(message, null);
            keys = AqsCs19KeySchedule.Derive(kemSecret, classicalSecret, pskKey, chainKey, transcript, context.Epoch,
                out root, out exporter, out chainNext);
            byte[] signatureLength = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(signatureLength, checked((ushort)signature.Length));
            byte[] response = [.. share, .. signatureLength, .. signature];
            var result = new AqsCs19ServerHandshake(context, contextBytes, trustedClientCompositeSpki.ToArray(),
                transcript, keys, root, exporter, chainKey, offer.ChainIndex, chainNext, chain, response);
            result._chainVersion = chainVersion;
            transcript = null; keys = null; root = null; exporter = null; chainNext = null; chainKey = [];
            contextBytes = [];
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
            CryptographicOperations.ZeroMemory(pskKey);
            CryptographicOperations.ZeroMemory(chainKey);
            CryptographicOperations.ZeroMemory(serverSpki);
            CryptographicOperations.ZeroMemory(contextBytes);
            if (message is not null) CryptographicOperations.ZeroMemory(message);
            if (transcript is not null) CryptographicOperations.ZeroMemory(transcript);
            if (root is not null) CryptographicOperations.ZeroMemory(root);
            if (exporter is not null) CryptographicOperations.ZeroMemory(exporter);
            if (chainNext is not null) CryptographicOperations.ZeroMemory(chainNext);
            keys?.Clear();
        }
    }

    /// <summary>
    /// Chooses which stored chain secret this offer refers to and verifies the client's binder against it.
    /// <para>
    /// Continuity is fail-closed in both directions: a server holding a chain for this pair rejects a chain-less
    /// offer, so an attacker cannot strip continuity to force CS-14-level security, and a server holding none
    /// rejects an offer that claims one. The accepted indices are the stored index and, when a previous value is
    /// retained, one below it; nothing else is tried, and a bad binder is rejected rather than downgraded.
    /// </para>
    /// </summary>
    private static byte[] SelectChain(AqsCs19ContinuityChain? chain, AqsCs19Offer.Parsed offer)
    {
        bool offered = offer.ChainIndex != 0;
        bool stored = chain is not null && chain.HasChain;
        if (stored && !offered)
            throw new CryptographicException("AQS-CS-19 offer drops a continuity chain this peer holds; downgrade is rejected.");
        if (!offered) return new byte[AqsCs19ContinuityChain.ChainSize];
        if (!stored)
            throw new CryptographicException("AQS-CS-19 offer claims a continuity chain this peer does not hold.");

        ReadOnlySpan<byte> candidate;
        if (offer.ChainIndex == chain!.Index) candidate = chain.Current;
        else if (chain.HasPrevious && offer.ChainIndex == chain.Index - 1) candidate = chain.Previous;
        else throw new CryptographicException("AQS-CS-19 continuity chain index is out of step; re-enrol the peer.");

        byte[] expected = AqsCs19KeySchedule.ChainBinder(candidate, chain.ChainId, offer.ChainIndex,
            offer.EncapsulationKey, offer.P256Spki, offer.PskIdentity);
        try
        {
            if (offer.ChainBinder.Length != expected.Length ||
                !CryptographicOperations.FixedTimeEquals(expected, offer.ChainBinder))
                throw new CryptographicException("AQS-CS-19 continuity chain binder is invalid.");
            return candidate.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    /// <summary>
    /// Verifies the client's ML-DSA-87 signature and key confirmation, rechecks freshness, and atomically consumes
    /// the challenge. A failure leaves the challenge unconsumed. On success this handshake object is spent.
    /// </summary>
    public AqsCs19ServerAcceptance Accept(AqsCs19ClientProof proof, IAqsCs7ReplayStore replayStore)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        if (proof.ProtocolContext.Length != _contextBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(proof.ProtocolContext, _contextBytes))
            throw new CryptographicException("AQS-CS-19 issued context does not match.");
        byte[] clientMessage = AqsCs19KeySchedule.SignatureMessage("client", _transcript);
        byte[] expectedClient = AqsCs19KeySchedule.Confirmation(_keys.ClientConfirm, "client", _transcript);
        try
        {
            using CompositeMLDsa clientAuth = CompositeMLDsa.ImportSubjectPublicKeyInfo(_clientCompositeSpki);
            if (clientAuth.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384 || !clientAuth.VerifyData(clientMessage, proof.Signature, null))
                throw new CryptographicException("AQS-CS-19 client authentication failed.");
            if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                throw new CryptographicException("AQS-CS-19 client key confirmation failed.");
            if (!_context.IsAcceptableAt(DateTimeOffset.UtcNow) || !replayStore.TryConsume(_context))
                throw new CryptographicException("AQS-CS-19 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs19KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
            var session = new AqsCs19Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _context.Epoch, isClient: false);
            // The client is authenticated and key-confirmed, so the chain may advance. The server advances before
            // the client does, which is why the only reachable desynchronization is the server being one ahead.
            if (_chainState is not null && !_chainState.TryAdvance(_chainVersion, _chainUsed, _chainUsedIndex, _chainNext))
            {
                // The challenge is already consumed, so this handshake cannot be retried; the client starts a new one.
                session.Dispose();
                throw new CryptographicException("AQS-CS-19 continuity chain changed during this handshake (another handshake completed first); start again.");
            }
            Dispose();
            return new AqsCs19ServerAcceptance(session, serverConfirmation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(clientMessage);
            CryptographicOperations.ZeroMemory(expectedClient);
        }
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        CryptographicOperations.ZeroMemory(_contextBytes);
        CryptographicOperations.ZeroMemory(_clientCompositeSpki);
        CryptographicOperations.ZeroMemory(_transcript);
        CryptographicOperations.ZeroMemory(_root);
        CryptographicOperations.ZeroMemory(_exporter);
        CryptographicOperations.ZeroMemory(_chainUsed);
        CryptographicOperations.ZeroMemory(_chainNext);
        _keys.Clear();
    }
}

internal static class AqsCs19KeySchedule
{
    private static ReadOnlySpan<byte> Domain => "AQS-CS-19 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract KMAC v1"u8;

    /// <summary>TH = SHA-512(DOMAIN18 || L(ctx) ctx || L(serverMldsa) || L(clientMldsa) || L(offer) offer || L(share) share).</summary>
    internal static byte[] Transcript(ReadOnlySpan<byte> context, ReadOnlySpan<byte> serverMldsaSpki,
        ReadOnlySpan<byte> clientMldsaSpki, ReadOnlySpan<byte> offer, ReadOnlySpan<byte> serverShare)
    {
        // Gap B: SHA3-512, not SHA-512. Keccak is already a hard dependency through FIPS 203 and FIPS 204, so
        // using it here removes SHA-2 from the trust base rather than adding a second hash family, and SHA-3 is
        // indifferentiable from a random oracle where Merkle-Damgard SHA-2 is not. Output is still 64 bytes.
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512);
        hash.AppendData(Domain);
        Append(hash, context);
        Append(hash, serverMldsaSpki);
        Append(hash, clientMldsaSpki);
        Append(hash, offer);
        Append(hash, serverShare);
        return hash.GetHashAndReset();
    }

    /// <summary>
    /// Proof that the client holds the chain secret, bound to this offer's ephemeral keys so it cannot be replayed
    /// into another offer:
    /// <c>binder = first32(HMAC-SHA-512(chain, "AQS-CS-19 chain binder v1" || chainId || uint64 index ||
    /// L(ek) ek || L(p256) p256 || uint8 pskMode || L(pskId) pskId))</c>.
    /// </summary>
    internal static byte[] ChainBinder(ReadOnlySpan<byte> chain, ReadOnlySpan<byte> chainId, ulong index,
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> pskIdentity)
    {
        if (chain.Length != AqsCs19ContinuityChain.ChainSize || chainId.Length != AqsCs19ContinuityChain.ChainIdSize)
            throw new CryptographicException("AQS-CS-19 chain or chain identifier length is invalid.");
        // The binder message uses the same length-prefixed encoding as the transcript.
        using var mac = new Kmac256(chain, "AQS-CS-19 chain binder v1"u8);
        Span<byte> number = stackalloc byte[8];
        mac.AppendData(chainId);
        BinaryPrimitives.WriteUInt64BigEndian(number, index);
        mac.AppendData(number);
        Append(mac, encapsulationKey);
        Append(mac, p256Spki);
        Span<byte> pskMode = stackalloc byte[1];
        pskMode[0] = (byte)(pskIdentity.IsEmpty ? 0 : 1);
        mac.AppendData(pskMode);
        Append(mac, pskIdentity);
        return mac.GetHashAndReset(AqsCs19ContinuityChain.BinderSize);
    }

    /// <summary>
    /// M1, the dual-PRF extract. HKDF-Extract (RFC 5869) and the SP 800-56C two-step form put the salt in HMAC's
    /// key slot, so CS-14 and CS-15 computed <c>HMAC(key = TH, msg = IKM)</c>: HMAC keyed with a public value, with
    /// all the entropy in the message. That is a secure extractor only if HMAC is a <em>dual</em>-PRF, meaning a PRF
    /// in either argument. The TLS 1.3 proofs assume exactly this, and it has never been proven for HMAC.
    /// <para>CS-19 removes the dependence by XORing in a second term that keys HMAC with the secret:</para>
    /// <code>
    /// PRK_salt   = KMAC256(key = TH,  msg = IKM, 64, "AQS-CS-19 extract v1")        // SP 800-56C shape
    /// PRK_secret = KMAC256(key = IKM, msg = TH,  64, "AQS-CS-19 dual extract v1")   // secret in the key slot
    /// PRK        = PRK_salt XOR PRK_secret
    /// </code>
    /// <para>
    /// PRK_secret needs only the ordinary PRF assumption. Keeping PRK_salt unchanged means the SP 800-56C term is
    /// still present for conformance review, and the XOR is the textbook OR-combiner: it is pseudorandom if either
    /// term is. The combiner's independence argument is heuristic here, because both terms read the same TH and
    /// IKM; an adversary controls neither, since TH commits to both peers' ephemeral keys. This needs review and
    /// is recorded as an open gate, not a proof.
    /// </para>
    /// </summary>
    internal static byte[] Extract(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> transcript)
    {
        byte[] saltKeyed = Kmac256.HashData(transcript, ikm, 64, "AQS-CS-19 extract v1"u8);
        try
        {
            byte[] secretKeyed = Kmac256.HashData(ikm, transcript, 64, "AQS-CS-19 dual extract v1"u8);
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
    /// Combiner: PRK is the dual-PRF extract of <see cref="Extract"/> over IKM = ss_kem || ss_ecdh || psk || chain,
    /// each 32 bytes, with psk = 0^32 when no PSK is configured and chain = 0^32 before first contact (both modes,
    /// the PSK identity and the chain index are in TH). Keys are KMAC256(PRK, uint64 epoch, len, "AQS-CS-19 label").
    /// <para>
    /// <paramref name="chainNext"/> is the chain value for the following handshake. It depends on this handshake's
    /// ephemeral secrets, which is what makes the chain self-healing, and the caller erases the value it replaces.
    /// </para>
    /// </summary>
    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> classical, ReadOnlySpan<byte> psk,
        ReadOnlySpan<byte> chain, ReadOnlySpan<byte> transcript, ulong epoch, out byte[] root, out byte[] exporter,
        out byte[] chainNext)
    {
        if (kem.Length != 32 || classical.Length != 32 || psk.Length != 32 || chain.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-19 secret or transcript length is invalid.");
        byte[] ikm = GC.AllocateUninitializedArray<byte>(128);
        kem.CopyTo(ikm);
        classical.CopyTo(ikm.AsSpan(32));
        psk.CopyTo(ikm.AsSpan(64));
        chain.CopyTo(ikm.AsSpan(96));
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
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-19 {role} key confirmation v1");
        try { return Kmac256.HashData(key, transcript, 32, customization); }
        finally { CryptographicOperations.ZeroMemory(customization); }
    }

    internal static byte[] SignatureMessage(string role, ReadOnlySpan<byte> transcript)
    {
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-19 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    /// <summary>Within key phase p: TK_{g+1} = KMAC256(TK_g, epoch || uint32 p || uint64 g+1, 32, "AQS-CS-19 traffic ratchet v1").</summary>
    internal static byte[] Ratchet(ReadOnlySpan<byte> trafficKey, ulong epoch, uint phase, ulong nextGeneration)
    {
        Span<byte> info = stackalloc byte[20];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        BinaryPrimitives.WriteUInt32BigEndian(info[8..], phase);
        BinaryPrimitives.WriteUInt64BigEndian(info[12..], nextGeneration);
        byte[] next = Kmac256.HashData(trafficKey, info, 32, "AQS-CS-19 traffic ratchet v1"u8);
        CryptographicOperations.ZeroMemory(info);
        return next;
    }

    /// <summary>KMAC256(PRK, uint64 epoch, 64, "AQS-CS-19 &lt;label&gt;"). KMAC emits the requested length directly,
    /// so unlike HKDF-Expand there is no counter byte and no truncation of a longer block.</summary>
    private static byte[] ExpandFull(ReadOnlySpan<byte> prk, string label, ulong epoch) => ExpandTo(prk, label, epoch, 64);

    private static byte[] ExpandTo(ReadOnlySpan<byte> prk, string label, ulong epoch, int length)
    {
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-19 {label}");
        Span<byte> info = stackalloc byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        try { return Kmac256.HashData(prk, info, length, customization); }
        finally { CryptographicOperations.ZeroMemory(customization); }
    }

    /// <summary>
    /// Key update p (p >= 1). UT_p = SHA3-512("AQS-CS-19 key update v1" || TH || uint32 p || L(ek) ek || L(ct) ct).
    /// RK_p = KMAC256(UT_p, RK_{p-1} || ss, 64, "AQS-CS-19 key update v1"). Then
    /// TK_d^(p) = KMAC256(RK_p, uint64 epoch || uint32 p, 32, "AQS-CS-19 &lt;d&gt; phase").
    /// </summary>
    internal static void KeyUpdate(ReadOnlySpan<byte> previousRoot, ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> transcript, ulong epoch, uint phase, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> ciphertext, out byte[] root, out byte[] c2s, out byte[] s2c)
    {
        if (previousRoot.Length != 64 || sharedSecret.Length != 32 || transcript.Length != 64 || phase == 0)
            throw new CryptographicException("AQS-CS-19 key-update input is invalid.");
        byte[] updateTranscript;
        using (IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            Span<byte> p = stackalloc byte[4];
            hash.AppendData("AQS-CS-19 key update v1"u8);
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
            root = Kmac256.HashData(updateTranscript, mix, 64, "AQS-CS-19 key update v1"u8);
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
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-19 {direction} phase");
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

    private static byte[] Expand(ReadOnlySpan<byte> prk, string label, ulong epoch) => ExpandTo(prk, label, epoch, 32);

    private static void Append(IncrementalHash hash, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)data.Length));
        hash.AppendData(length);
        hash.AppendData(data);
    }

    /// <summary>The same length-prefixed encoding for a KMAC instance, which is not an <see cref="IncrementalHash"/>.</summary>
    private static void Append(Kmac256 mac, ReadOnlySpan<byte> data)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)data.Length));
        mac.AppendData(length);
        mac.AppendData(data);
    }
}

/// <summary>Kind of an opened CS-19 record.</summary>
public enum AqsCs19RecordKind : byte
{
    Application = 0,
    KeyUpdateRequest = 1,
    KeyUpdateResponse = 2,
}

/// <summary>Result of <see cref="AqsCs19Session.Open"/>.</summary>
public sealed class AqsCs19Inbound
{
    internal AqsCs19Inbound(AqsCs19RecordKind kind, byte[] plaintext, byte[]? reply)
    {
        Kind = kind;
        Plaintext = plaintext;
        Reply = reply;
    }

    public AqsCs19RecordKind Kind { get; }

    /// <summary>Application plaintext; empty for key-update records.</summary>
    public byte[] Plaintext { get; }

    /// <summary>For a key-update request opened by the server: the response frame to send back.</summary>
    public byte[]? Reply { get; }
}

/// <summary>
/// AQS-CS-19 ordered session with post-compromise healing.
/// Frame: <c>AQFB || uint64 seq || uint32 phase || uint8 type || AQSC record (profile marker 18)</c>; the
/// 17-byte frame header is in the record AAD. Phase p uses traffic keys derived from root RK_p; within a
/// phase each direction ratchets one way every 2^16 records counted from the phase's first record.
/// The client starts a key update with <see cref="CreateKeyUpdateRequest"/>; the server answers through
/// <see cref="Open"/>. Each side moves its send direction to the new phase right after the response
/// (server: after sealing it; client: after opening it). It moves its receive direction when the first
/// frame of the new phase arrives. A key-update record that authenticates but cannot be processed
/// closes the session.
/// </summary>
public sealed class AqsCs19Session : IDisposable
{
    public const int RatchetIntervalRecords = 1 << 16;

    /// <summary>
    /// M3 defaults: the most records and the most plaintext bytes one direction may seal under a single key phase.
    /// A bare KEM says nothing about how much may be encrypted under the secret it hands over, so CS-19 states it.
    /// Reaching either cap fails closed and requires an explicit key update, which starts a new phase and a new
    /// budget. The byte cap keeps one phase far below the 128-bit block birthday bound of AES-256-GCM-SIV, and the
    /// record cap bounds how many (key, nonce) pairs exist under one phase (see draft-irtf-cfrg-aead-limits).
    /// </summary>
    public const ulong DefaultMaximumRecordsPerPhase = 1UL << 32;
    public const ulong DefaultMaximumBytesPerPhase = 1UL << 40;
    public const int MaximumRecordPlaintextLength = AqsCs4Session.MaximumRecordPlaintextLength;
    public const int MaximumApplicationAadLength = AqsCs4Session.MaximumApplicationAadLength;
    internal const string ControlKeyId = "aqs-cs18-key-update";
    private const int FrameHeaderSize = 17;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQFB"u8;

    private readonly object _sync = new();
    private readonly byte[] _transcript;
    private readonly ulong _epoch;
    private readonly bool _isClient;
    private readonly AqsCipher _cipher = new(16);
    private readonly AqsEnvelopeDecryptor _decryptor = new(16);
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

    internal AqsCs19Session(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient,
        ReadOnlySpan<byte> root, ReadOnlySpan<byte> exporter, ReadOnlySpan<byte> transcript, ulong epoch, bool isClient,
        ulong startSequence = 0, ulong maximumRecordsPerPhase = DefaultMaximumRecordsPerPhase,
        ulong maximumBytesPerPhase = DefaultMaximumBytesPerPhase)
    {
        if (maximumRecordsPerPhase == 0 || maximumBytesPerPhase == 0)
            throw new CryptographicException("AQS-CS-19 usage caps must be positive.");
        _maximumRecordsPerPhase = maximumRecordsPerPhase;
        _maximumBytesPerPhase = maximumBytesPerPhase;
        if (clientToServer.Length != 32 || serverToClient.Length != 32 || root.Length != 64 || exporter.Length != 64 ||
            transcript.Length != 64)
            throw new CryptographicException("AQS-CS-19 session key, root, exporter, or transcript length is invalid.");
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
    /// length, "AQS-CS-19 exporter " || label). Both peers get identical bytes; different labels or contexts give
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
            byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-19 exporter {label}");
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
            if (keyId == ControlKeyId) throw new ArgumentException("This key ID is reserved for CS-19 key updates.", nameof(keyId));
            return SealFrame(AqsCs19RecordKind.Application, keyId, plaintext, applicationAad);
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
            if (!_isClient) throw new InvalidOperationException("Only the CS-19 client initiates key updates.");
            if (_pendingDecapsulationKey is not null) throw new InvalidOperationException("A CS-19 key update is already pending.");
            if (_rootPhase == uint.MaxValue) throw new CryptographicException("AQS-CS-19 key phases exhausted; establish a new session.");
            AqsCs11Validation.RequireProviders();
            MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            byte[] encapsulationKey = key.ExportEncapsulationKey();
            try
            {
                byte[] frame = SealFrame(AqsCs19RecordKind.KeyUpdateRequest, ControlKeyId, encapsulationKey, default);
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
    /// request (server side) returns the response frame in <see cref="AqsCs19Inbound.Reply"/>, which the caller must
    /// send next. A key-update response (client side) completes the update. Invalid input throws and releases nothing.
    /// </summary>
    public AqsCs19Inbound Open(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!TryReadHeader(frame, out AqsCs19RecordKind kind, out uint phase))
                throw new CryptographicException("AQS record authentication or sequence validation failed.");
            bool control = kind != AqsCs19RecordKind.Application;
            byte[] plaintext = OpenFrame(frame, kind, phase, control ? ControlKeyId : expectedKeyId,
                control ? default : applicationAad);
            switch (kind)
            {
                case AqsCs19RecordKind.Application:
                    return new AqsCs19Inbound(kind, plaintext, null);
                case AqsCs19RecordKind.KeyUpdateRequest:
                    try { return new AqsCs19Inbound(kind, [], RespondToKeyUpdate(plaintext)); }
                    catch { Terminate(); throw; }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                default:
                    try { CompleteKeyUpdate(plaintext); return new AqsCs19Inbound(kind, [], null); }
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
            if (TryReadHeader(frame, out AqsCs19RecordKind kind, out _) && kind != AqsCs19RecordKind.Application)
                throw new CryptographicException("This CS-19 frame is not an application record; key-update records are processed with Open.");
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
        if (_isClient) throw new CryptographicException("AQS-CS-19 client received a key-update request.");
        if (_pendingReceiveKey is not null || _rootPhase == uint.MaxValue)
            throw new CryptographicException("AQS-CS-19 key update is out of order.");
        if (encapsulationKey.Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes)
            throw new CryptographicException("AQS-CS-19 key-update request has an invalid ML-KEM-1024 key.");
        AqsCs11Validation.RequireProviders();
        using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, encapsulationKey);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] sharedSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        try
        {
            peer.Encapsulate(ciphertext, sharedSecret);
            uint nextPhase = _rootPhase + 1;
            // The response travels under the current send keys; the send direction switches right after it.
            byte[] response = SealFrame(AqsCs19RecordKind.KeyUpdateResponse, ControlKeyId, ciphertext, default);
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
            throw new CryptographicException("AQS-CS-19 unexpected key-update response.");
        if (ciphertext.Length != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes)
            throw new CryptographicException("AQS-CS-19 key-update response has an invalid ciphertext.");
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
        if (phase != _rootPhase + 1) throw new CryptographicException("AQS-CS-19 key phase must advance by one.");
        AqsCs19KeySchedule.KeyUpdate(_root, sharedSecret, _transcript, _epoch, phase, encapsulationKey, ciphertext,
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
    internal byte[] SealFrameForTest(AqsCs19RecordKind kind, ReadOnlySpan<byte> payload)
    {
        lock (_sync) return SealFrame(kind, ControlKeyId, payload, default);
    }

    // ---- framing ----

    private byte[] SealFrame(AqsCs19RecordKind kind, string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad)
    {
        if (plaintext.Length > MaximumRecordPlaintextLength || applicationAad.Length > MaximumApplicationAadLength)
            throw new CryptographicException("AQS record exceeds the CS-19 record/AAD limit.");
        if (_send.Exhausted) throw new CryptographicException("AQS-CS-19 send sequence exhausted; establish a new session.");
        // M3: fail closed at the phase budget. Checked before the sequence is consumed, so a refused record leaves
        // the session usable: the caller runs a key update, which starts a new phase with a fresh budget.
        //
        // The cap binds application records only. Key-update control records are the way out of a spent phase, so
        // capping them too would make the session fail stuck rather than fail closed: the limit would forbid the
        // one record that clears it. Control records are bounded anyway, since only one update may be outstanding.
        // Their bytes are still counted, which costs nothing because the phase ends immediately after.
        if (kind == AqsCs19RecordKind.Application &&
            (_send.PhaseRecords >= _maximumRecordsPerPhase ||
             _send.PhaseBytes + (ulong)plaintext.Length > _maximumBytesPerPhase))
            throw new CryptographicException(
                "AQS-CS-19 key phase reached its usage limit; run a key update before sealing more records.");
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

    private byte[] OpenFrame(ReadOnlySpan<byte> frame, AqsCs19RecordKind kind, uint phase, string keyId, ReadOnlySpan<byte> applicationAad)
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

    private bool TryReadHeader(ReadOnlySpan<byte> frame, out AqsCs19RecordKind kind, out uint phase)
    {
        kind = default;
        phase = 0;
        if (frame.Length <= FrameHeaderSize || frame.Length > MaximumFrameLength || !frame[..4].SequenceEqual(FrameMagic)) return false;
        byte type = frame[16];
        if (type > 2) return false;
        kind = (AqsCs19RecordKind)type;
        phase = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(12, 4));
        return true;
    }

    private static void WriteHeader(Span<byte> header, ulong sequence, uint phase, AqsCs19RecordKind kind)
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
        internal void Advance(AqsCs19Session owner)
        {
            ulong target = (Sequence - PhaseStart) / RatchetIntervalRecords;
            while (Generation < target)
            {
                byte[] next = AqsCs19KeySchedule.Ratchet(_trafficKey, owner._epoch, Phase, Generation + 1);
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

/// <summary>
/// AQS-CS-19 identity key validation. CS-11 through CS-18 authenticate with bare ML-DSA-87; CS-19 authenticates
/// with the composite MLDSA87-ECDSA-P384-SHA512, so it needs its own encoding check. The composite SPKI is a
/// different OID and a different length (2710 bytes against ML-DSA-87's 2614), which is what makes a CS-18 key
/// fail closed here rather than being silently accepted with only its lattice half checked.
/// </summary>
internal static class AqsCs19Validation
{
    internal static void ValidateCompositeSpki(ReadOnlySpan<byte> spki)
    {
        if (spki.Length is < 64 or > 16384)
            throw new CryptographicException("AQS-CS-19 composite ML-DSA key encoding length is invalid.");
        using CompositeMLDsa key = CompositeMLDsa.ImportSubjectPublicKeyInfo(spki);
        if (key.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384)
            throw new CryptographicException("AQS-CS-19 requires MLDSA87-ECDSA-P384-SHA512; downgrade is rejected.");
    }
}
