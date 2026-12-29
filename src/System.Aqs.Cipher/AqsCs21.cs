// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// AQS-CS-21 authenticates with BOTH the composite MLDSA87-ECDSA-P384-SHA512 and SLH-DSA-SHA2-256f.
// Two .NET APIs used here are evaluation-only (SYSLIB5006): CompositeMLDsa and SlhDsa. Either can change
// or be removed. That is a real maturity caveat for this profile and is recorded in the specification,
// not merely suppressed here. The suppression is file-wide because both types appear throughout.
#pragma warning disable SYSLIB5006
using System.Buffers.Binary;
using System.Aqs.Provider;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Algorithms;

// AQS-CS-21: assumption-footprint reduction (spec: docs/AQS-CS-21-Specification.md).
//
// CS-15 made the combiner's *inputs* diverse: session n >= 2 survives if MLWE holds, OR ECDLP holds, OR the
// continuity chain was never read out of the endpoint. CS-21 attacks what the combiner itself *assumes*, plus two
// properties a bare KEM never supplies. Three mechanisms, none of them a new primitive:
//
// M1. Dual-PRF extract. HKDF-Extract puts the salt in HMAC's key slot, so CS-14/CS-15 key HMAC with the public
//     transcript hash and put the secrets in the message. That is secure only if HMAC is a *dual*-PRF (a PRF in
//     either argument), which is assumed by the TLS 1.3 proofs and has never been proven. CS-21 XORs that term
//     with a second one that keys HMAC with the secret itself, so the schedule no longer *requires* the dual-PRF
//     property: it is secure if HMAC is a PRF in either position. See AqsCs21KeySchedule.Extract.
// M2. Key commitment, specified rather than incidental. The record layer's commitment tag is an HMAC under a key
//     derived from the record key, over length-framed nonce/AAD/ciphertext, and it is checked *before* decryption.
//     That makes a record bind to one key, which AES-256-GCM-SIV and ChaCha20-Poly1305 do not (RFC 9771 vocabulary;
//     the approach of draft-sullivan-cfrg-raae). CS-21 states and tests the property; the construction is CS-2's.
// M3. Enforced usage limits. ML-KEM hands over 32 bytes and says nothing about how much may be encrypted under
//     them. CS-21 caps records and bytes per key phase per direction and fails closed at the cap, requiring an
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
// Session, key updates, ratchet, and HMAC-SHA-256 commitment are CS-13's with CS-21 identifiers.

/// <summary>An external pre-shared key: identity of 1-255 bytes and a 32-byte secret. Dispose to erase the secret.</summary>
public sealed class AqsCs21Psk : IDisposable
{
    private readonly byte[] _key;
    private bool _disposed;

    public AqsCs21Psk(ReadOnlySpan<byte> identity, ReadOnlySpan<byte> key)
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
/// <c>chainId = SHA-256("AQS-CS-21 chain id v1" || L(serverMldsaSpki) serverMldsaSpki || L(clientMldsaSpki) clientMldsaSpki)[0..16]</c>.
/// <para>
/// The server advances on <see cref="AqsCs21ServerHandshake.Accept"/> and the client on
/// <see cref="AqsCs21ClientHandshake.Complete"/>, so the server is never behind the client. The one reachable
/// desynchronization is the server being one ahead, when the client never processed the server confirmation.
/// Each side therefore keeps the previous value as well, and the server accepts an offer naming either its
/// current index or the previous one. Both stored values are erased on <see cref="Dispose"/>.
/// </para>
/// </remarks>
public sealed class AqsCs21ContinuityChain : IDisposable
{
    internal const int ChainSize = 32;
    internal const int ChainIdSize = 16;
    internal const int BinderSize = 32;

    private readonly byte[] _current = new byte[ChainSize];
    private readonly byte[] _previous = new byte[ChainSize];
    private bool _disposed;

    /// <summary>A chain that has not met this peer yet: the first handshake bootstraps it and equals CS-14.</summary>
    public AqsCs21ContinuityChain(ReadOnlySpan<byte> serverIdentityBlob, ReadOnlySpan<byte> clientIdentityBlob)
    {
        ChainId = ComputeChainId(serverIdentityBlob, clientIdentityBlob);
    }

    private AqsCs21ContinuityChain(byte[] chainId, ulong index, ReadOnlySpan<byte> current,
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

    internal static byte[] ComputeChainId(ReadOnlySpan<byte> serverIdentityBlob, ReadOnlySpan<byte> clientIdentityBlob)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData("AQS-CS-21 chain id v1"u8);
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)serverIdentityBlob.Length));
        hash.AppendData(length);
        hash.AppendData(serverIdentityBlob);
        BinaryPrimitives.WriteUInt32BigEndian(length, checked((uint)clientIdentityBlob.Length));
        hash.AppendData(length);
        hash.AppendData(clientIdentityBlob);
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
            throw new CryptographicException("AQS-CS-21 chain value length is invalid.");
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
    /// <c>"AQSCHN21" || 0x01 || uint8 flags || chainId || uint64 index || current || previous</c>.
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
        "AQSCHN21"u8.CopyTo(bytes);
        bytes[8] = 1;
        bytes[9] = (byte)((HasChain ? 1 : 0) | (HasPrevious ? 2 : 0));
        ChainId.CopyTo(bytes.AsSpan(10));
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(10 + ChainIdSize), Index);
        _current.CopyTo(bytes.AsSpan(18 + ChainIdSize));
        _previous.CopyTo(bytes.AsSpan(18 + ChainIdSize + ChainSize));
        return bytes;
    }

    /// <summary>Reads back an <see cref="Export"/> and checks that it belongs to this identity pair.</summary>
    public static AqsCs21ContinuityChain Import(ReadOnlySpan<byte> bytes, ReadOnlySpan<byte> serverIdentityBlob,
        ReadOnlySpan<byte> clientIdentityBlob)
    {
        int expected = 10 + ChainIdSize + 8 + (2 * ChainSize);
        if (bytes.Length != expected || !bytes[..8].SequenceEqual("AQSCHN21"u8) || bytes[8] != 1 || (bytes[9] & 0xFC) != 0)
            throw new CryptographicException("AQS-CS-21 chain state is malformed.");
        byte[] chainId = ComputeChainId(serverIdentityBlob, clientIdentityBlob);
        if (!CryptographicOperations.FixedTimeEquals(chainId, bytes.Slice(10, ChainIdSize)))
            throw new CryptographicException("AQS-CS-21 chain state belongs to a different identity pair.");
        ulong index = BinaryPrimitives.ReadUInt64BigEndian(bytes.Slice(10 + ChainIdSize, 8));
        bool hasChain = (bytes[9] & 1) != 0;
        if (hasChain != (index != 0))
            throw new CryptographicException("AQS-CS-21 chain state index and flags disagree.");
        return new AqsCs21ContinuityChain(chainId, index, bytes.Slice(18 + ChainIdSize, ChainSize),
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
/// CS-21 client offer:
/// <c>AQH21 || 0x01 || 0x11 || uint16 len(x448) || uint16 len(ek) || uint16 len(hqcPk) || uint8 len(pskId) ||
/// uint8 chainFlag || uint64 chainIndex || x448 || ek || hqcPk || pskId || binder</c>, where the 32-byte binder
/// is present only when <c>chainFlag</c> is 1. All three ephemeral public values are the client's: an X448
/// public key (RFC 7748, raw 56 bytes), an ML-KEM-1024 encapsulation key and an HQC-256 public key.
/// </summary>
public static class AqsCs21Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH21"u8;
    private const int HeaderSize = 23;

    /// <summary>Returns the PSK identity named in an offer (empty when the client uses no PSK), so the server can look it up.</summary>
    public static byte[] ReadPskIdentity(ReadOnlySpan<byte> offer) => Import(offer).PskIdentity.ToArray();

    /// <summary>Returns the continuity chain index named in an offer, and 0 when the client offers no chain.</summary>
    public static ulong ReadChainIndex(ReadOnlySpan<byte> offer) => Import(offer).ChainIndex;

    internal static byte[] Build(ReadOnlySpan<byte> x448PublicKey, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> hqcPublicKey, ReadOnlySpan<byte> pskIdentity, ulong chainIndex, ReadOnlySpan<byte> chainBinder)
    {
        bool hasChain = !chainBinder.IsEmpty;
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + x448PublicKey.Length +
            encapsulationKey.Length + hqcPublicKey.Length + pskIdentity.Length + chainBinder.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 21;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)x448PublicKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)encapsulationKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(11), checked((ushort)hqcPublicKey.Length));
        bytes[13] = checked((byte)pskIdentity.Length);
        bytes[14] = (byte)(hasChain ? 1 : 0);
        BinaryPrimitives.WriteUInt64BigEndian(bytes.AsSpan(15), chainIndex);
        int offset = HeaderSize;
        x448PublicKey.CopyTo(bytes.AsSpan(offset)); offset += x448PublicKey.Length;
        encapsulationKey.CopyTo(bytes.AsSpan(offset)); offset += encapsulationKey.Length;
        hqcPublicKey.CopyTo(bytes.AsSpan(offset)); offset += hqcPublicKey.Length;
        pskIdentity.CopyTo(bytes.AsSpan(offset)); offset += pskIdentity.Length;
        chainBinder.CopyTo(bytes.AsSpan(offset));
        return bytes;
    }

    internal static Parsed Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 21)
            throw new CryptographicException("AQS-CS-21 offer has an invalid header or suite; downgrade is rejected.");
        int x448Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[7..9]);
        int ekLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[9..11]);
        int hqcLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[11..13]);
        int pskLength = bytes[13];
        if (bytes[14] > 1) throw new CryptographicException("AQS-CS-21 offer chain flag is invalid.");
        bool hasChain = bytes[14] == 1;
        ulong chainIndex = BinaryPrimitives.ReadUInt64BigEndian(bytes[15..23]);
        int binderLength = hasChain ? AqsCs21ContinuityChain.BinderSize : 0;
        // A chain-bearing offer must name a started chain, and a chain-less one must not: the two fields cannot disagree.
        if (x448Length != AqsCs17X448.PublicKeySize || ekLength != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes ||
            hqcLength != AqsCs17Hqc.PublicKeySize ||
            hasChain != (chainIndex != 0) ||
            bytes.Length != HeaderSize + x448Length + ekLength + hqcLength + pskLength + binderLength)
            throw new CryptographicException("AQS-CS-21 offer lengths are invalid.");
        int offset = HeaderSize + x448Length + ekLength + hqcLength;
        return new Parsed(bytes.Slice(HeaderSize, x448Length).ToArray(),
            bytes.Slice(HeaderSize + x448Length, ekLength).ToArray(),
            bytes.Slice(HeaderSize + x448Length + ekLength, hqcLength).ToArray(),
            bytes.Slice(offset, pskLength).ToArray(),
            chainIndex,
            bytes.Slice(offset + pskLength, binderLength).ToArray());
    }

    internal sealed record Parsed(byte[] X448PublicKey, byte[] EncapsulationKey, byte[] HqcPublicKey,
        byte[] PskIdentity, ulong ChainIndex, byte[] ChainBinder);
}

/// <summary>
/// CS-21 server share: <c>AQR21 || 0x01 || 0x11 || uint16 len(x448) || uint16 len(kemCt) || uint16 len(hqcCt) ||
/// x448 || kemCt || hqcCt</c>. The response is share || ML-DSA-87 signature. The server contributes an ephemeral
/// X448 public key and encapsulates against both of the client's KEM public keys.
/// </summary>
internal static class AqsCs21ServerShare
{
    private static ReadOnlySpan<byte> Magic => "AQR21"u8;
    private const int HeaderSize = 13;

    internal static byte[] Build(ReadOnlySpan<byte> x448PublicKey, ReadOnlySpan<byte> kemCiphertext,
        ReadOnlySpan<byte> hqcCiphertext)
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + x448PublicKey.Length +
            kemCiphertext.Length + hqcCiphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 21;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)x448PublicKey.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)kemCiphertext.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(11), checked((ushort)hqcCiphertext.Length));
        int offset = HeaderSize;
        x448PublicKey.CopyTo(bytes.AsSpan(offset)); offset += x448PublicKey.Length;
        kemCiphertext.CopyTo(bytes.AsSpan(offset)); offset += kemCiphertext.Length;
        hqcCiphertext.CopyTo(bytes.AsSpan(offset));
        return bytes;
    }

    /// <summary>
    /// Splits a response into share, X448 public key, ML-KEM ciphertext, HQC ciphertext and the two signatures.
    /// SLH-DSA-SHA2-256f is fixed length (FIPS 205 Table 2), but the composite signature is not: its ECDSA half is
    /// DER encoded, so MLDSA87-ECDSA-P384-SHA512 lands at 4729-4731 bytes. The composite length is therefore
    /// carried on the wire ahead of it, exactly as CS-19 does. Deriving it by subtraction would reject short ones.
    /// </summary>
    internal static (byte[] Share, byte[] X448PublicKey, byte[] KemCiphertext, byte[] HqcCiphertext,
        byte[] MldsaSignature, byte[] SlhDsaSignature) Split(ReadOnlySpan<byte> response)
    {
        if (response.Length < HeaderSize || !response[..5].SequenceEqual(Magic) || response[5] != 1 || response[6] != 21)
            throw new CryptographicException("AQS-CS-21 server response has an invalid header or suite.");
        int x448Length = BinaryPrimitives.ReadUInt16BigEndian(response[7..9]);
        int ctLength = BinaryPrimitives.ReadUInt16BigEndian(response[9..11]);
        int hqcCtLength = BinaryPrimitives.ReadUInt16BigEndian(response[11..13]);
        int shareLength = HeaderSize + x448Length + ctLength + hqcCtLength;
        if (x448Length != AqsCs17X448.PublicKeySize || ctLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            hqcCtLength != AqsCs17Hqc.CiphertextSize ||
            response.Length < shareLength + 2 + AqsCs21SlhDsaBcl.SignatureSize)
            throw new CryptographicException("AQS-CS-21 server response lengths are invalid.");
        int compositeLength = BinaryPrimitives.ReadUInt16BigEndian(response.Slice(shareLength, 2));
        if (compositeLength < 64 || compositeLength > CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384.MaxSignatureSizeInBytes ||
            response.Length != shareLength + 2 + compositeLength + AqsCs21SlhDsaBcl.SignatureSize)
            throw new CryptographicException("AQS-CS-21 server response signature length is invalid.");
        return (response[..shareLength].ToArray(),
            response.Slice(HeaderSize, x448Length).ToArray(),
            response.Slice(HeaderSize + x448Length, ctLength).ToArray(),
            response.Slice(HeaderSize + x448Length + ctLength, hqcCtLength).ToArray(),
            response.Slice(shareLength + 2, compositeLength).ToArray(),
            response[(shareLength + 2 + compositeLength)..].ToArray());
    }
}

/// <summary>
/// CS-21 client handshake. <see cref="Start"/> creates ephemeral ML-KEM-1024, HQC-256 and X448 keys and the offer;
/// <see cref="VerifyServerAndCreateClientProof"/> verifies the server response, derives keys, and erases the
/// ephemeral private keys; <see cref="Complete"/> checks the server confirmation, advances the continuity chain,
/// and returns the session. The chain only advances on a completed handshake.
/// </summary>
public sealed class AqsCs21ClientHandshake : IDisposable
{
    private readonly byte[] _serverIdentityBlob;
    private readonly byte[] _clientIdentityBlob;
    private readonly byte[] _context;
    private readonly ulong _epoch;
    private readonly byte[] _psk;
    private readonly byte[] _chain;
    private readonly ulong _chainIndex;
    private ulong _chainVersion;
    private readonly AqsCs21ContinuityChain? _chainState;
    private MLKem? _ephemeralKem;
    private AqsCs17Hqc.KeyPair? _ephemeralHqc;
    private AqsCs17X448.KeyPair? _ephemeralX448;
    private byte[]? _transcript;
    private AqsCs11KeySet? _keys;
    private byte[]? _root;
    private byte[]? _exporter;
    private byte[]? _chainNext;
    private bool _disposed;

    private AqsCs21ClientHandshake(byte[] serverSpki, byte[] clientSpki, byte[] context, ulong epoch, byte[] psk,
        byte[] chain, ulong chainIndex, AqsCs21ContinuityChain? chainState, MLKem kem, AqsCs17Hqc.KeyPair hqc,
        AqsCs17X448.KeyPair x448, byte[] offer)
    {
        _chainIndex = chainIndex;
        _serverIdentityBlob = serverSpki;
        _clientIdentityBlob = clientSpki;
        _context = context;
        _epoch = epoch;
        _psk = psk;
        _chain = chain;
        _chainState = chainState;
        _ephemeralKem = kem;
        _ephemeralHqc = hqc;
        _ephemeralX448 = x448;
        Offer = offer;
    }

    public byte[] Offer { get; }

    /// <summary>
    /// Starts a CS-21 handshake. Pass the stored <paramref name="chain"/> for this server, or null to run without
    /// continuity (first contact for an application that keeps no state; the handshake is then exactly CS-14's).
    /// When the chain has met this peer before, its secret authenticates the offer through a binder and is mixed
    /// into the combiner.
    /// </summary>
    public static AqsCs21ClientHandshake Start(ReadOnlySpan<byte> trustedServerIdentityBlob,
        ReadOnlySpan<byte> clientIdentityBlob, AqsCs7HandshakeContext context,
        AqsCs21ContinuityChain? chain = null, AqsCs21Psk? psk = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        AqsCs21Identity.Validate(trustedServerIdentityBlob);
        AqsCs21Identity.Validate(clientIdentityBlob);
        if (chain is not null && !CryptographicOperations.FixedTimeEquals(chain.ChainId,
                AqsCs21ContinuityChain.ComputeChainId(trustedServerIdentityBlob, clientIdentityBlob)))
            throw new CryptographicException("AQS-CS-21 chain belongs to a different identity pair.");
        byte[] pskKey = new byte[32];
        if (psk is not null) psk.Key.CopyTo(pskKey);
        byte[] chainKey = new byte[AqsCs21ContinuityChain.ChainSize];
        ulong chainIndexSnapshot = 0, chainVersion = 0;
        if (chain is not null)
            lock (chain.Sync)
            {
                if (chain.HasChain) { chain.Current.CopyTo(chainKey); chainIndexSnapshot = chain.Index; }
                chainVersion = chain.Version;
            }
        MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        AqsCs17Hqc.KeyPair hqc = AqsCs17Hqc.KeyPair.Generate();
        AqsCs17X448.KeyPair x448 = AqsCs17X448.KeyPair.Generate();
        byte[] ek = kem.ExportEncapsulationKey();
        byte[] binder = [];
        try
        {
            ReadOnlySpan<byte> pskIdentity = psk is null ? default : psk.Identity;
            ulong chainIndex = chainIndexSnapshot;
            // The binder covers every ephemeral public value the client contributes, so a chain-bearing offer
            // cannot have any of its three public keys swapped.
            if (chainIndex != 0)
                binder = AqsCs21KeySchedule.ChainBinder(chainKey, chain!.ChainId, chainIndex, ek,
                    x448.PublicKey, hqc.PublicKey, pskIdentity);
            byte[] offer = AqsCs21Offer.Build(x448.PublicKey, ek, hqc.PublicKey, pskIdentity, chainIndex, binder);
            var handshake = new AqsCs21ClientHandshake(trustedServerIdentityBlob.ToArray(), clientIdentityBlob.ToArray(),
                context.ToProtocolContext(), context.Epoch, pskKey, chainKey, chainIndex, chain, kem, hqc, x448, offer);
            handshake._chainVersion = chainVersion;
            return handshake;
        }
        catch
        {
            kem.Dispose();
            hqc.Dispose();
            x448.Dispose();
            CryptographicOperations.ZeroMemory(pskKey);
            CryptographicOperations.ZeroMemory(chainKey);
            throw;
        }
        finally { CryptographicOperations.ZeroMemory(binder); }
    }

    /// <summary>
    /// Verifies the server and produces the client proof. <b>Both</b> the server's ML-DSA-87 and its
    /// SLH-DSA-SHA2-256f signature over the same transcript must verify; either failure aborts the handshake.
    /// </summary>
    public AqsCs21ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverResponse,
        CompositeMLDsa clientCompositePrivateKey, AqsCs21SlhDsaKey clientSlhDsaPrivateKey, AqsCs21SlhDsaVerifier slhDsaVerifier)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientCompositePrivateKey);
        ArgumentNullException.ThrowIfNull(clientSlhDsaPrivateKey);
        ArgumentNullException.ThrowIfNull(slhDsaVerifier);
        if (_keys is not null) throw new InvalidOperationException("AQS-CS-21 server was already authenticated.");
        if (clientCompositePrivateKey.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384)
            throw new CryptographicException("AQS-CS-21 requires ML-DSA-87 client authentication.");
        var serverIdentity = AqsCs21Identity.Parse(_serverIdentityBlob);
        var clientIdentity = AqsCs21Identity.Parse(_clientIdentityBlob);
        byte[] signerSpki = clientCompositePrivateKey.ExportSubjectPublicKeyInfo();
        using CompositeMLDsa serverKey = CompositeMLDsa.ImportSubjectPublicKeyInfo(serverIdentity.CompositeSpki);
        if (signerSpki.Length != clientIdentity.CompositeSpki.Length ||
            !CryptographicOperations.FixedTimeEquals(signerSpki, clientIdentity.CompositeSpki))
            throw new CryptographicException("AQS-CS-21 client ML-DSA private key does not match the transcript-bound identity.");
        if (!CryptographicOperations.FixedTimeEquals(clientSlhDsaPrivateKey.PublicKey, clientIdentity.SlhDsaPublicKey))
            throw new CryptographicException("AQS-CS-21 client SLH-DSA private key does not match the transcript-bound identity.");
        var (share, serverX448Public, ciphertext, hqcCiphertext, signature, slhSignature) = AqsCs21ServerShare.Split(serverResponse);
        byte[] transcript = AqsCs21KeySchedule.Transcript(_context, _serverIdentityBlob, _clientIdentityBlob, Offer, share);
        byte[] serverMessage = AqsCs21KeySchedule.SignatureMessage("server", transcript);
        byte[] clientMessage = AqsCs21KeySchedule.SignatureMessage("client", transcript);
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] hqcSecret = [];
        byte[] classicalSecret = [];
        bool success = false;
        try
        {
            // Both signatures, over the same transcript. The lattice half and the hash-based half are checked
            // independently and both must pass: this is the property CS-21 exists for.
            if (serverKey.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384 || !serverKey.VerifyData(serverMessage, signature, null))
                throw new CryptographicException("AQS-CS-21 server ML-DSA-87 authentication failed.");
            if (!slhDsaVerifier.VerifyData(serverIdentity.SlhDsaPublicKey, serverMessage, slhSignature, AqsCs21KeySchedule.SlhDsaContext))
                throw new CryptographicException("AQS-CS-21 server SLH-DSA authentication failed.");
            _ephemeralKem!.Decapsulate(ciphertext, kemSecret);
            hqcSecret = _ephemeralHqc!.Decapsulate(hqcCiphertext);
            classicalSecret = _ephemeralX448!.Agree(serverX448Public);
            _keys = AqsCs21KeySchedule.Derive(kemSecret, hqcSecret, classicalSecret, _psk, _chain, transcript, _epoch,
                out _root, out _exporter, out _chainNext);
            _transcript = transcript;
            // Forward secrecy: the ephemeral private keys and the PSK copy are no longer needed. The chain input
            // is held until Complete, which is when the stored chain may advance past it.
            _ephemeralKem.Dispose(); _ephemeralKem = null;
            _ephemeralHqc.Dispose(); _ephemeralHqc = null;
            _ephemeralX448.Dispose(); _ephemeralX448 = null;
            CryptographicOperations.ZeroMemory(_psk);
            byte[] clientSignature = clientCompositePrivateKey.SignData(clientMessage, null);
            byte[] clientSlhSignature = clientSlhDsaPrivateKey.SignData(clientMessage, AqsCs21KeySchedule.SlhDsaContext);
            byte[] confirmation = AqsCs21KeySchedule.Confirmation(_keys.ClientConfirm, "client", transcript);
            success = true;
            return new AqsCs21ClientProof(_context.ToArray(), clientSignature, clientSlhSignature, confirmation);
        }
        finally
        {
            if (!success) CryptographicOperations.ZeroMemory(transcript);
            CryptographicOperations.ZeroMemory(signerSpki);
            CryptographicOperations.ZeroMemory(serverMessage);
            CryptographicOperations.ZeroMemory(clientMessage);
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(hqcSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
        }
    }

    public AqsCs21Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_keys is null || _transcript is null || _root is null || _exporter is null || _chainNext is null)
            throw new CryptographicException("Authenticate the CS-21 server first.");
        byte[] expected = AqsCs21KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-21 server key confirmation failed.");
            var session = new AqsCs21Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _epoch, isClient: true);
            // The handshake is confirmed on both sides, so the chain may now advance.
            if (_chainState is not null && !_chainState.TryAdvance(_chainVersion, _chain, _chainIndex, _chainNext))
            {
                session.Dispose();
                throw new CryptographicException("AQS-CS-21 continuity chain changed during this handshake (another handshake completed first); start again.");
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
        CryptographicOperations.ZeroMemory(_psk);
        CryptographicOperations.ZeroMemory(_chain);
        if (_chainNext is not null) CryptographicOperations.ZeroMemory(_chainNext);
        CryptographicOperations.ZeroMemory(_serverIdentityBlob);
        CryptographicOperations.ZeroMemory(_clientIdentityBlob);
        CryptographicOperations.ZeroMemory(_context);
        if (_transcript is not null) CryptographicOperations.ZeroMemory(_transcript);
        if (_root is not null) CryptographicOperations.ZeroMemory(_root);
        if (_exporter is not null) CryptographicOperations.ZeroMemory(_exporter);
        _keys?.Clear();
    }
}

public sealed class AqsCs21ClientProof(byte[] protocolContext, byte[] signature, byte[] slhDsaSignature, byte[] confirmation) : IDisposable
{
    public byte[] ProtocolContext { get; } = protocolContext;

    /// <summary>The ML-DSA-87 signature over the client signature message.</summary>
    public byte[] Signature { get; } = signature;

    /// <summary>The SLH-DSA-SHA2-256f signature over the same message. Both must verify.</summary>
    public byte[] SlhDsaSignature { get; } = slhDsaSignature;

    public byte[] Confirmation { get; } = confirmation;
    public void Dispose()
    {
        CryptographicOperations.ZeroMemory(ProtocolContext);
        CryptographicOperations.ZeroMemory(Signature);
        CryptographicOperations.ZeroMemory(SlhDsaSignature);
        CryptographicOperations.ZeroMemory(Confirmation);
    }
}

public sealed class AqsCs21ServerAcceptance(AqsCs21Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs21Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

/// <summary>
/// CS-21 server handshake. <see cref="Respond"/> encapsulates to the client's ephemeral ML-KEM-1024 key, runs
/// ephemeral ECDH, signs the transcript, and derives keys; send <see cref="Response"/>. <see cref="Accept"/> then
/// verifies the client proof and consumes the challenge. The server needs only its ML-DSA-87 identity key.
/// </summary>
public sealed class AqsCs21ServerHandshake : IDisposable
{
    private readonly AqsCs7HandshakeContext _context;
    private readonly byte[] _contextBytes;
    private readonly byte[] _clientIdentityBlob;
    private readonly byte[] _transcript;
    private readonly AqsCs11KeySet _keys;
    private readonly byte[] _root;
    private readonly byte[] _exporter;
    private readonly byte[] _chainUsed;
    private readonly ulong _chainUsedIndex;
    private ulong _chainVersion;
    private readonly byte[] _chainNext;
    private readonly AqsCs21ContinuityChain? _chainState;
    private readonly AqsCs21SlhDsaVerifier _slhDsaVerifier;
    private bool _disposed;

    private AqsCs21ServerHandshake(AqsCs7HandshakeContext context, byte[] contextBytes, byte[] clientSpki,
        byte[] transcript, AqsCs11KeySet keys, byte[] root, byte[] exporter, byte[] chainUsed, ulong chainUsedIndex,
        byte[] chainNext, AqsCs21ContinuityChain? chainState, byte[] response, AqsCs21SlhDsaVerifier slhDsaVerifier)
    {
        _slhDsaVerifier = slhDsaVerifier;
        _chainUsed = chainUsed;
        _chainUsedIndex = chainUsedIndex;
        _context = context;
        _contextBytes = contextBytes;
        _clientIdentityBlob = clientSpki;
        _transcript = transcript;
        _keys = keys;
        _root = root;
        _exporter = exporter;
        _chainNext = chainNext;
        _chainState = chainState;
        Response = response;
    }

    /// <summary>Server share followed by the server's ML-DSA-87 and SLH-DSA-SHA2-256f signatures.</summary>
    public byte[] Response { get; }

    public static AqsCs21ServerHandshake Respond(CompositeMLDsa serverCompositePrivateKey,
        AqsCs21SlhDsaKey serverSlhDsaPrivateKey, AqsCs21SlhDsaVerifier slhDsaVerifier,
        ReadOnlySpan<byte> trustedClientIdentityBlob,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext context,
        AqsCs21ContinuityChain? chain = null, AqsCs21Psk? psk = null)
    {
        ArgumentNullException.ThrowIfNull(serverCompositePrivateKey);
        ArgumentNullException.ThrowIfNull(serverSlhDsaPrivateKey);
        ArgumentNullException.ThrowIfNull(slhDsaVerifier);
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (serverCompositePrivateKey.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384)
            throw new CryptographicException("AQS-CS-21 requires ML-DSA-87 server authentication.");
        AqsCs21Identity.Validate(trustedClientIdentityBlob);
        if (!context.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-21 challenge is invalid or expired.");
        AqsCs21Offer.Parsed offer = AqsCs21Offer.Import(offerBytes);
        // PSK mode must match exactly; there is no fallback between PSK and non-PSK handshakes.
        if ((offer.PskIdentity.Length == 0) != (psk is null) ||
            (psk is not null && (psk.Identity.Length != offer.PskIdentity.Length ||
                                 !CryptographicOperations.FixedTimeEquals(psk.Identity, offer.PskIdentity))))
            throw new CryptographicException("AQS-CS-21 PSK identity does not match the offer.");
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
        using AqsCs17X448.KeyPair serverX448 = AqsCs17X448.KeyPair.Generate();
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] hqcSecret = [];
        byte[] hqcCiphertext = [];
        byte[] classicalSecret = [];
        byte[] pskKey = new byte[32];
        byte[] contextBytes = context.ToProtocolContext();
        byte[] serverSpki = serverCompositePrivateKey.ExportSubjectPublicKeyInfo();
        // The transcript binds the server's whole identity -- both public keys -- not just its lattice half.
        byte[] serverIdentityBlob = AqsCs21Identity.Encode(serverSpki, serverSlhDsaPrivateKey.PublicKey);
        byte[]? transcript = null, message = null, root = null, exporter = null, chainNext = null;
        AqsCs11KeySet? keys = null;
        try
        {
            if (psk is not null) psk.Key.CopyTo(pskKey);
            clientKem.Encapsulate(ciphertext, kemSecret);
            (hqcCiphertext, hqcSecret) = AqsCs17Hqc.Encapsulate(offer.HqcPublicKey);
            classicalSecret = serverX448.Agree(offer.X448PublicKey);
            byte[] share = AqsCs21ServerShare.Build(serverX448.PublicKey, ciphertext, hqcCiphertext);
            transcript = AqsCs21KeySchedule.Transcript(contextBytes, serverIdentityBlob, trustedClientIdentityBlob, offerBytes, share);
            message = AqsCs21KeySchedule.SignatureMessage("server", transcript);
            byte[] signature = serverCompositePrivateKey.SignData(message, null);
            byte[] slhSignature = serverSlhDsaPrivateKey.SignData(message, AqsCs21KeySchedule.SlhDsaContext);
            keys = AqsCs21KeySchedule.Derive(kemSecret, hqcSecret, classicalSecret, pskKey, chainKey, transcript,
                context.Epoch, out root, out exporter, out chainNext);
            byte[] compositeLengthPrefix = new byte[2];
            BinaryPrimitives.WriteUInt16BigEndian(compositeLengthPrefix, checked((ushort)signature.Length));
            byte[] response = [.. share, .. compositeLengthPrefix, .. signature, .. slhSignature];
            var result = new AqsCs21ServerHandshake(context, contextBytes, trustedClientIdentityBlob.ToArray(),
                transcript, keys, root, exporter, chainKey, offer.ChainIndex, chainNext, chain, response, slhDsaVerifier);
            result._chainVersion = chainVersion;
            transcript = null; keys = null; root = null; exporter = null; chainNext = null; chainKey = [];
            contextBytes = [];
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(hqcSecret);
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
    private static byte[] SelectChain(AqsCs21ContinuityChain? chain, AqsCs21Offer.Parsed offer)
    {
        bool offered = offer.ChainIndex != 0;
        bool stored = chain is not null && chain.HasChain;
        if (stored && !offered)
            throw new CryptographicException("AQS-CS-21 offer drops a continuity chain this peer holds; downgrade is rejected.");
        if (!offered) return new byte[AqsCs21ContinuityChain.ChainSize];
        if (!stored)
            throw new CryptographicException("AQS-CS-21 offer claims a continuity chain this peer does not hold.");

        ReadOnlySpan<byte> candidate;
        if (offer.ChainIndex == chain!.Index) candidate = chain.Current;
        else if (chain.HasPrevious && offer.ChainIndex == chain.Index - 1) candidate = chain.Previous;
        else throw new CryptographicException("AQS-CS-21 continuity chain index is out of step; re-enrol the peer.");

        byte[] expected = AqsCs21KeySchedule.ChainBinder(candidate, chain.ChainId, offer.ChainIndex,
            offer.EncapsulationKey, offer.X448PublicKey, offer.HqcPublicKey, offer.PskIdentity);
        try
        {
            if (offer.ChainBinder.Length != expected.Length ||
                !CryptographicOperations.FixedTimeEquals(expected, offer.ChainBinder))
                throw new CryptographicException("AQS-CS-21 continuity chain binder is invalid.");
            return candidate.ToArray();
        }
        finally { CryptographicOperations.ZeroMemory(expected); }
    }

    /// <summary>
    /// Verifies the client's ML-DSA-87 signature and key confirmation, rechecks freshness, and atomically consumes
    /// the challenge. A failure leaves the challenge unconsumed. On success this handshake object is spent.
    /// </summary>
    public AqsCs21ServerAcceptance Accept(AqsCs21ClientProof proof, IAqsCs7ReplayStore replayStore)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        if (proof.ProtocolContext.Length != _contextBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(proof.ProtocolContext, _contextBytes))
            throw new CryptographicException("AQS-CS-21 issued context does not match.");
        byte[] clientMessage = AqsCs21KeySchedule.SignatureMessage("client", _transcript);
        byte[] expectedClient = AqsCs21KeySchedule.Confirmation(_keys.ClientConfirm, "client", _transcript);
        try
        {
            var clientIdentity = AqsCs21Identity.Parse(_clientIdentityBlob);
            using CompositeMLDsa clientAuth = CompositeMLDsa.ImportSubjectPublicKeyInfo(clientIdentity.CompositeSpki);
            // Both halves of the client identity, as on the client side. Neither signature alone is sufficient.
            if (clientAuth.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384 || !clientAuth.VerifyData(clientMessage, proof.Signature, null))
                throw new CryptographicException("AQS-CS-21 client ML-DSA-87 authentication failed.");
            if (!_slhDsaVerifier.VerifyData(clientIdentity.SlhDsaPublicKey, clientMessage, proof.SlhDsaSignature, AqsCs21KeySchedule.SlhDsaContext))
                throw new CryptographicException("AQS-CS-21 client SLH-DSA authentication failed.");
            if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                throw new CryptographicException("AQS-CS-21 client key confirmation failed.");
            if (!_context.IsAcceptableAt(DateTimeOffset.UtcNow) || !replayStore.TryConsume(_context))
                throw new CryptographicException("AQS-CS-21 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs21KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
            var session = new AqsCs21Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _context.Epoch, isClient: false);
            // The client is authenticated and key-confirmed, so the chain may advance. The server advances before
            // the client does, which is why the only reachable desynchronization is the server being one ahead.
            if (_chainState is not null && !_chainState.TryAdvance(_chainVersion, _chainUsed, _chainUsedIndex, _chainNext))
            {
                // The challenge is already consumed, so this handshake cannot be retried; the client starts a new one.
                session.Dispose();
                throw new CryptographicException("AQS-CS-21 continuity chain changed during this handshake (another handshake completed first); start again.");
            }
            Dispose();
            return new AqsCs21ServerAcceptance(session, serverConfirmation);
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
        CryptographicOperations.ZeroMemory(_clientIdentityBlob);
        CryptographicOperations.ZeroMemory(_transcript);
        CryptographicOperations.ZeroMemory(_root);
        CryptographicOperations.ZeroMemory(_exporter);
        CryptographicOperations.ZeroMemory(_chainUsed);
        CryptographicOperations.ZeroMemory(_chainNext);
        _keys.Clear();
    }
}

internal static class AqsCs21KeySchedule
{
    /// <summary>
    /// The FIPS 205 context string used for every CS-21 SLH-DSA signature. FIPS 205 allows up to 255 bytes of
    /// context in slh_sign and slh_verify; binding the profile here means a CS-21 signature cannot be replayed
    /// as a signature made by the same key for any other purpose.
    /// </summary>
    internal static ReadOnlySpan<byte> SlhDsaContext => "AQS-CS-21 SLH-DSA-SHA2-256f v1"u8;

    private static ReadOnlySpan<byte> Domain => "AQS-CS-21 transcript ML-KEM-1024 HQC-256 X448 MLDSA87-ECDSA-P384-SHA512 SLH-DSA-SHA2-256f PSK continuity dual-extract KMAC v1"u8;

    /// <summary>TH = SHA-512(DOMAIN17 || L(ctx) ctx || L(serverMldsa) || L(clientMldsa) || L(offer) offer || L(share) share).</summary>
    internal static byte[] Transcript(ReadOnlySpan<byte> context, ReadOnlySpan<byte> serverMldsaSpki,
        ReadOnlySpan<byte> clientMldsaSpki, ReadOnlySpan<byte> offer, ReadOnlySpan<byte> serverShare)
    {
        // Gap B: SHA3-512, not SHA-512. Keccak is already a hard dependency through FIPS 203 and FIPS 204, so
        // using it here removes SHA-2 from the trust base rather than adding a second hash family. SHA-3 is also
        // indifferentiable from a random oracle, which Merkle-Damgard SHA-2 is not; that matters for any future
        // analysis that models TH as one. Output is still 64 bytes, so every length check is unchanged.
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
    /// <c>binder = KMAC256(chain, chainId || uint64 index || L(ek) ek || L(x448) x448 || L(hqcPk) hqcPk ||
    /// uint8 pskMode || L(pskId) pskId, 32, "AQS-CS-21 chain binder v1")</c>. All three ephemeral public values
    /// are covered, so none of them can be swapped in a chain-bearing offer.
    /// </summary>
    internal static byte[] ChainBinder(ReadOnlySpan<byte> chain, ReadOnlySpan<byte> chainId, ulong index,
        ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> x448PublicKey, ReadOnlySpan<byte> hqcPublicKey,
        ReadOnlySpan<byte> pskIdentity)
    {
        if (chain.Length != AqsCs21ContinuityChain.ChainSize || chainId.Length != AqsCs21ContinuityChain.ChainIdSize)
            throw new CryptographicException("AQS-CS-21 chain or chain identifier length is invalid.");
        // The binder message uses the same length-prefixed encoding as the transcript. KMAC's customization
        // string carries the domain separation that CS-16 had to prepend to the message by hand.
        using var mac = new Kmac256(chain, ChainBinderCustomization);
        Span<byte> number = stackalloc byte[8];
        mac.AppendData(chainId);
        BinaryPrimitives.WriteUInt64BigEndian(number, index);
        mac.AppendData(number);
        Append(mac, encapsulationKey);
        Append(mac, x448PublicKey);
        Append(mac, hqcPublicKey);
        Span<byte> pskMode = stackalloc byte[1];
        pskMode[0] = (byte)(pskIdentity.IsEmpty ? 0 : 1);
        mac.AppendData(pskMode);
        Append(mac, pskIdentity);
        return mac.GetHashAndReset(AqsCs21ContinuityChain.BinderSize);
    }

    private static ReadOnlySpan<byte> ChainBinderCustomization => "AQS-CS-21 chain binder v1"u8;

    /// <summary>
    /// M1, the dual-PRF extract. HKDF-Extract (RFC 5869) and the SP 800-56C two-step form put the salt in HMAC's
    /// key slot, so CS-14 and CS-15 computed <c>HMAC(key = TH, msg = IKM)</c>: HMAC keyed with a public value, with
    /// all the entropy in the message. That is a secure extractor only if HMAC is a <em>dual</em>-PRF, meaning a PRF
    /// in either argument. The TLS 1.3 proofs assume exactly this, and it has never been proven for HMAC.
    /// <para>CS-21 removes the dependence by XORing in a second term that keys HMAC with the secret:</para>
    /// <code>
    /// PRK_salt   = KMAC256(key = TH,  msg = IKM, 64, "AQS-CS-21 extract v1")        // SP 800-56C shape
    /// PRK_secret = KMAC256(key = IKM, msg = TH,  64, "AQS-CS-21 dual extract v1")   // secret in the key slot
    /// PRK        = PRK_salt XOR PRK_secret
    /// </code>
    /// <para>
    /// CS-21 uses KMAC256 where CS-16 used HMAC-SHA-512. KMAC's customization string supplies the domain
    /// separation that CS-16 had to encode by prepending a label to the message, so the two terms are separated
    /// by construction rather than by convention.
    /// </para>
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
        byte[] saltKeyed = Kmac256.HashData(transcript, ikm, 64, "AQS-CS-21 extract v1"u8);
        try
        {
            byte[] secretKeyed = Kmac256.HashData(ikm, transcript, 64, "AQS-CS-21 dual extract v1"u8);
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
    /// Combiner: PRK is the dual-PRF extract of <see cref="Extract"/> over
    /// <c>IKM = ss_mlkem (32) || ss_hqc (32) || ss_x448 (56) || psk (32) || chain (32)</c> = 184 bytes, with
    /// psk = 0^32 when no PSK is configured and chain = 0^32 before first contact (both modes, the PSK identity
    /// and the chain index are in TH). Keys are KMAC256(PRK, uint64 epoch, len, "AQS-CS-21 label").
    /// <para>
    /// Gap C: ss_hqc is the second KEM. ML-KEM-1024 and ML-DSA-87 both rest on module lattices, so one advance
    /// against Module-LWE threatens key agreement and authentication together; HQC-256 rests on decoding random
    /// quasi-cyclic codes. Because the combiner concatenates, an attacker must break every component, so the
    /// profile is no weaker than its strongest member and no longer fails as a unit when lattices do. ss_x448
    /// replaces CS-16's P-256 agreement and is 56 bytes, not 32.
    /// </para>
    /// <para>
    /// <paramref name="chainNext"/> is the chain value for the following handshake. It depends on this handshake's
    /// ephemeral secrets, which is what makes the chain self-healing, and the caller erases the value it replaces.
    /// </para>
    /// </summary>
    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> hqc, ReadOnlySpan<byte> classical,
        ReadOnlySpan<byte> psk, ReadOnlySpan<byte> chain, ReadOnlySpan<byte> transcript, ulong epoch,
        out byte[] root, out byte[] exporter, out byte[] chainNext)
    {
        if (kem.Length != 32 || hqc.Length != AqsCs17Hqc.SharedSecretSize ||
            classical.Length != AqsCs17X448.SharedSecretSize || psk.Length != 32 || chain.Length != 32 ||
            transcript.Length != 64)
            throw new CryptographicException("AQS-CS-21 secret or transcript length is invalid.");
        byte[] ikm = GC.AllocateUninitializedArray<byte>(184);
        kem.CopyTo(ikm);
        hqc.CopyTo(ikm.AsSpan(32));
        classical.CopyTo(ikm.AsSpan(64));
        psk.CopyTo(ikm.AsSpan(120));
        chain.CopyTo(ikm.AsSpan(152));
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
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-21 {role} key confirmation v1");
        try { return Kmac256.HashData(key, transcript, 32, customization); }
        finally { CryptographicOperations.ZeroMemory(customization); }
    }

    internal static byte[] SignatureMessage(string role, ReadOnlySpan<byte> transcript)
    {
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-21 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    /// <summary>Within key phase p: TK_{g+1} = KMAC256(TK_g, epoch || uint32 p || uint64 g+1, 32, "AQS-CS-21 traffic ratchet v1").</summary>
    internal static byte[] Ratchet(ReadOnlySpan<byte> trafficKey, ulong epoch, uint phase, ulong nextGeneration)
    {
        Span<byte> info = stackalloc byte[20];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        BinaryPrimitives.WriteUInt32BigEndian(info[8..], phase);
        BinaryPrimitives.WriteUInt64BigEndian(info[12..], nextGeneration);
        byte[] next = Kmac256.HashData(trafficKey, info, 32, "AQS-CS-21 traffic ratchet v1"u8);
        CryptographicOperations.ZeroMemory(info);
        return next;
    }

    /// <summary>KMAC256(PRK, uint64 epoch, 64, "AQS-CS-21 &lt;label&gt;"). KMAC emits the requested length directly,
    /// so unlike HKDF-Expand there is no counter byte and no truncation of a longer block.</summary>
    private static byte[] ExpandFull(ReadOnlySpan<byte> prk, string label, ulong epoch) => ExpandTo(prk, label, epoch, 64);

    private static byte[] ExpandTo(ReadOnlySpan<byte> prk, string label, ulong epoch, int length)
    {
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-21 {label}");
        Span<byte> info = stackalloc byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64BigEndian(info, epoch);
        try { return Kmac256.HashData(prk, info, length, customization); }
        finally { CryptographicOperations.ZeroMemory(customization); }
    }

    /// <summary>
    /// Key update p (p >= 1). UT_p = SHA3-512("AQS-CS-21 key update v1" || TH || uint32 p || L(ek) || ek || L(ct) || ct).
    /// RK_p = KMAC256(UT_p, RK_{p-1} || ss, 64, "AQS-CS-21 key update v1"). Then
    /// TK_d^(p) = KMAC256(RK_p, uint64 epoch || uint32 p, 32, "AQS-CS-21 &lt;d&gt; phase").
    /// </summary>
    internal static void KeyUpdate(ReadOnlySpan<byte> previousRoot, ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> transcript, ulong epoch, uint phase, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> ciphertext, out byte[] root, out byte[] c2s, out byte[] s2c)
    {
        if (previousRoot.Length != 64 || sharedSecret.Length != 32 || transcript.Length != 64 || phase == 0)
            throw new CryptographicException("AQS-CS-21 key-update input is invalid.");
        byte[] updateTranscript;
        using (IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            Span<byte> p = stackalloc byte[4];
            hash.AppendData("AQS-CS-21 key update v1"u8);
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
            root = Kmac256.HashData(updateTranscript, mix, 64, "AQS-CS-21 key update v1"u8);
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
        byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-21 {direction} phase");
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

/// <summary>Kind of an opened CS-21 record.</summary>
public enum AqsCs21RecordKind : byte
{
    Application = 0,
    KeyUpdateRequest = 1,
    KeyUpdateResponse = 2,
}

/// <summary>Result of <see cref="AqsCs21Session.Open"/>.</summary>
public sealed class AqsCs21Inbound
{
    internal AqsCs21Inbound(AqsCs21RecordKind kind, byte[] plaintext, byte[]? reply)
    {
        Kind = kind;
        Plaintext = plaintext;
        Reply = reply;
    }

    public AqsCs21RecordKind Kind { get; }

    /// <summary>Application plaintext; empty for key-update records.</summary>
    public byte[] Plaintext { get; }

    /// <summary>For a key-update request opened by the server: the response frame to send back.</summary>
    public byte[]? Reply { get; }
}

/// <summary>
/// AQS-CS-21 ordered session with post-compromise healing.
/// Frame: <c>AQFD || uint64 seq || uint32 phase || uint8 type || AQSC record (profile marker 16)</c>; the
/// 17-byte frame header is in the record AAD. Phase p uses traffic keys derived from root RK_p; within a
/// phase each direction ratchets one way every 2^16 records counted from the phase's first record.
/// The client starts a key update with <see cref="CreateKeyUpdateRequest"/>; the server answers through
/// <see cref="Open"/>. Each side moves its send direction to the new phase right after the response
/// (server: after sealing it; client: after opening it). It moves its receive direction when the first
/// frame of the new phase arrives. A key-update record that authenticates but cannot be processed
/// closes the session.
/// </summary>
public sealed class AqsCs21Session : IDisposable
{
    public const int RatchetIntervalRecords = 1 << 16;

    /// <summary>
    /// M3 defaults: the most records and the most plaintext bytes one direction may seal under a single key phase.
    /// A bare KEM says nothing about how much may be encrypted under the secret it hands over, so CS-21 states it.
    /// Reaching either cap fails closed and requires an explicit key update, which starts a new phase and a new
    /// budget. The byte cap keeps one phase far below the 128-bit block birthday bound of AES-256-GCM-SIV, and the
    /// record cap bounds how many (key, nonce) pairs exist under one phase (see draft-irtf-cfrg-aead-limits).
    /// </summary>
    public const ulong DefaultMaximumRecordsPerPhase = 1UL << 32;
    public const ulong DefaultMaximumBytesPerPhase = 1UL << 40;
    public const int MaximumRecordPlaintextLength = AqsCs4Session.MaximumRecordPlaintextLength;
    public const int MaximumApplicationAadLength = AqsCs4Session.MaximumApplicationAadLength;
    internal const string ControlKeyId = "aqs-cs17-key-update";
    private const int FrameHeaderSize = 17;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQFD"u8;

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

    internal AqsCs21Session(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient,
        ReadOnlySpan<byte> root, ReadOnlySpan<byte> exporter, ReadOnlySpan<byte> transcript, ulong epoch, bool isClient,
        ulong startSequence = 0, ulong maximumRecordsPerPhase = DefaultMaximumRecordsPerPhase,
        ulong maximumBytesPerPhase = DefaultMaximumBytesPerPhase)
    {
        if (maximumRecordsPerPhase == 0 || maximumBytesPerPhase == 0)
            throw new CryptographicException("AQS-CS-21 usage caps must be positive.");
        _maximumRecordsPerPhase = maximumRecordsPerPhase;
        _maximumBytesPerPhase = maximumBytesPerPhase;
        if (clientToServer.Length != 32 || serverToClient.Length != 32 || root.Length != 64 || exporter.Length != 64 ||
            transcript.Length != 64)
            throw new CryptographicException("AQS-CS-21 session key, root, exporter, or transcript length is invalid.");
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
    /// length, "AQS-CS-21 exporter " || label). Both peers get identical bytes; different labels or contexts give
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
            byte[] customization = Encoding.ASCII.GetBytes($"AQS-CS-21 exporter {label}");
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
            if (keyId == ControlKeyId) throw new ArgumentException("This key ID is reserved for CS-21 key updates.", nameof(keyId));
            return SealFrame(AqsCs21RecordKind.Application, keyId, plaintext, applicationAad);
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
            if (!_isClient) throw new InvalidOperationException("Only the CS-21 client initiates key updates.");
            if (_pendingDecapsulationKey is not null) throw new InvalidOperationException("A CS-21 key update is already pending.");
            if (_rootPhase == uint.MaxValue) throw new CryptographicException("AQS-CS-21 key phases exhausted; establish a new session.");
            AqsCs11Validation.RequireProviders();
            MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            byte[] encapsulationKey = key.ExportEncapsulationKey();
            try
            {
                byte[] frame = SealFrame(AqsCs21RecordKind.KeyUpdateRequest, ControlKeyId, encapsulationKey, default);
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
    /// request (server side) returns the response frame in <see cref="AqsCs21Inbound.Reply"/>, which the caller must
    /// send next. A key-update response (client side) completes the update. Invalid input throws and releases nothing.
    /// </summary>
    public AqsCs21Inbound Open(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!TryReadHeader(frame, out AqsCs21RecordKind kind, out uint phase))
                throw new CryptographicException("AQS record authentication or sequence validation failed.");
            bool control = kind != AqsCs21RecordKind.Application;
            byte[] plaintext = OpenFrame(frame, kind, phase, control ? ControlKeyId : expectedKeyId,
                control ? default : applicationAad);
            switch (kind)
            {
                case AqsCs21RecordKind.Application:
                    return new AqsCs21Inbound(kind, plaintext, null);
                case AqsCs21RecordKind.KeyUpdateRequest:
                    try { return new AqsCs21Inbound(kind, [], RespondToKeyUpdate(plaintext)); }
                    catch { Terminate(); throw; }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                default:
                    try { CompleteKeyUpdate(plaintext); return new AqsCs21Inbound(kind, [], null); }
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
            if (TryReadHeader(frame, out AqsCs21RecordKind kind, out _) && kind != AqsCs21RecordKind.Application)
                throw new CryptographicException("This CS-21 frame is not an application record; key-update records are processed with Open.");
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
        if (_isClient) throw new CryptographicException("AQS-CS-21 client received a key-update request.");
        if (_pendingReceiveKey is not null || _rootPhase == uint.MaxValue)
            throw new CryptographicException("AQS-CS-21 key update is out of order.");
        if (encapsulationKey.Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes)
            throw new CryptographicException("AQS-CS-21 key-update request has an invalid ML-KEM-1024 key.");
        AqsCs11Validation.RequireProviders();
        using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, encapsulationKey);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] sharedSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        try
        {
            peer.Encapsulate(ciphertext, sharedSecret);
            uint nextPhase = _rootPhase + 1;
            // The response travels under the current send keys; the send direction switches right after it.
            byte[] response = SealFrame(AqsCs21RecordKind.KeyUpdateResponse, ControlKeyId, ciphertext, default);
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
            throw new CryptographicException("AQS-CS-21 unexpected key-update response.");
        if (ciphertext.Length != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes)
            throw new CryptographicException("AQS-CS-21 key-update response has an invalid ciphertext.");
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
        if (phase != _rootPhase + 1) throw new CryptographicException("AQS-CS-21 key phase must advance by one.");
        AqsCs21KeySchedule.KeyUpdate(_root, sharedSecret, _transcript, _epoch, phase, encapsulationKey, ciphertext,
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
    internal byte[] SealFrameForTest(AqsCs21RecordKind kind, ReadOnlySpan<byte> payload)
    {
        lock (_sync) return SealFrame(kind, ControlKeyId, payload, default);
    }

    // ---- framing ----

    private byte[] SealFrame(AqsCs21RecordKind kind, string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad)
    {
        if (plaintext.Length > MaximumRecordPlaintextLength || applicationAad.Length > MaximumApplicationAadLength)
            throw new CryptographicException("AQS record exceeds the CS-21 record/AAD limit.");
        if (_send.Exhausted) throw new CryptographicException("AQS-CS-21 send sequence exhausted; establish a new session.");
        // M3: fail closed at the phase budget. Checked before the sequence is consumed, so a refused record leaves
        // the session usable: the caller runs a key update, which starts a new phase with a fresh budget.
        //
        // The cap binds application records only. Key-update control records are the way out of a spent phase, so
        // capping them too would make the session fail stuck rather than fail closed: the limit would forbid the
        // one record that clears it. Control records are bounded anyway, since only one update may be outstanding.
        // Their bytes are still counted, which costs nothing because the phase ends immediately after.
        if (kind == AqsCs21RecordKind.Application &&
            (_send.PhaseRecords >= _maximumRecordsPerPhase ||
             _send.PhaseBytes + (ulong)plaintext.Length > _maximumBytesPerPhase))
            throw new CryptographicException(
                "AQS-CS-21 key phase reached its usage limit; run a key update before sealing more records.");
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

    private byte[] OpenFrame(ReadOnlySpan<byte> frame, AqsCs21RecordKind kind, uint phase, string keyId, ReadOnlySpan<byte> applicationAad)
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

    private bool TryReadHeader(ReadOnlySpan<byte> frame, out AqsCs21RecordKind kind, out uint phase)
    {
        kind = default;
        phase = 0;
        if (frame.Length <= FrameHeaderSize || frame.Length > MaximumFrameLength || !frame[..4].SequenceEqual(FrameMagic)) return false;
        byte type = frame[16];
        if (type > 2) return false;
        kind = (AqsCs21RecordKind)type;
        phase = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(12, 4));
        return true;
    }

    private static void WriteHeader(Span<byte> header, ulong sequence, uint phase, AqsCs21RecordKind kind)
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
        internal void Advance(AqsCs21Session owner)
        {
            ulong target = (Sequence - PhaseStart) / RatchetIntervalRecords;
            while (Generation < target)
            {
                byte[] next = AqsCs21KeySchedule.Ratchet(_trafficKey, owner._epoch, Phase, Generation + 1);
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
/// An AQS-CS-21 peer identity: an ML-DSA-87 SPKI and a raw SLH-DSA-SHA2-256f public key, carried together.
/// Earlier profiles bind a single SPKI into the transcript; CS-21 binds this encoding, so a session is tied to
/// <b>both</b> halves of each peer's identity and neither can be substituted independently.
/// </summary>
public static class AqsCs21Identity
{
    /// <summary>Encodes a peer identity as <c>uint32 len ‖ compositeSpki ‖ uint32 len ‖ slhDsaPublicKey</c>.</summary>
    public static byte[] Encode(ReadOnlySpan<byte> mldsa87Spki, ReadOnlySpan<byte> slhDsaPublicKey)
    {
        if (slhDsaPublicKey.Length != AqsCs21SlhDsaBcl.PublicKeySize)
            throw new CryptographicException("AQS-CS-21 SLH-DSA public key must be 64 bytes (SLH-DSA-SHA2-256f).");
        if (mldsa87Spki.Length is < 64 or > 8192)
            throw new CryptographicException("AQS-CS-21 ML-DSA-87 key encoding length is invalid.");
        byte[] encoded = new byte[8 + mldsa87Spki.Length + slhDsaPublicKey.Length];
        BinaryPrimitives.WriteUInt32BigEndian(encoded, checked((uint)mldsa87Spki.Length));
        mldsa87Spki.CopyTo(encoded.AsSpan(4));
        BinaryPrimitives.WriteUInt32BigEndian(encoded.AsSpan(4 + mldsa87Spki.Length), checked((uint)slhDsaPublicKey.Length));
        slhDsaPublicKey.CopyTo(encoded.AsSpan(8 + mldsa87Spki.Length));
        return encoded;
    }

    /// <summary>Parses an identity encoding. Throws if it is malformed or carries the wrong key sizes.</summary>
    public static (byte[] CompositeSpki, byte[] SlhDsaPublicKey) Parse(ReadOnlySpan<byte> encoded)
    {
        if (encoded.Length < 8) throw new CryptographicException("AQS-CS-21 identity encoding is too short.");
        int mldsaLength = checked((int)BinaryPrimitives.ReadUInt32BigEndian(encoded));
        if (mldsaLength is < 64 or > 8192 || encoded.Length < 8 + mldsaLength)
            throw new CryptographicException("AQS-CS-21 identity ML-DSA-87 length is invalid.");
        int slhLength = checked((int)BinaryPrimitives.ReadUInt32BigEndian(encoded.Slice(4 + mldsaLength, 4)));
        if (slhLength != AqsCs21SlhDsaBcl.PublicKeySize || encoded.Length != 8 + mldsaLength + slhLength)
            throw new CryptographicException("AQS-CS-21 identity SLH-DSA length is invalid.");
        return (encoded.Slice(4, mldsaLength).ToArray(), encoded.Slice(8 + mldsaLength, slhLength).ToArray());
    }

    /// <summary>
    /// Validates an identity encoding, including that the ML-DSA half really is ML-DSA-87. A bare ML-DSA-87
    /// SPKI, as CS-11 through CS-19 use, fails here: it has no SLH-DSA half, so there is no way to present a
    /// single-signature identity to a CS-21 peer.
    /// </summary>
    public static void Validate(ReadOnlySpan<byte> encoded)
    {
        var (compositeSpki, _) = Parse(encoded);
        AqsCs21Validation.ValidateCompositeSpki(compositeSpki);
    }
}

/// <summary>
/// CS-21 identity validation. A CS-21 identity carries a composite MLDSA87-ECDSA-P384-SHA512 key, not a bare
/// ML-DSA-87 one, so the CS-11 validator would accept the wrong encoding. Rejecting a bare ML-DSA SPKI here is
/// what keeps a peer from presenting lattice-only authentication to a CS-21 server.
/// </summary>
internal static class AqsCs21Validation
{
    internal static void ValidateCompositeSpki(ReadOnlySpan<byte> spki)
    {
        if (spki.Length is < 64 or > 16384)
            throw new CryptographicException("AQS-CS-21 composite ML-DSA key encoding length is invalid.");
        using CompositeMLDsa key = CompositeMLDsa.ImportSubjectPublicKeyInfo(spki);
        if (key.Algorithm != CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384)
            throw new CryptographicException("AQS-CS-21 requires MLDSA87-ECDSA-P384-SHA512; downgrade is rejected.");
    }
}
