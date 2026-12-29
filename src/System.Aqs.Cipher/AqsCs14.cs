// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Aqs.Provider;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Algorithms;

// AQS-CS-14: key-agreement parity (spec: docs/AQS-CS-14-Specification.md).
// - Ephemeral ML-KEM-1024 and ephemeral-ephemeral P-256 ECDH, as in TLS 1.3 hybrid key exchange: the handshake keys
//   no longer depend on any long-term key-establishment key, so they have forward secrecy against later theft of
//   server keys. The server holds only an ML-DSA-87 identity key.
// - Hybrid combiner is exactly HKDF-SHA-512 with IKM = ss_kem || ss_ecdh || psk (SP 800-56C two-step form).
// - Optional 256-bit external PSK mixed into the combiner: a quantum-safe, non-lattice second input.
// - Exporter for applications that only need key agreement.
// Session, key updates, ratchet, and HMAC-SHA-256 commitment are CS-13's with CS-14 identifiers. No new primitive.

/// <summary>An external pre-shared key: identity of 1-255 bytes and a 32-byte secret. Dispose to erase the secret.</summary>
public sealed class AqsCs14Psk : IDisposable
{
    private readonly byte[] _key;
    private bool _disposed;

    public AqsCs14Psk(ReadOnlySpan<byte> identity, ReadOnlySpan<byte> key)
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
/// CS-14 client offer: <c>AQH14 || 0x01 || 0x0E || uint16 len(p256) || uint16 len(ek) || uint8 len(pskId) || p256 || ek || pskId</c>.
/// </summary>
public static class AqsCs14Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH14"u8;
    private const int HeaderSize = 12;

    /// <summary>Returns the PSK identity named in an offer (empty when the client uses no PSK), so the server can look it up.</summary>
    public static byte[] ReadPskIdentity(ReadOnlySpan<byte> offer) => Import(offer).PskIdentity.ToArray();

    internal static byte[] Build(ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> encapsulationKey, ReadOnlySpan<byte> pskIdentity)
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + p256Spki.Length + encapsulationKey.Length + pskIdentity.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 14;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)encapsulationKey.Length));
        bytes[11] = checked((byte)pskIdentity.Length);
        p256Spki.CopyTo(bytes.AsSpan(HeaderSize));
        encapsulationKey.CopyTo(bytes.AsSpan(HeaderSize + p256Spki.Length));
        pskIdentity.CopyTo(bytes.AsSpan(HeaderSize + p256Spki.Length + encapsulationKey.Length));
        return bytes;
    }

    internal static Parsed Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < HeaderSize || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 14)
            throw new CryptographicException("AQS-CS-14 offer has an invalid header or suite; downgrade is rejected.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[7..9]);
        int ekLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[9..11]);
        int pskLength = bytes[11];
        if (p256Length is < 32 or > 512 || ekLength != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes ||
            bytes.Length != HeaderSize + p256Length + ekLength + pskLength)
            throw new CryptographicException("AQS-CS-14 offer lengths are invalid.");
        return new Parsed(bytes.Slice(HeaderSize, p256Length).ToArray(),
            bytes.Slice(HeaderSize + p256Length, ekLength).ToArray(),
            bytes.Slice(HeaderSize + p256Length + ekLength, pskLength).ToArray());
    }

    internal sealed record Parsed(byte[] P256Spki, byte[] EncapsulationKey, byte[] PskIdentity);
}

/// <summary>CS-14 server share: <c>AQR14 || 0x01 || 0x0E || uint16 len(p256) || uint16 len(ct) || p256 || ct</c>. The response is share || ML-DSA-87 signature.</summary>
internal static class AqsCs14ServerShare
{
    private static ReadOnlySpan<byte> Magic => "AQR14"u8;
    private const int HeaderSize = 11;

    internal static byte[] Build(ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> ciphertext)
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(HeaderSize + p256Spki.Length + ciphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 14;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)ciphertext.Length));
        p256Spki.CopyTo(bytes.AsSpan(HeaderSize));
        ciphertext.CopyTo(bytes.AsSpan(HeaderSize + p256Spki.Length));
        return bytes;
    }

    /// <summary>Splits a response into share, P-256 SPKI, ciphertext and signature.</summary>
    internal static (byte[] Share, byte[] P256Spki, byte[] Ciphertext, byte[] Signature) Split(ReadOnlySpan<byte> response)
    {
        if (response.Length < HeaderSize || !response[..5].SequenceEqual(Magic) || response[5] != 1 || response[6] != 14)
            throw new CryptographicException("AQS-CS-14 server response has an invalid header or suite.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(response[7..9]);
        int ctLength = BinaryPrimitives.ReadUInt16BigEndian(response[9..11]);
        int shareLength = HeaderSize + p256Length + ctLength;
        if (p256Length is < 32 or > 512 || ctLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            response.Length != shareLength + MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes)
            throw new CryptographicException("AQS-CS-14 server response lengths are invalid.");
        return (response[..shareLength].ToArray(), response.Slice(HeaderSize, p256Length).ToArray(),
            response.Slice(HeaderSize + p256Length, ctLength).ToArray(), response[shareLength..].ToArray());
    }
}

/// <summary>
/// CS-14 client handshake. <see cref="Start"/> creates ephemeral ML-KEM-1024 and P-256 keys and the offer;
/// <see cref="VerifyServerAndCreateClientProof"/> verifies the server response, derives keys, and erases the
/// ephemeral private keys; <see cref="Complete"/> checks the server confirmation and returns the session.
/// </summary>
public sealed class AqsCs14ClientHandshake : IDisposable
{
    private readonly byte[] _serverMldsa87Spki;
    private readonly byte[] _clientMldsa87Spki;
    private readonly byte[] _context;
    private readonly ulong _epoch;
    private readonly byte[] _psk;
    private MLKem? _ephemeralKem;
    private ECDiffieHellman? _ephemeralP256;
    private byte[]? _transcript;
    private AqsCs11KeySet? _keys;
    private byte[]? _root;
    private byte[]? _exporter;
    private bool _disposed;

    private AqsCs14ClientHandshake(byte[] serverSpki, byte[] clientSpki, byte[] context, ulong epoch, byte[] psk,
        MLKem kem, ECDiffieHellman p256, byte[] offer)
    {
        _serverMldsa87Spki = serverSpki;
        _clientMldsa87Spki = clientSpki;
        _context = context;
        _epoch = epoch;
        _psk = psk;
        _ephemeralKem = kem;
        _ephemeralP256 = p256;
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
    [Obsolete("AQS-CS-14 is legacy for new sessions. Read paths and servers are unaffected; start new sessions with AqsSessionBootstrap.StartClient (AQS-CS-17) or AqsCs16ClientHandshake.Start (AQS-CS-16, BCL-only). Suppress AQSLEGACY only where a legacy peer must be reached.", false, DiagnosticId = "AQSLEGACY")]
    public static AqsCs14ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa87Spki,
        ReadOnlySpan<byte> clientMldsa87Spki, AqsCs7HandshakeContext context, AqsCs14Psk? psk = null)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        AqsCs11Validation.ValidateMldsa87Spki(trustedServerMldsa87Spki);
        AqsCs11Validation.ValidateMldsa87Spki(clientMldsa87Spki);
        byte[] pskKey = new byte[32];
        if (psk is not null) psk.Key.CopyTo(pskKey);
        MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        ECDiffieHellman p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] ek = kem.ExportEncapsulationKey();
        byte[] p256Spki = p256.ExportSubjectPublicKeyInfo();
        try
        {
            byte[] offer = AqsCs14Offer.Build(p256Spki, ek, psk is null ? [] : psk.Identity);
            return new AqsCs14ClientHandshake(trustedServerMldsa87Spki.ToArray(), clientMldsa87Spki.ToArray(),
                context.ToProtocolContext(), context.Epoch, pskKey, kem, p256, offer);
        }
        catch
        {
            kem.Dispose();
            p256.Dispose();
            CryptographicOperations.ZeroMemory(pskKey);
            throw;
        }
    }

    public AqsCs14ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverResponse, MLDsa clientMldsa87PrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientMldsa87PrivateKey);
        if (_keys is not null) throw new InvalidOperationException("AQS-CS-14 server was already authenticated.");
        if (clientMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-14 requires ML-DSA-87 client authentication.");
#pragma warning disable SYSLIB5006
        byte[] signerSpki = clientMldsa87PrivateKey.ExportSubjectPublicKeyInfo();
        using MLDsa serverKey = MLDsa.ImportSubjectPublicKeyInfo(_serverMldsa87Spki);
#pragma warning restore SYSLIB5006
        if (signerSpki.Length != _clientMldsa87Spki.Length || !CryptographicOperations.FixedTimeEquals(signerSpki, _clientMldsa87Spki))
            throw new CryptographicException("AQS-CS-14 client private key does not match the transcript-bound SPKI.");
        var (share, serverP256Spki, ciphertext, signature) = AqsCs14ServerShare.Split(serverResponse);
        byte[] transcript = AqsCs14KeySchedule.Transcript(_context, _serverMldsa87Spki, _clientMldsa87Spki, Offer, share);
        byte[] serverMessage = AqsCs14KeySchedule.SignatureMessage("server", transcript);
        byte[] clientMessage = AqsCs14KeySchedule.SignatureMessage("client", transcript);
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        bool success = false;
        try
        {
            if (serverKey.Algorithm != MLDsaAlgorithm.MLDsa87 || !serverKey.VerifyData(serverMessage, signature, ReadOnlySpan<byte>.Empty))
                throw new CryptographicException("AQS-CS-14 server authentication failed.");
            using ECDiffieHellman serverP256 = ECDiffieHellman.Create();
            serverP256.ImportSubjectPublicKeyInfo(serverP256Spki, out int read);
            if (read != serverP256Spki.Length || !AqsCs3KeySchedule.IsP256(serverP256))
                throw new CryptographicException("AQS-CS-14 server response contains an invalid P-256 key.");
            _ephemeralKem!.Decapsulate(ciphertext, kemSecret);
            classicalSecret = _ephemeralP256!.DeriveRawSecretAgreement(serverP256.PublicKey);
            _keys = AqsCs14KeySchedule.Derive(kemSecret, classicalSecret, _psk, transcript, _epoch, out _root, out _exporter);
            _transcript = transcript;
            // Forward secrecy: the ephemeral private keys and the PSK copy are no longer needed.
            _ephemeralKem.Dispose(); _ephemeralKem = null;
            _ephemeralP256.Dispose(); _ephemeralP256 = null;
            CryptographicOperations.ZeroMemory(_psk);
            byte[] clientSignature = clientMldsa87PrivateKey.SignData(clientMessage, []);
            byte[] confirmation = AqsCs14KeySchedule.Confirmation(_keys.ClientConfirm, "client", transcript);
            success = true;
            return new AqsCs14ClientProof(_context.ToArray(), clientSignature, confirmation);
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

    public AqsCs14Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_keys is null || _transcript is null || _root is null || _exporter is null)
            throw new CryptographicException("Authenticate the CS-14 server first.");
        byte[] expected = AqsCs14KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-14 server key confirmation failed.");
            var session = new AqsCs14Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _epoch, isClient: true);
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
        CryptographicOperations.ZeroMemory(_serverMldsa87Spki);
        CryptographicOperations.ZeroMemory(_clientMldsa87Spki);
        CryptographicOperations.ZeroMemory(_context);
        if (_transcript is not null) CryptographicOperations.ZeroMemory(_transcript);
        if (_root is not null) CryptographicOperations.ZeroMemory(_root);
        if (_exporter is not null) CryptographicOperations.ZeroMemory(_exporter);
        _keys?.Clear();
    }
}

public sealed class AqsCs14ClientProof(byte[] protocolContext, byte[] signature, byte[] confirmation) : IDisposable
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

public sealed class AqsCs14ServerAcceptance(AqsCs14Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs14Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

/// <summary>
/// CS-14 server handshake. <see cref="Respond"/> encapsulates to the client's ephemeral ML-KEM-1024 key, runs
/// ephemeral ECDH, signs the transcript, and derives keys; send <see cref="Response"/>. <see cref="Accept"/> then
/// verifies the client proof and consumes the challenge. The server needs only its ML-DSA-87 identity key.
/// </summary>
public sealed class AqsCs14ServerHandshake : IDisposable
{
    private readonly AqsCs7HandshakeContext _context;
    private readonly byte[] _contextBytes;
    private readonly byte[] _clientMldsa87Spki;
    private readonly byte[] _transcript;
    private readonly AqsCs11KeySet _keys;
    private readonly byte[] _root;
    private readonly byte[] _exporter;
    private bool _disposed;

    private AqsCs14ServerHandshake(AqsCs7HandshakeContext context, byte[] contextBytes, byte[] clientSpki,
        byte[] transcript, AqsCs11KeySet keys, byte[] root, byte[] exporter, byte[] response)
    {
        _context = context;
        _contextBytes = contextBytes;
        _clientMldsa87Spki = clientSpki;
        _transcript = transcript;
        _keys = keys;
        _root = root;
        _exporter = exporter;
        Response = response;
    }

    /// <summary>Server share followed by the server's ML-DSA-87 signature; send it to the client.</summary>
    public byte[] Response { get; }

    public static AqsCs14ServerHandshake Respond(MLDsa serverMldsa87PrivateKey, ReadOnlySpan<byte> trustedClientMldsa87Spki,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext context, AqsCs14Psk? psk = null)
    {
        ArgumentNullException.ThrowIfNull(serverMldsa87PrivateKey);
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (serverMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-14 requires ML-DSA-87 server authentication.");
        AqsCs11Validation.ValidateMldsa87Spki(trustedClientMldsa87Spki);
        if (!context.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-14 challenge is invalid or expired.");
        AqsCs14Offer.Parsed offer = AqsCs14Offer.Import(offerBytes);
        // PSK mode must match exactly; there is no fallback between PSK and non-PSK handshakes.
        if ((offer.PskIdentity.Length == 0) != (psk is null) ||
            (psk is not null && (psk.Identity.Length != offer.PskIdentity.Length ||
                                 !CryptographicOperations.FixedTimeEquals(psk.Identity, offer.PskIdentity))))
            throw new CryptographicException("AQS-CS-14 PSK identity does not match the offer.");
        using MLKem clientKem = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, offer.EncapsulationKey);
        using ECDiffieHellman clientP256 = ECDiffieHellman.Create();
        clientP256.ImportSubjectPublicKeyInfo(offer.P256Spki, out int read);
        if (read != offer.P256Spki.Length || !AqsCs3KeySchedule.IsP256(clientP256))
            throw new CryptographicException("AQS-CS-14 offer contains an invalid P-256 key.");

        using ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[] pskKey = new byte[32];
        byte[] contextBytes = context.ToProtocolContext();
#pragma warning disable SYSLIB5006
        byte[] serverSpki = serverMldsa87PrivateKey.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[]? transcript = null, message = null, root = null, exporter = null;
        AqsCs11KeySet? keys = null;
        try
        {
            if (psk is not null) psk.Key.CopyTo(pskKey);
            clientKem.Encapsulate(ciphertext, kemSecret);
            classicalSecret = serverP256.DeriveRawSecretAgreement(clientP256.PublicKey);
            byte[] share = AqsCs14ServerShare.Build(serverP256.ExportSubjectPublicKeyInfo(), ciphertext);
            transcript = AqsCs14KeySchedule.Transcript(contextBytes, serverSpki, trustedClientMldsa87Spki, offerBytes, share);
            message = AqsCs14KeySchedule.SignatureMessage("server", transcript);
            byte[] signature = serverMldsa87PrivateKey.SignData(message, []);
            keys = AqsCs14KeySchedule.Derive(kemSecret, classicalSecret, pskKey, transcript, context.Epoch, out root, out exporter);
            byte[] response = [.. share, .. signature];
            var result = new AqsCs14ServerHandshake(context, contextBytes, trustedClientMldsa87Spki.ToArray(),
                transcript, keys, root, exporter, response);
            transcript = null; keys = null; root = null; exporter = null; contextBytes = [];
            return result;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(kemSecret);
            CryptographicOperations.ZeroMemory(classicalSecret);
            CryptographicOperations.ZeroMemory(pskKey);
            CryptographicOperations.ZeroMemory(serverSpki);
            CryptographicOperations.ZeroMemory(contextBytes);
            if (message is not null) CryptographicOperations.ZeroMemory(message);
            if (transcript is not null) CryptographicOperations.ZeroMemory(transcript);
            if (root is not null) CryptographicOperations.ZeroMemory(root);
            if (exporter is not null) CryptographicOperations.ZeroMemory(exporter);
            keys?.Clear();
        }
    }

    /// <summary>
    /// Verifies the client's ML-DSA-87 signature and key confirmation, rechecks freshness, and atomically consumes
    /// the challenge. A failure leaves the challenge unconsumed. On success this handshake object is spent.
    /// </summary>
    public AqsCs14ServerAcceptance Accept(AqsCs14ClientProof proof, IAqsCs7ReplayStore replayStore)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        if (proof.ProtocolContext.Length != _contextBytes.Length ||
            !CryptographicOperations.FixedTimeEquals(proof.ProtocolContext, _contextBytes))
            throw new CryptographicException("AQS-CS-14 issued context does not match.");
        byte[] clientMessage = AqsCs14KeySchedule.SignatureMessage("client", _transcript);
        byte[] expectedClient = AqsCs14KeySchedule.Confirmation(_keys.ClientConfirm, "client", _transcript);
        try
        {
#pragma warning disable SYSLIB5006
            using MLDsa clientAuth = MLDsa.ImportSubjectPublicKeyInfo(_clientMldsa87Spki);
#pragma warning restore SYSLIB5006
            if (clientAuth.Algorithm != MLDsaAlgorithm.MLDsa87 || !clientAuth.VerifyData(clientMessage, proof.Signature, ReadOnlySpan<byte>.Empty))
                throw new CryptographicException("AQS-CS-14 client authentication failed.");
            if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                throw new CryptographicException("AQS-CS-14 client key confirmation failed.");
            if (!_context.IsAcceptableAt(DateTimeOffset.UtcNow) || !replayStore.TryConsume(_context))
                throw new CryptographicException("AQS-CS-14 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs14KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
            var session = new AqsCs14Session(_keys.C2S, _keys.S2C, _root, _exporter, _transcript, _context.Epoch, isClient: false);
            Dispose();
            return new AqsCs14ServerAcceptance(session, serverConfirmation);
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
        CryptographicOperations.ZeroMemory(_clientMldsa87Spki);
        CryptographicOperations.ZeroMemory(_transcript);
        CryptographicOperations.ZeroMemory(_root);
        CryptographicOperations.ZeroMemory(_exporter);
        _keys.Clear();
    }
}

internal static class AqsCs14KeySchedule
{
    private static ReadOnlySpan<byte> Domain => "AQS-CS-14 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK v1"u8;

    /// <summary>TH = SHA-512(DOMAIN14 || L(ctx) ctx || L(serverMldsa) || L(clientMldsa) || L(offer) offer || L(share) share).</summary>
    internal static byte[] Transcript(ReadOnlySpan<byte> context, ReadOnlySpan<byte> serverMldsaSpki,
        ReadOnlySpan<byte> clientMldsaSpki, ReadOnlySpan<byte> offer, ReadOnlySpan<byte> serverShare)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(Domain);
        Append(hash, context);
        Append(hash, serverMldsaSpki);
        Append(hash, clientMldsaSpki);
        Append(hash, offer);
        Append(hash, serverShare);
        return hash.GetHashAndReset();
    }

    /// <summary>
    /// Hybrid combiner, exactly HKDF-SHA-512 (RFC 5869) in the SP 800-56C two-step form:
    /// PRK = HMAC-SHA-512(salt = TH, IKM = ss_kem || ss_ecdh || psk), each 32 bytes, with psk = 0^32 when no PSK
    /// is configured (the PSK mode and identity are in TH). Keys are HKDF-Expand(PRK, "AQS-CS-14 label" || epoch).
    /// </summary>
    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> classical, ReadOnlySpan<byte> psk,
        ReadOnlySpan<byte> transcript, ulong epoch, out byte[] root, out byte[] exporter)
    {
        if (kem.Length != 32 || classical.Length != 32 || psk.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-14 secret or transcript length is invalid.");
        byte[] ikm = GC.AllocateUninitializedArray<byte>(96);
        kem.CopyTo(ikm);
        classical.CopyTo(ikm.AsSpan(32));
        psk.CopyTo(ikm.AsSpan(64));
        byte[] prk;
        try { prk = HMACSHA512.HashData(transcript, ikm); }
        finally { CryptographicOperations.ZeroMemory(ikm); }
        byte[]? c2s = null, s2c = null, clientConfirm = null, serverConfirm = null, rootKey = null;
        try
        {
            c2s = Expand(prk, "client-to-server", epoch);
            s2c = Expand(prk, "server-to-client", epoch);
            clientConfirm = Expand(prk, "client-confirm", epoch);
            serverConfirm = Expand(prk, "server-confirm", epoch);
            rootKey = ExpandFull(prk, "root", epoch);
            exporter = ExpandFull(prk, "exporter", epoch);
            root = rootKey;
            return new AqsCs11KeySet(c2s, s2c, clientConfirm, serverConfirm);
        }
        catch
        {
            foreach (byte[]? k in new[] { c2s, s2c, clientConfirm, serverConfirm, rootKey })
                if (k is not null) CryptographicOperations.ZeroMemory(k);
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
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-14 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    /// <summary>Within key phase p: TK_{g+1} = first32(HMAC-SHA-512(TK_g, "AQS-CS-14 traffic ratchet" || epoch || uint32 p || uint64 g+1)).</summary>
    internal static byte[] Ratchet(ReadOnlySpan<byte> trafficKey, ulong epoch, uint phase, ulong nextGeneration)
    {
        ReadOnlySpan<byte> label = "AQS-CS-14 traffic ratchet"u8;
        Span<byte> info = stackalloc byte[label.Length + 20];
        label.CopyTo(info);
        BinaryPrimitives.WriteUInt64BigEndian(info[label.Length..], epoch);
        BinaryPrimitives.WriteUInt32BigEndian(info[(label.Length + 8)..], phase);
        BinaryPrimitives.WriteUInt64BigEndian(info[(label.Length + 12)..], nextGeneration);
        byte[] full = HMACSHA512.HashData(trafficKey, info);
        byte[] next = full[..32];
        CryptographicOperations.ZeroMemory(full);
        CryptographicOperations.ZeroMemory(info);
        return next;
    }

    /// <summary>HKDF-Expand(PRK, "AQS-CS-14 " || label || uint64 epoch, 64): a single HMAC-SHA-512 block.</summary>
    private static byte[] ExpandFull(ReadOnlySpan<byte> prk, string label, ulong epoch)
    {
        byte[] name = Encoding.ASCII.GetBytes($"AQS-CS-14 {label}");
        byte[] info = GC.AllocateUninitializedArray<byte>(name.Length + 9);
        name.CopyTo(info, 0);
        BinaryPrimitives.WriteUInt64BigEndian(info.AsSpan(name.Length), epoch);
        info[^1] = 1;
        byte[] result = HMACSHA512.HashData(prk, info);
        CryptographicOperations.ZeroMemory(info);
        return result;
    }

    /// <summary>
    /// Key update p (p >= 1). UT_p = SHA-512("AQS-CS-14 key update v1" || TH || uint32 p || L(ek) || ek || L(ct) || ct).
    /// RK_p = HMAC-SHA-512(key = UT_p, data = RK_{p-1} || ss). Then
    /// TK_d^(p) = first32(HMAC-SHA-512(RK_p, "AQS-CS-14 " || d || " phase" || uint64 epoch || uint32 p || 0x01)).
    /// </summary>
    internal static void KeyUpdate(ReadOnlySpan<byte> previousRoot, ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> transcript, ulong epoch, uint phase, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> ciphertext, out byte[] root, out byte[] c2s, out byte[] s2c)
    {
        if (previousRoot.Length != 64 || sharedSecret.Length != 32 || transcript.Length != 64 || phase == 0)
            throw new CryptographicException("AQS-CS-14 key-update input is invalid.");
        byte[] updateTranscript;
        using (IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
        {
            Span<byte> p = stackalloc byte[4];
            hash.AppendData("AQS-CS-14 key update v1"u8);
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
            root = HMACSHA512.HashData(updateTranscript, mix);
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
        byte[] label = Encoding.ASCII.GetBytes($"AQS-CS-14 {direction} phase");
        byte[] info = GC.AllocateUninitializedArray<byte>(label.Length + 13);
        label.CopyTo(info, 0);
        BinaryPrimitives.WriteUInt64BigEndian(info.AsSpan(label.Length), epoch);
        BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(label.Length + 8), phase);
        info[^1] = 1;
        byte[] full = HMACSHA512.HashData(root, info);
        byte[] key = full[..32];
        CryptographicOperations.ZeroMemory(full);
        CryptographicOperations.ZeroMemory(info);
        CryptographicOperations.ZeroMemory(label);
        return key;
    }

    private static byte[] Expand(ReadOnlySpan<byte> prk, string label, ulong epoch)
    {
        byte[] labelBytes = Encoding.ASCII.GetBytes($"AQS-CS-14 {label}");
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
    }
}

/// <summary>Kind of an opened CS-14 record.</summary>
public enum AqsCs14RecordKind : byte
{
    Application = 0,
    KeyUpdateRequest = 1,
    KeyUpdateResponse = 2,
}

/// <summary>Result of <see cref="AqsCs14Session.Open"/>.</summary>
public sealed class AqsCs14Inbound
{
    internal AqsCs14Inbound(AqsCs14RecordKind kind, byte[] plaintext, byte[]? reply)
    {
        Kind = kind;
        Plaintext = plaintext;
        Reply = reply;
    }

    public AqsCs14RecordKind Kind { get; }

    /// <summary>Application plaintext; empty for key-update records.</summary>
    public byte[] Plaintext { get; }

    /// <summary>For a key-update request opened by the server: the response frame to send back.</summary>
    public byte[]? Reply { get; }
}

/// <summary>
/// AQS-CS-14 ordered session with post-compromise healing.
/// Frame: <c>AQF6 || uint64 seq || uint32 phase || uint8 type || AQSC record (profile marker 14)</c>; the
/// 17-byte frame header is in the record AAD. Phase p uses traffic keys derived from root RK_p; within a
/// phase each direction ratchets one way every 2^16 records counted from the phase's first record.
/// The client starts a key update with <see cref="CreateKeyUpdateRequest"/>; the server answers through
/// <see cref="Open"/>. Each side moves its send direction to the new phase right after the response
/// (server: after sealing it; client: after opening it). It moves its receive direction when the first
/// frame of the new phase arrives. A key-update record that authenticates but cannot be processed
/// closes the session.
/// </summary>
public sealed class AqsCs14Session : IDisposable
{
    public const int RatchetIntervalRecords = 1 << 16;
    public const int MaximumRecordPlaintextLength = AqsCs4Session.MaximumRecordPlaintextLength;
    public const int MaximumApplicationAadLength = AqsCs4Session.MaximumApplicationAadLength;
    internal const string ControlKeyId = "aqs-cs14-key-update";
    private const int FrameHeaderSize = 17;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQF6"u8;

    private readonly object _sync = new();
    private readonly byte[] _transcript;
    private readonly ulong _epoch;
    private readonly bool _isClient;
    private readonly AqsCipher _cipher = new(14);
    private readonly AqsEnvelopeDecryptor _decryptor = new(14);
    private readonly Direction _send;
    private readonly Direction _receive;
    private byte[] _root;
    private readonly byte[] _exporter;
    private uint _rootPhase;
    private byte[]? _pendingReceiveKey;   // next-phase receive key, waiting for the peer's first new-phase frame
    private MLKem? _pendingDecapsulationKey; // client: outstanding update
    private byte[]? _pendingEncapsulationKey;
    private bool _disposed;

    internal AqsCs14Session(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient,
        ReadOnlySpan<byte> root, ReadOnlySpan<byte> exporter, ReadOnlySpan<byte> transcript, ulong epoch, bool isClient,
        ulong startSequence = 0)
    {
        if (clientToServer.Length != 32 || serverToClient.Length != 32 || root.Length != 64 || exporter.Length != 64 ||
            transcript.Length != 64)
            throw new CryptographicException("AQS-CS-14 session key, root, exporter, or transcript length is invalid.");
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
    /// Key-agreement output for applications: HKDF-Expand(exporter secret, "AQS-CS-14 exporter " || label || 0x00 ||
    /// uint32 len(context) || context, length). Both peers get identical bytes; different labels or contexts give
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
            byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-14 exporter {label}");
            byte[] info = GC.AllocateUninitializedArray<byte>(prefix.Length + 5 + context.Length);
            prefix.CopyTo(info, 0);
            info[prefix.Length] = 0;
            BinaryPrimitives.WriteUInt32BigEndian(info.AsSpan(prefix.Length + 1), (uint)context.Length);
            context.CopyTo(info.AsSpan(prefix.Length + 5));
            try { return HKDF.Expand(HashAlgorithmName.SHA512, _exporter, length, info); }
            finally { CryptographicOperations.ZeroMemory(info); }
        }
    }

    /// <summary>True while a client-initiated key update awaits its response.</summary>
    public bool KeyUpdatePending { get { lock (_sync) return _pendingDecapsulationKey is not null; } }

    public byte[] Seal(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (keyId == ControlKeyId) throw new ArgumentException("This key ID is reserved for CS-14 key updates.", nameof(keyId));
            return SealFrame(AqsCs14RecordKind.Application, keyId, plaintext, applicationAad);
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
            if (!_isClient) throw new InvalidOperationException("Only the CS-14 client initiates key updates.");
            if (_pendingDecapsulationKey is not null) throw new InvalidOperationException("A CS-14 key update is already pending.");
            if (_rootPhase == uint.MaxValue) throw new CryptographicException("AQS-CS-14 key phases exhausted; establish a new session.");
            AqsCs11Validation.RequireProviders();
            MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            byte[] encapsulationKey = key.ExportEncapsulationKey();
            try
            {
                byte[] frame = SealFrame(AqsCs14RecordKind.KeyUpdateRequest, ControlKeyId, encapsulationKey, default);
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
    /// request (server side) returns the response frame in <see cref="AqsCs14Inbound.Reply"/>, which the caller must
    /// send next. A key-update response (client side) completes the update. Invalid input throws and releases nothing.
    /// </summary>
    public AqsCs14Inbound Open(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!TryReadHeader(frame, out AqsCs14RecordKind kind, out uint phase))
                throw new CryptographicException("AQS record authentication or sequence validation failed.");
            bool control = kind != AqsCs14RecordKind.Application;
            byte[] plaintext = OpenFrame(frame, kind, phase, control ? ControlKeyId : expectedKeyId,
                control ? default : applicationAad);
            switch (kind)
            {
                case AqsCs14RecordKind.Application:
                    return new AqsCs14Inbound(kind, plaintext, null);
                case AqsCs14RecordKind.KeyUpdateRequest:
                    try { return new AqsCs14Inbound(kind, [], RespondToKeyUpdate(plaintext)); }
                    catch { Terminate(); throw; }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                default:
                    try { CompleteKeyUpdate(plaintext); return new AqsCs14Inbound(kind, [], null); }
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
            if (TryReadHeader(frame, out AqsCs14RecordKind kind, out _) && kind != AqsCs14RecordKind.Application)
                throw new CryptographicException("This CS-14 frame is not an application record; key-update records are processed with Open.");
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
        if (_isClient) throw new CryptographicException("AQS-CS-14 client received a key-update request.");
        if (_pendingReceiveKey is not null || _rootPhase == uint.MaxValue)
            throw new CryptographicException("AQS-CS-14 key update is out of order.");
        if (encapsulationKey.Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes)
            throw new CryptographicException("AQS-CS-14 key-update request has an invalid ML-KEM-1024 key.");
        AqsCs11Validation.RequireProviders();
        using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, encapsulationKey);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] sharedSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        try
        {
            peer.Encapsulate(ciphertext, sharedSecret);
            uint nextPhase = _rootPhase + 1;
            // The response travels under the current send keys; the send direction switches right after it.
            byte[] response = SealFrame(AqsCs14RecordKind.KeyUpdateResponse, ControlKeyId, ciphertext, default);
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
            throw new CryptographicException("AQS-CS-14 unexpected key-update response.");
        if (ciphertext.Length != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes)
            throw new CryptographicException("AQS-CS-14 key-update response has an invalid ciphertext.");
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
        if (phase != _rootPhase + 1) throw new CryptographicException("AQS-CS-14 key phase must advance by one.");
        AqsCs14KeySchedule.KeyUpdate(_root, sharedSecret, _transcript, _epoch, phase, encapsulationKey, ciphertext,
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
    internal byte[] SealFrameForTest(AqsCs14RecordKind kind, ReadOnlySpan<byte> payload)
    {
        lock (_sync) return SealFrame(kind, ControlKeyId, payload, default);
    }

    // ---- framing ----

    private byte[] SealFrame(AqsCs14RecordKind kind, string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad)
    {
        if (plaintext.Length > MaximumRecordPlaintextLength || applicationAad.Length > MaximumApplicationAadLength)
            throw new CryptographicException("AQS record exceeds the CS-14 record/AAD limit.");
        if (_send.Exhausted) throw new CryptographicException("AQS-CS-14 send sequence exhausted; establish a new session.");
        _send.Advance(this);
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

    private byte[] OpenFrame(ReadOnlySpan<byte> frame, AqsCs14RecordKind kind, uint phase, string keyId, ReadOnlySpan<byte> applicationAad)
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

    private bool TryReadHeader(ReadOnlySpan<byte> frame, out AqsCs14RecordKind kind, out uint phase)
    {
        kind = default;
        phase = 0;
        if (frame.Length <= FrameHeaderSize || frame.Length > MaximumFrameLength || !frame[..4].SequenceEqual(FrameMagic)) return false;
        byte type = frame[16];
        if (type > 2) return false;
        kind = (AqsCs14RecordKind)type;
        phase = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(12, 4));
        return true;
    }

    private static void WriteHeader(Span<byte> header, ulong sequence, uint phase, AqsCs14RecordKind kind)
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
        internal byte[] AeadKey { get; private set; }
        internal byte[] CommitmentKey { get; private set; }

        /// <summary>Ratchets to the generation of the current sequence within the phase, deriving record keys once.</summary>
        internal void Advance(AqsCs14Session owner)
        {
            ulong target = (Sequence - PhaseStart) / RatchetIntervalRecords;
            while (Generation < target)
            {
                byte[] next = AqsCs14KeySchedule.Ratchet(_trafficKey, owner._epoch, Phase, Generation + 1);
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
