// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Aqs.Provider;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Algorithms;

// AQS-CS-13: post-compromise healing (spec: docs/AQS-CS-13-Specification.md). The handshake is CS-12's
// with CS-13 identifiers and an extra 64-byte root key. The session adds an in-band ML-KEM-1024 key update
// that mixes a fresh shared secret into the root, a 32-bit key phase and record type in every
// authenticated frame header, and (round 13) a full HMAC-SHA-256 record commitment tag.
// No new primitive is introduced.

/// <summary>Canonical CS-13 offer: <c>AQH13 || 0x01 || 0x0C || len(p256) || len(ct) || p256 || ct</c>.</summary>
public sealed class AqsCs13Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH13"u8;
    private readonly byte[] _p256Spki;
    private readonly byte[] _kemCiphertext;

    internal AqsCs13Offer(byte[] p256Spki, byte[] kemCiphertext)
    {
        _p256Spki = p256Spki;
        _kemCiphertext = kemCiphertext;
    }

    public byte[] Export()
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(11 + _p256Spki.Length + _kemCiphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 13;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)_p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)_kemCiphertext.Length));
        _p256Spki.CopyTo(bytes, 11);
        _kemCiphertext.CopyTo(bytes, 11 + _p256Spki.Length);
        return bytes;
    }

    internal static AqsCs13Offer Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 11 || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 13)
            throw new CryptographicException("AQS-CS-13 offer has an invalid header or suite; downgrade is rejected.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[7..9]);
        int kemLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[9..11]);
        if (p256Length is < 32 or > 512 || kemLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            bytes.Length != 11 + p256Length + kemLength)
            throw new CryptographicException("AQS-CS-13 offer lengths do not match ML-KEM-1024.");
        return new AqsCs13Offer(bytes.Slice(11, p256Length).ToArray(), bytes.Slice(11 + p256Length, kemLength).ToArray());
    }

    internal ReadOnlySpan<byte> P256Spki => _p256Spki;
    internal ReadOnlySpan<byte> KemCiphertext => _kemCiphertext;
}

public sealed class AqsCs13ClientHandshake : IDisposable
{
    private readonly byte[] _serverMldsa87Spki;
    private readonly byte[] _clientMldsa87Spki;
    private readonly byte[] _context;
    private readonly byte[] _transcript;
    private readonly AqsCs11KeySet _keys;
    private readonly byte[] _root;
    private readonly ulong _epoch;
    private bool _serverAuthenticated;
    private bool _disposed;

    private AqsCs13ClientHandshake(byte[] serverMldsa87Spki, byte[] clientMldsa87Spki, byte[] context,
        byte[] transcript, AqsCs11KeySet keys, byte[] root, ulong epoch, byte[] offer)
    {
        _root = root;
        _serverMldsa87Spki = serverMldsa87Spki;
        _clientMldsa87Spki = clientMldsa87Spki;
        _context = context;
        _transcript = transcript;
        _keys = keys;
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
    [Obsolete("AQS-CS-13 is legacy for new sessions. Read paths and servers are unaffected; start new sessions with AqsSessionBootstrap.StartClient (AQS-CS-17) or AqsCs16ClientHandshake.Start (AQS-CS-16, BCL-only). Suppress AQSLEGACY only where a legacy peer must be reached.", false, DiagnosticId = "AQSLEGACY")]
    public static AqsCs13ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa87Spki,
        ReadOnlySpan<byte> clientMldsa87Spki, ReadOnlySpan<byte> serverMlKem1024Spki,
        ReadOnlySpan<byte> serverP256Spki, AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        AqsCs11Validation.ValidateMldsa87Spki(trustedServerMldsa87Spki);
        AqsCs11Validation.ValidateMldsa87Spki(clientMldsa87Spki);
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-13 server public-key encoding length is invalid.");
#pragma warning disable SYSLIB5006
        using MLKem kem = MLKem.ImportSubjectPublicKeyInfo(serverMlKem1024Spki);
#pragma warning restore SYSLIB5006
        if (kem.Algorithm != MLKemAlgorithm.MLKem1024)
            throw new CryptographicException("AQS-CS-13 requires ML-KEM-1024; downgrade is rejected.");
        using ECDiffieHellman serverP256 = ECDiffieHellman.Create();
        serverP256.ImportSubjectPublicKeyInfo(serverP256Spki, out int read);
        if (read != serverP256Spki.Length || !AqsCs3KeySchedule.IsP256(serverP256))
            throw new CryptographicException("AQS-CS-13 requires a canonical P-256 server key.");

        using ECDiffieHellman clientP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        byte[] clientP256Spki = clientP256.ExportSubjectPublicKeyInfo();
        byte[] kemCiphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[] contextBytes = context.ToProtocolContext();
        byte[]? transcript = null;
        AqsCs11KeySet? keys = null;
        byte[]? root = null;
        try
        {
            kem.Encapsulate(kemCiphertext, kemSecret);
            classicalSecret = clientP256.DeriveRawSecretAgreement(serverP256.PublicKey);
            byte[] offer = new AqsCs13Offer(clientP256Spki, kemCiphertext).Export();
            transcript = AqsCs13KeySchedule.Transcript(contextBytes, trustedServerMldsa87Spki, clientMldsa87Spki,
                serverMlKem1024Spki, serverP256Spki, offer);
            keys = AqsCs13KeySchedule.Derive(kemSecret, classicalSecret, transcript, context.Epoch, out root);
            var result = new AqsCs13ClientHandshake(trustedServerMldsa87Spki.ToArray(), clientMldsa87Spki.ToArray(),
                contextBytes, transcript, keys, root, context.Epoch, offer);
            keys = null;
            root = null;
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
            if (root is not null) CryptographicOperations.ZeroMemory(root);
        }
    }

    public AqsCs13ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverSignature,
        MLDsa clientMldsa87PrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientMldsa87PrivateKey);
        if (_serverAuthenticated) throw new InvalidOperationException("AQS-CS-13 server was already authenticated.");
        if (clientMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-13 requires ML-DSA-87 client authentication.");
#pragma warning disable SYSLIB5006
        byte[] signerSpki = clientMldsa87PrivateKey.ExportSubjectPublicKeyInfo();
        using MLDsa serverKey = MLDsa.ImportSubjectPublicKeyInfo(_serverMldsa87Spki);
#pragma warning restore SYSLIB5006
        byte[] serverMessage = AqsCs13KeySchedule.SignatureMessage("server", _transcript);
        byte[] clientMessage = AqsCs13KeySchedule.SignatureMessage("client", _transcript);
        try
        {
            if (signerSpki.Length != _clientMldsa87Spki.Length ||
                !CryptographicOperations.FixedTimeEquals(signerSpki, _clientMldsa87Spki))
                throw new CryptographicException("AQS-CS-13 client private key does not match the transcript-bound SPKI.");
            if (serverKey.Algorithm != MLDsaAlgorithm.MLDsa87 || !serverKey.VerifyData(serverMessage, serverSignature, []))
                throw new CryptographicException("AQS-CS-13 server authentication failed.");
            _serverAuthenticated = true;
            byte[] clientSignature = clientMldsa87PrivateKey.SignData(clientMessage, []);
            byte[] confirmation = AqsCs13KeySchedule.Confirmation(_keys.ClientConfirm, "client", _transcript);
            return new AqsCs13ClientProof(_context.ToArray(), clientSignature, confirmation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signerSpki);
            CryptographicOperations.ZeroMemory(serverMessage);
            CryptographicOperations.ZeroMemory(clientMessage);
        }
    }

    public AqsCs13Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_serverAuthenticated) throw new CryptographicException("Authenticate the CS-13 server first.");
        byte[] expected = AqsCs13KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-13 server key confirmation failed.");
            var session = new AqsCs13Session(_keys.C2S, _keys.S2C, _root, _transcript, _epoch, isClient: true);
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
        CryptographicOperations.ZeroMemory(_clientMldsa87Spki);
        CryptographicOperations.ZeroMemory(_context);
        CryptographicOperations.ZeroMemory(_transcript);
        CryptographicOperations.ZeroMemory(_root);
        _keys.Clear();
    }
}

public sealed class AqsCs13ClientProof(byte[] protocolContext, byte[] signature, byte[] confirmation) : IDisposable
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

public sealed class AqsCs13ServerAcceptance(AqsCs13Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs13Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

public static class AqsCs13ServerHandshake
{
    public static byte[] CreateServerSignature(MLDsa serverMldsa87PrivateKey, ReadOnlySpan<byte> trustedClientMldsa87Spki,
        ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(serverMldsa87PrivateKey);
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (serverMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-13 requires ML-DSA-87 server authentication.");
        AqsCs11Validation.ValidateMldsa87Spki(trustedClientMldsa87Spki);
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-13 server public-key encoding length is invalid.");
        _ = AqsCs13Offer.Import(offer);
#pragma warning disable SYSLIB5006
        byte[] serverMldsaSpki = serverMldsa87PrivateKey.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] contextBytes = context.ToProtocolContext();
        byte[] transcript = AqsCs13KeySchedule.Transcript(contextBytes, serverMldsaSpki, trustedClientMldsa87Spki,
            serverMlKem1024Spki, serverP256Spki, offer);
        byte[] message = AqsCs13KeySchedule.SignatureMessage("server", transcript);
        try { return serverMldsa87PrivateKey.SignData(message, []); }
        finally
        {
            CryptographicOperations.ZeroMemory(serverMldsaSpki);
            CryptographicOperations.ZeroMemory(contextBytes);
            CryptographicOperations.ZeroMemory(transcript);
            CryptographicOperations.ZeroMemory(message);
        }
    }

    public static AqsCs13ServerAcceptance Accept(MLKem serverMlKem1024Key, ECDiffieHellman serverP256Key,
        ReadOnlySpan<byte> serverMldsa87Spki, ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext expectedContext,
        ReadOnlySpan<byte> trustedClientMldsa87Spki, AqsCs13ClientProof proof, IAqsCs7ReplayStore replayStore)
    {
        ArgumentNullException.ThrowIfNull(serverMlKem1024Key);
        ArgumentNullException.ThrowIfNull(serverP256Key);
        ArgumentNullException.ThrowIfNull(expectedContext);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        AqsCs11Validation.RequireProviders();
        if (serverMlKem1024Key.Algorithm != MLKemAlgorithm.MLKem1024 || !AqsCs3KeySchedule.IsP256(serverP256Key))
            throw new CryptographicException("AQS-CS-13 requires ML-KEM-1024 and P-256 keys; downgrade is rejected.");
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-13 server public-key encoding length is invalid.");
        if (!expectedContext.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-13 challenge is invalid or expired.");
        AqsCs11Validation.ValidateMldsa87Spki(serverMldsa87Spki);
        AqsCs11Validation.ValidateMldsa87Spki(trustedClientMldsa87Spki);
        AqsCs13Offer offer = AqsCs13Offer.Import(offerBytes);
        using ECDiffieHellman clientP256 = ECDiffieHellman.Create();
        clientP256.ImportSubjectPublicKeyInfo(offer.P256Spki, out int read);
        if (read != offer.P256Spki.Length || !AqsCs3KeySchedule.IsP256(clientP256))
            throw new CryptographicException("AQS-CS-13 offer contains an invalid P-256 key.");

#pragma warning disable SYSLIB5006
        byte[] actualKemSpki = serverMlKem1024Key.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] actualP256Spki = serverP256Key.ExportSubjectPublicKeyInfo();
        byte[] expectedContextBytes = expectedContext.ToProtocolContext();
        byte[] kemSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        byte[] classicalSecret = [];
        byte[]? transcript = null;
        AqsCs11KeySet? keys = null;
        byte[]? root = null;
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(actualKemSpki, serverMlKem1024Spki) ||
                !CryptographicOperations.FixedTimeEquals(actualP256Spki, serverP256Spki) ||
                !CryptographicOperations.FixedTimeEquals(expectedContextBytes, proof.ProtocolContext))
                throw new CryptographicException("AQS-CS-13 public keys or issued context do not match.");
            transcript = AqsCs13KeySchedule.Transcript(proof.ProtocolContext, serverMldsa87Spki, trustedClientMldsa87Spki,
                serverMlKem1024Spki, serverP256Spki, offerBytes);
            byte[] clientMessage = AqsCs13KeySchedule.SignatureMessage("client", transcript);
#pragma warning disable SYSLIB5006
            using MLDsa clientAuth = MLDsa.ImportSubjectPublicKeyInfo(trustedClientMldsa87Spki);
#pragma warning restore SYSLIB5006
            try
            {
                if (clientAuth.Algorithm != MLDsaAlgorithm.MLDsa87 ||
                    !clientAuth.VerifyData(clientMessage.AsSpan(), proof.Signature.AsSpan(), ReadOnlySpan<byte>.Empty))
                    throw new CryptographicException("AQS-CS-13 client authentication failed.");
            }
            finally { CryptographicOperations.ZeroMemory(clientMessage); }

            serverMlKem1024Key.Decapsulate(offer.KemCiphertext, kemSecret);
            classicalSecret = serverP256Key.DeriveRawSecretAgreement(clientP256.PublicKey);
            keys = AqsCs13KeySchedule.Derive(kemSecret, classicalSecret, transcript, expectedContext.Epoch, out root);
            byte[] expectedClient = AqsCs13KeySchedule.Confirmation(keys.ClientConfirm, "client", transcript);
            try
            {
                if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                    throw new CryptographicException("AQS-CS-13 client key confirmation failed.");
            }
            finally { CryptographicOperations.ZeroMemory(expectedClient); }

            // Recheck freshness after the expensive verification, immediately before the atomic claim,
            // so a challenge that expired during processing cannot ride on the earlier check.
            if (!expectedContext.IsAcceptableAt(DateTimeOffset.UtcNow) || !replayStore.TryConsume(expectedContext))
                throw new CryptographicException("AQS-CS-13 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs13KeySchedule.Confirmation(keys.ServerConfirm, "server", transcript);
            var session = new AqsCs13Session(keys.C2S, keys.S2C, root, transcript, expectedContext.Epoch, isClient: false);
            return new AqsCs13ServerAcceptance(session, serverConfirmation);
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
            if (root is not null) CryptographicOperations.ZeroMemory(root);
        }
    }
}

internal static class AqsCs13KeySchedule
{
    private static ReadOnlySpan<byte> Domain => "AQS-CS-13 transcript ML-KEM-1024 P-256 ML-DSA-87 v1"u8;

    internal static byte[] Transcript(ReadOnlySpan<byte> context, ReadOnlySpan<byte> serverMldsaSpki,
        ReadOnlySpan<byte> clientMldsaSpki, ReadOnlySpan<byte> kemSpki, ReadOnlySpan<byte> p256Spki, ReadOnlySpan<byte> offer)
    {
        using IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
        hash.AppendData(Domain);
        Append(hash, context);
        Append(hash, serverMldsaSpki);
        Append(hash, clientMldsaSpki);
        Append(hash, kemSpki);
        Append(hash, p256Spki);
        Append(hash, offer);
        return hash.GetHashAndReset();
    }

    internal static AqsCs11KeySet Derive(ReadOnlySpan<byte> kem, ReadOnlySpan<byte> classical,
        ReadOnlySpan<byte> transcript, ulong epoch, out byte[] root)
    {
        if (kem.Length != MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes || classical.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-13 secret or transcript length is invalid.");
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
        byte[]? c2s = null, s2c = null, clientConfirm = null;
        try
        {
            c2s = Expand(prk, "client-to-server", epoch);
            s2c = Expand(prk, "server-to-client", epoch);
            clientConfirm = Expand(prk, "client-confirm", epoch);
            byte[] serverConfirm = Expand(prk, "server-confirm", epoch);
            root = ExpandRoot(prk, epoch);
            return new AqsCs11KeySet(c2s, s2c, clientConfirm, serverConfirm);
        }
        catch
        {
            if (c2s is not null) CryptographicOperations.ZeroMemory(c2s);
            if (s2c is not null) CryptographicOperations.ZeroMemory(s2c);
            if (clientConfirm is not null) CryptographicOperations.ZeroMemory(clientConfirm);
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
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-13 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    /// <summary>Within key phase p: TK_{g+1} = first32(HMAC-SHA-512(TK_g, "AQS-CS-13 traffic ratchet" || epoch || uint32 p || uint64 g+1)).</summary>
    internal static byte[] Ratchet(ReadOnlySpan<byte> trafficKey, ulong epoch, uint phase, ulong nextGeneration)
    {
        ReadOnlySpan<byte> label = "AQS-CS-13 traffic ratchet"u8;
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

    /// <summary>RK_0 = HMAC-SHA-512(PRK, "AQS-CS-13 root" || uint64 epoch || 0x01), all 64 bytes.</summary>
    private static byte[] ExpandRoot(ReadOnlySpan<byte> prk, ulong epoch)
    {
        ReadOnlySpan<byte> label = "AQS-CS-13 root"u8;
        Span<byte> info = stackalloc byte[label.Length + 9];
        label.CopyTo(info);
        BinaryPrimitives.WriteUInt64BigEndian(info[label.Length..], epoch);
        info[^1] = 1;
        byte[] root = HMACSHA512.HashData(prk, info);
        CryptographicOperations.ZeroMemory(info);
        return root;
    }

    /// <summary>
    /// Key update p (p >= 1). UT_p = SHA-512("AQS-CS-13 key update v1" || TH || uint32 p || L(ek) || ek || L(ct) || ct).
    /// RK_p = HMAC-SHA-512(key = UT_p, data = RK_{p-1} || ss). Then
    /// TK_d^(p) = first32(HMAC-SHA-512(RK_p, "AQS-CS-13 " || d || " phase" || uint64 epoch || uint32 p || 0x01)).
    /// </summary>
    internal static void KeyUpdate(ReadOnlySpan<byte> previousRoot, ReadOnlySpan<byte> sharedSecret,
        ReadOnlySpan<byte> transcript, ulong epoch, uint phase, ReadOnlySpan<byte> encapsulationKey,
        ReadOnlySpan<byte> ciphertext, out byte[] root, out byte[] c2s, out byte[] s2c)
    {
        if (previousRoot.Length != 64 || sharedSecret.Length != 32 || transcript.Length != 64 || phase == 0)
            throw new CryptographicException("AQS-CS-13 key-update input is invalid.");
        byte[] updateTranscript;
        using (IncrementalHash hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
        {
            Span<byte> p = stackalloc byte[4];
            hash.AppendData("AQS-CS-13 key update v1"u8);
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
        byte[] label = Encoding.ASCII.GetBytes($"AQS-CS-13 {direction} phase");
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
        byte[] labelBytes = Encoding.ASCII.GetBytes($"AQS-CS-13 {label}");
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

/// <summary>Kind of an opened CS-13 record.</summary>
public enum AqsCs13RecordKind : byte
{
    Application = 0,
    KeyUpdateRequest = 1,
    KeyUpdateResponse = 2,
}

/// <summary>Result of <see cref="AqsCs13Session.Open"/>.</summary>
public sealed class AqsCs13Inbound
{
    internal AqsCs13Inbound(AqsCs13RecordKind kind, byte[] plaintext, byte[]? reply)
    {
        Kind = kind;
        Plaintext = plaintext;
        Reply = reply;
    }

    public AqsCs13RecordKind Kind { get; }

    /// <summary>Application plaintext; empty for key-update records.</summary>
    public byte[] Plaintext { get; }

    /// <summary>For a key-update request opened by the server: the response frame to send back.</summary>
    public byte[]? Reply { get; }
}

/// <summary>
/// AQS-CS-13 ordered session with post-compromise healing.
/// Frame: <c>AQF5 || uint64 seq || uint32 phase || uint8 type || AQSC record (profile marker 13)</c>; the
/// 17-byte frame header is in the record AAD. Phase p uses traffic keys derived from root RK_p; within a
/// phase each direction ratchets one way every 2^16 records counted from the phase's first record.
/// The client starts a key update with <see cref="CreateKeyUpdateRequest"/>; the server answers through
/// <see cref="Open"/>. Each side moves its send direction to the new phase right after the response
/// (server: after sealing it; client: after opening it). It moves its receive direction when the first
/// frame of the new phase arrives. A key-update record that authenticates but cannot be processed
/// closes the session.
/// </summary>
public sealed class AqsCs13Session : IDisposable
{
    public const int RatchetIntervalRecords = 1 << 16;
    public const int MaximumRecordPlaintextLength = AqsCs4Session.MaximumRecordPlaintextLength;
    public const int MaximumApplicationAadLength = AqsCs4Session.MaximumApplicationAadLength;
    internal const string ControlKeyId = "aqs-cs13-key-update";
    private const int FrameHeaderSize = 17;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQF5"u8;

    private readonly object _sync = new();
    private readonly byte[] _transcript;
    private readonly ulong _epoch;
    private readonly bool _isClient;
    private readonly AqsCipher _cipher = new(13);
    private readonly AqsEnvelopeDecryptor _decryptor = new(13);
    private readonly Direction _send;
    private readonly Direction _receive;
    private byte[] _root;
    private uint _rootPhase;
    private byte[]? _pendingReceiveKey;   // next-phase receive key, waiting for the peer's first new-phase frame
    private MLKem? _pendingDecapsulationKey; // client: outstanding update
    private byte[]? _pendingEncapsulationKey;
    private bool _disposed;

    internal AqsCs13Session(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient,
        ReadOnlySpan<byte> root, ReadOnlySpan<byte> transcript, ulong epoch, bool isClient, ulong startSequence = 0)
    {
        if (clientToServer.Length != 32 || serverToClient.Length != 32 || root.Length != 64 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-13 session key, root, or transcript length is invalid.");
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

    /// <summary>True while a client-initiated key update awaits its response.</summary>
    public bool KeyUpdatePending { get { lock (_sync) return _pendingDecapsulationKey is not null; } }

    public byte[] Seal(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (keyId == ControlKeyId) throw new ArgumentException("This key ID is reserved for CS-13 key updates.", nameof(keyId));
            return SealFrame(AqsCs13RecordKind.Application, keyId, plaintext, applicationAad);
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
            if (!_isClient) throw new InvalidOperationException("Only the CS-13 client initiates key updates.");
            if (_pendingDecapsulationKey is not null) throw new InvalidOperationException("A CS-13 key update is already pending.");
            if (_rootPhase == uint.MaxValue) throw new CryptographicException("AQS-CS-13 key phases exhausted; establish a new session.");
            AqsCs11Validation.RequireProviders();
            MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            byte[] encapsulationKey = key.ExportEncapsulationKey();
            try
            {
                byte[] frame = SealFrame(AqsCs13RecordKind.KeyUpdateRequest, ControlKeyId, encapsulationKey, default);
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
    /// request (server side) returns the response frame in <see cref="AqsCs13Inbound.Reply"/>, which the caller must
    /// send next. A key-update response (client side) completes the update. Invalid input throws and releases nothing.
    /// </summary>
    public AqsCs13Inbound Open(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (!TryReadHeader(frame, out AqsCs13RecordKind kind, out uint phase))
                throw new CryptographicException("AQS record authentication or sequence validation failed.");
            bool control = kind != AqsCs13RecordKind.Application;
            byte[] plaintext = OpenFrame(frame, kind, phase, control ? ControlKeyId : expectedKeyId,
                control ? default : applicationAad);
            switch (kind)
            {
                case AqsCs13RecordKind.Application:
                    return new AqsCs13Inbound(kind, plaintext, null);
                case AqsCs13RecordKind.KeyUpdateRequest:
                    try { return new AqsCs13Inbound(kind, [], RespondToKeyUpdate(plaintext)); }
                    catch { Terminate(); throw; }
                    finally { CryptographicOperations.ZeroMemory(plaintext); }
                default:
                    try { CompleteKeyUpdate(plaintext); return new AqsCs13Inbound(kind, [], null); }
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
            if (TryReadHeader(frame, out AqsCs13RecordKind kind, out _) && kind != AqsCs13RecordKind.Application)
                throw new CryptographicException("This CS-13 frame is not an application record; key-update records are processed with Open.");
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
            CryptographicOperations.ZeroMemory(_transcript);
            if (_pendingReceiveKey is not null) CryptographicOperations.ZeroMemory(_pendingReceiveKey);
            if (_pendingEncapsulationKey is not null) CryptographicOperations.ZeroMemory(_pendingEncapsulationKey);
            _pendingDecapsulationKey?.Dispose();
        }
    }

    // ---- key update ----

    private byte[] RespondToKeyUpdate(byte[] encapsulationKey)
    {
        if (_isClient) throw new CryptographicException("AQS-CS-13 client received a key-update request.");
        if (_pendingReceiveKey is not null || _rootPhase == uint.MaxValue)
            throw new CryptographicException("AQS-CS-13 key update is out of order.");
        if (encapsulationKey.Length != MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes)
            throw new CryptographicException("AQS-CS-13 key-update request has an invalid ML-KEM-1024 key.");
        AqsCs11Validation.RequireProviders();
        using MLKem peer = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, encapsulationKey);
        byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
        byte[] sharedSecret = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
        try
        {
            peer.Encapsulate(ciphertext, sharedSecret);
            uint nextPhase = _rootPhase + 1;
            // The response travels under the current send keys; the send direction switches right after it.
            byte[] response = SealFrame(AqsCs13RecordKind.KeyUpdateResponse, ControlKeyId, ciphertext, default);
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
            throw new CryptographicException("AQS-CS-13 unexpected key-update response.");
        if (ciphertext.Length != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes)
            throw new CryptographicException("AQS-CS-13 key-update response has an invalid ciphertext.");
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
        if (phase != _rootPhase + 1) throw new CryptographicException("AQS-CS-13 key phase must advance by one.");
        AqsCs13KeySchedule.KeyUpdate(_root, sharedSecret, _transcript, _epoch, phase, encapsulationKey, ciphertext,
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
    internal byte[] SealFrameForTest(AqsCs13RecordKind kind, ReadOnlySpan<byte> payload)
    {
        lock (_sync) return SealFrame(kind, ControlKeyId, payload, default);
    }

    // ---- framing ----

    private byte[] SealFrame(AqsCs13RecordKind kind, string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad)
    {
        if (plaintext.Length > MaximumRecordPlaintextLength || applicationAad.Length > MaximumApplicationAadLength)
            throw new CryptographicException("AQS record exceeds the CS-13 record/AAD limit.");
        if (_send.Exhausted) throw new CryptographicException("AQS-CS-13 send sequence exhausted; establish a new session.");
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

    private byte[] OpenFrame(ReadOnlySpan<byte> frame, AqsCs13RecordKind kind, uint phase, string keyId, ReadOnlySpan<byte> applicationAad)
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

    private bool TryReadHeader(ReadOnlySpan<byte> frame, out AqsCs13RecordKind kind, out uint phase)
    {
        kind = default;
        phase = 0;
        if (frame.Length <= FrameHeaderSize || frame.Length > MaximumFrameLength || !frame[..4].SequenceEqual(FrameMagic)) return false;
        byte type = frame[16];
        if (type > 2) return false;
        kind = (AqsCs13RecordKind)type;
        phase = BinaryPrimitives.ReadUInt32BigEndian(frame.Slice(12, 4));
        return true;
    }

    private static void WriteHeader(Span<byte> header, ulong sequence, uint phase, AqsCs13RecordKind kind)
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
        internal void Advance(AqsCs13Session owner)
        {
            ulong target = (Sequence - PhaseStart) / RatchetIntervalRecords;
            while (Generation < target)
            {
                byte[] next = AqsCs13KeySchedule.Ratchet(_trafficKey, owner._epoch, Phase, Generation + 1);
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
