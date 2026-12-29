// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Aqs.Provider;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Algorithms;

// AQS-CS-12: protocol-assurance revision of CS-11 (spec: docs/AQS-CS-12-Specification.md).
// No new primitive. Changes relative to CS-11:
//   1. Both parties' ML-DSA-87 authentication SPKIs are length-prefixed into the transcript.
//   2. The client proves its private key matches the SPKI bound into the transcript.
//   3. The server rechecks challenge freshness immediately before atomic consumption.
//   4. Each traffic direction runs a one-way key ratchet every 2^16 records, scheduled by the
//      authenticated sequence number, and erases the previous generation (forward secrecy within a
//      session; per-key usage bounded far inside random-nonce AES-256-GCM-SIV limits).
//   5. Record keys are derived once per generation rather than once per record.

/// <summary>Canonical CS-12 offer: <c>AQH12 || 0x01 || 0x0C || len(p256) || len(ct) || p256 || ct</c>.</summary>
public sealed class AqsCs12Offer
{
    private static ReadOnlySpan<byte> Magic => "AQH12"u8;
    private readonly byte[] _p256Spki;
    private readonly byte[] _kemCiphertext;

    internal AqsCs12Offer(byte[] p256Spki, byte[] kemCiphertext)
    {
        _p256Spki = p256Spki;
        _kemCiphertext = kemCiphertext;
    }

    public byte[] Export()
    {
        byte[] bytes = GC.AllocateUninitializedArray<byte>(checked(11 + _p256Spki.Length + _kemCiphertext.Length));
        Magic.CopyTo(bytes);
        bytes[5] = 1;
        bytes[6] = 12;
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(7), checked((ushort)_p256Spki.Length));
        BinaryPrimitives.WriteUInt16BigEndian(bytes.AsSpan(9), checked((ushort)_kemCiphertext.Length));
        _p256Spki.CopyTo(bytes, 11);
        _kemCiphertext.CopyTo(bytes, 11 + _p256Spki.Length);
        return bytes;
    }

    internal static AqsCs12Offer Import(ReadOnlySpan<byte> bytes)
    {
        if (bytes.Length < 11 || !bytes[..5].SequenceEqual(Magic) || bytes[5] != 1 || bytes[6] != 12)
            throw new CryptographicException("AQS-CS-12 offer has an invalid header or suite; downgrade is rejected.");
        int p256Length = BinaryPrimitives.ReadUInt16BigEndian(bytes[7..9]);
        int kemLength = BinaryPrimitives.ReadUInt16BigEndian(bytes[9..11]);
        if (p256Length is < 32 or > 512 || kemLength != MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes ||
            bytes.Length != 11 + p256Length + kemLength)
            throw new CryptographicException("AQS-CS-12 offer lengths do not match ML-KEM-1024.");
        return new AqsCs12Offer(bytes.Slice(11, p256Length).ToArray(), bytes.Slice(11 + p256Length, kemLength).ToArray());
    }

    internal ReadOnlySpan<byte> P256Spki => _p256Spki;
    internal ReadOnlySpan<byte> KemCiphertext => _kemCiphertext;
}

public sealed class AqsCs12ClientHandshake : IDisposable
{
    private readonly byte[] _serverMldsa87Spki;
    private readonly byte[] _clientMldsa87Spki;
    private readonly byte[] _context;
    private readonly byte[] _transcript;
    private readonly AqsCs11KeySet _keys;
    private readonly ulong _epoch;
    private bool _serverAuthenticated;
    private bool _disposed;

    private AqsCs12ClientHandshake(byte[] serverMldsa87Spki, byte[] clientMldsa87Spki, byte[] context,
        byte[] transcript, AqsCs11KeySet keys, ulong epoch, byte[] offer)
    {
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
    [Obsolete("AQS-CS-12 is legacy for new sessions. Read paths and servers are unaffected; start new sessions with AqsSessionBootstrap.StartClient (AQS-CS-17) or AqsCs16ClientHandshake.Start (AQS-CS-16, BCL-only). Suppress AQSLEGACY only where a legacy peer must be reached.", false, DiagnosticId = "AQSLEGACY")]
    public static AqsCs12ClientHandshake Start(ReadOnlySpan<byte> trustedServerMldsa87Spki,
        ReadOnlySpan<byte> clientMldsa87Spki, ReadOnlySpan<byte> serverMlKem1024Spki,
        ReadOnlySpan<byte> serverP256Spki, AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        AqsCs11Validation.ValidateMldsa87Spki(trustedServerMldsa87Spki);
        AqsCs11Validation.ValidateMldsa87Spki(clientMldsa87Spki);
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-12 server public-key encoding length is invalid.");
#pragma warning disable SYSLIB5006
        using MLKem kem = MLKem.ImportSubjectPublicKeyInfo(serverMlKem1024Spki);
#pragma warning restore SYSLIB5006
        if (kem.Algorithm != MLKemAlgorithm.MLKem1024)
            throw new CryptographicException("AQS-CS-12 requires ML-KEM-1024; downgrade is rejected.");
        using ECDiffieHellman serverP256 = ECDiffieHellman.Create();
        serverP256.ImportSubjectPublicKeyInfo(serverP256Spki, out int read);
        if (read != serverP256Spki.Length || !AqsCs3KeySchedule.IsP256(serverP256))
            throw new CryptographicException("AQS-CS-12 requires a canonical P-256 server key.");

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
            byte[] offer = new AqsCs12Offer(clientP256Spki, kemCiphertext).Export();
            transcript = AqsCs12KeySchedule.Transcript(contextBytes, trustedServerMldsa87Spki, clientMldsa87Spki,
                serverMlKem1024Spki, serverP256Spki, offer);
            keys = AqsCs12KeySchedule.Derive(kemSecret, classicalSecret, transcript, context.Epoch);
            var result = new AqsCs12ClientHandshake(trustedServerMldsa87Spki.ToArray(), clientMldsa87Spki.ToArray(),
                contextBytes, transcript, keys, context.Epoch, offer);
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

    public AqsCs12ClientProof VerifyServerAndCreateClientProof(ReadOnlySpan<byte> serverSignature,
        MLDsa clientMldsa87PrivateKey)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(clientMldsa87PrivateKey);
        if (_serverAuthenticated) throw new InvalidOperationException("AQS-CS-12 server was already authenticated.");
        if (clientMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-12 requires ML-DSA-87 client authentication.");
#pragma warning disable SYSLIB5006
        byte[] signerSpki = clientMldsa87PrivateKey.ExportSubjectPublicKeyInfo();
        using MLDsa serverKey = MLDsa.ImportSubjectPublicKeyInfo(_serverMldsa87Spki);
#pragma warning restore SYSLIB5006
        byte[] serverMessage = AqsCs12KeySchedule.SignatureMessage("server", _transcript);
        byte[] clientMessage = AqsCs12KeySchedule.SignatureMessage("client", _transcript);
        try
        {
            if (signerSpki.Length != _clientMldsa87Spki.Length ||
                !CryptographicOperations.FixedTimeEquals(signerSpki, _clientMldsa87Spki))
                throw new CryptographicException("AQS-CS-12 client private key does not match the transcript-bound SPKI.");
            if (serverKey.Algorithm != MLDsaAlgorithm.MLDsa87 || !serverKey.VerifyData(serverMessage, serverSignature, []))
                throw new CryptographicException("AQS-CS-12 server authentication failed.");
            _serverAuthenticated = true;
            byte[] clientSignature = clientMldsa87PrivateKey.SignData(clientMessage, []);
            byte[] confirmation = AqsCs12KeySchedule.Confirmation(_keys.ClientConfirm, "client", _transcript);
            return new AqsCs12ClientProof(_context.ToArray(), clientSignature, confirmation);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signerSpki);
            CryptographicOperations.ZeroMemory(serverMessage);
            CryptographicOperations.ZeroMemory(clientMessage);
        }
    }

    public AqsCs12Session Complete(ReadOnlySpan<byte> serverConfirmation)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (!_serverAuthenticated) throw new CryptographicException("Authenticate the CS-12 server first.");
        byte[] expected = AqsCs12KeySchedule.Confirmation(_keys.ServerConfirm, "server", _transcript);
        try
        {
            if (serverConfirmation.Length != expected.Length || !CryptographicOperations.FixedTimeEquals(expected, serverConfirmation))
                throw new CryptographicException("AQS-CS-12 server key confirmation failed.");
            var session = new AqsCs12Session(_keys.C2S, _keys.S2C, _transcript, _epoch, isClient: true);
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
        _keys.Clear();
    }
}

public sealed class AqsCs12ClientProof(byte[] protocolContext, byte[] signature, byte[] confirmation) : IDisposable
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

public sealed class AqsCs12ServerAcceptance(AqsCs12Session session, byte[] serverConfirmation) : IDisposable
{
    public AqsCs12Session Session { get; } = session;
    public byte[] ServerConfirmation { get; } = serverConfirmation;
    public void Dispose() => Session.Dispose();
}

public static class AqsCs12ServerHandshake
{
    public static byte[] CreateServerSignature(MLDsa serverMldsa87PrivateKey, ReadOnlySpan<byte> trustedClientMldsa87Spki,
        ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offer, AqsCs7HandshakeContext context)
    {
        ArgumentNullException.ThrowIfNull(serverMldsa87PrivateKey);
        ArgumentNullException.ThrowIfNull(context);
        AqsCs11Validation.RequireProviders();
        if (serverMldsa87PrivateKey.Algorithm != MLDsaAlgorithm.MLDsa87)
            throw new CryptographicException("AQS-CS-12 requires ML-DSA-87 server authentication.");
        AqsCs11Validation.ValidateMldsa87Spki(trustedClientMldsa87Spki);
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-12 server public-key encoding length is invalid.");
        _ = AqsCs12Offer.Import(offer);
#pragma warning disable SYSLIB5006
        byte[] serverMldsaSpki = serverMldsa87PrivateKey.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] contextBytes = context.ToProtocolContext();
        byte[] transcript = AqsCs12KeySchedule.Transcript(contextBytes, serverMldsaSpki, trustedClientMldsa87Spki,
            serverMlKem1024Spki, serverP256Spki, offer);
        byte[] message = AqsCs12KeySchedule.SignatureMessage("server", transcript);
        try { return serverMldsa87PrivateKey.SignData(message, []); }
        finally
        {
            CryptographicOperations.ZeroMemory(serverMldsaSpki);
            CryptographicOperations.ZeroMemory(contextBytes);
            CryptographicOperations.ZeroMemory(transcript);
            CryptographicOperations.ZeroMemory(message);
        }
    }

    public static AqsCs12ServerAcceptance Accept(MLKem serverMlKem1024Key, ECDiffieHellman serverP256Key,
        ReadOnlySpan<byte> serverMldsa87Spki, ReadOnlySpan<byte> serverMlKem1024Spki, ReadOnlySpan<byte> serverP256Spki,
        ReadOnlySpan<byte> offerBytes, AqsCs7HandshakeContext expectedContext,
        ReadOnlySpan<byte> trustedClientMldsa87Spki, AqsCs12ClientProof proof, IAqsCs7ReplayStore replayStore)
    {
        ArgumentNullException.ThrowIfNull(serverMlKem1024Key);
        ArgumentNullException.ThrowIfNull(serverP256Key);
        ArgumentNullException.ThrowIfNull(expectedContext);
        ArgumentNullException.ThrowIfNull(proof);
        ArgumentNullException.ThrowIfNull(replayStore);
        AqsCs11Validation.RequireProviders();
        if (serverMlKem1024Key.Algorithm != MLKemAlgorithm.MLKem1024 || !AqsCs3KeySchedule.IsP256(serverP256Key))
            throw new CryptographicException("AQS-CS-12 requires ML-KEM-1024 and P-256 keys; downgrade is rejected.");
        if (serverMlKem1024Spki.Length is < 64 or > 8192 || serverP256Spki.Length is < 32 or > 512)
            throw new CryptographicException("AQS-CS-12 server public-key encoding length is invalid.");
        if (!expectedContext.IsAcceptableAt(DateTimeOffset.UtcNow))
            throw new CryptographicException("AQS-CS-12 challenge is invalid or expired.");
        AqsCs11Validation.ValidateMldsa87Spki(serverMldsa87Spki);
        AqsCs11Validation.ValidateMldsa87Spki(trustedClientMldsa87Spki);
        AqsCs12Offer offer = AqsCs12Offer.Import(offerBytes);
        using ECDiffieHellman clientP256 = ECDiffieHellman.Create();
        clientP256.ImportSubjectPublicKeyInfo(offer.P256Spki, out int read);
        if (read != offer.P256Spki.Length || !AqsCs3KeySchedule.IsP256(clientP256))
            throw new CryptographicException("AQS-CS-12 offer contains an invalid P-256 key.");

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
                throw new CryptographicException("AQS-CS-12 public keys or issued context do not match.");
            transcript = AqsCs12KeySchedule.Transcript(proof.ProtocolContext, serverMldsa87Spki, trustedClientMldsa87Spki,
                serverMlKem1024Spki, serverP256Spki, offerBytes);
            byte[] clientMessage = AqsCs12KeySchedule.SignatureMessage("client", transcript);
#pragma warning disable SYSLIB5006
            using MLDsa clientAuth = MLDsa.ImportSubjectPublicKeyInfo(trustedClientMldsa87Spki);
#pragma warning restore SYSLIB5006
            try
            {
                if (clientAuth.Algorithm != MLDsaAlgorithm.MLDsa87 ||
                    !clientAuth.VerifyData(clientMessage.AsSpan(), proof.Signature.AsSpan(), ReadOnlySpan<byte>.Empty))
                    throw new CryptographicException("AQS-CS-12 client authentication failed.");
            }
            finally { CryptographicOperations.ZeroMemory(clientMessage); }

            serverMlKem1024Key.Decapsulate(offer.KemCiphertext, kemSecret);
            classicalSecret = serverP256Key.DeriveRawSecretAgreement(clientP256.PublicKey);
            keys = AqsCs12KeySchedule.Derive(kemSecret, classicalSecret, transcript, expectedContext.Epoch);
            byte[] expectedClient = AqsCs12KeySchedule.Confirmation(keys.ClientConfirm, "client", transcript);
            try
            {
                if (proof.Confirmation.Length != expectedClient.Length || !CryptographicOperations.FixedTimeEquals(expectedClient, proof.Confirmation))
                    throw new CryptographicException("AQS-CS-12 client key confirmation failed.");
            }
            finally { CryptographicOperations.ZeroMemory(expectedClient); }

            // Recheck freshness after the expensive verification, immediately before the atomic claim,
            // so a challenge that expired during processing cannot ride on the earlier check.
            if (!expectedContext.IsAcceptableAt(DateTimeOffset.UtcNow) || !replayStore.TryConsume(expectedContext))
                throw new CryptographicException("AQS-CS-12 challenge is unknown, expired, or already consumed.");
            byte[] serverConfirmation = AqsCs12KeySchedule.Confirmation(keys.ServerConfirm, "server", transcript);
            var session = new AqsCs12Session(keys.C2S, keys.S2C, transcript, expectedContext.Epoch, isClient: false);
            return new AqsCs12ServerAcceptance(session, serverConfirmation);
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

internal static class AqsCs12KeySchedule
{
    private static ReadOnlySpan<byte> Domain => "AQS-CS-12 transcript ML-KEM-1024 P-256 ML-DSA-87 v1"u8;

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
        ReadOnlySpan<byte> transcript, ulong epoch)
    {
        if (kem.Length != MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes || classical.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-12 secret or transcript length is invalid.");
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
        byte[] prefix = Encoding.ASCII.GetBytes($"AQS-CS-12 {role} authentication ML-DSA-87 v1");
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(prefix.Length + transcript.Length));
        prefix.CopyTo(result, 0);
        transcript.CopyTo(result.AsSpan(prefix.Length));
        CryptographicOperations.ZeroMemory(prefix);
        return result;
    }

    /// <summary>TK_{g+1} = first32(HMAC-SHA-512(TK_g, "AQS-CS-12 traffic ratchet" || epoch || g+1)).</summary>
    internal static byte[] Ratchet(ReadOnlySpan<byte> trafficKey, ulong epoch, ulong nextGeneration)
    {
        ReadOnlySpan<byte> label = "AQS-CS-12 traffic ratchet"u8;
        Span<byte> info = stackalloc byte[label.Length + 16];
        label.CopyTo(info);
        BinaryPrimitives.WriteUInt64BigEndian(info[label.Length..], epoch);
        BinaryPrimitives.WriteUInt64BigEndian(info[(label.Length + 8)..], nextGeneration);
        byte[] full = HMACSHA512.HashData(trafficKey, info);
        byte[] next = full[..32];
        CryptographicOperations.ZeroMemory(full);
        CryptographicOperations.ZeroMemory(info);
        return next;
    }

    private static byte[] Expand(ReadOnlySpan<byte> prk, string label, ulong epoch)
    {
        byte[] labelBytes = Encoding.ASCII.GetBytes($"AQS-CS-12 {label}");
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

/// <summary>
/// AQS-CS-12 ordered session. Frame format equals CS-11 (AQF4 || seq || AQSC record) with profile
/// marker 12. Each direction holds traffic key TK_g for generation g = seq / 2^16; crossing a
/// boundary ratchets one way and erases TK_g and its record keys. Sequence numbers never wrap.
/// </summary>
public sealed class AqsCs12Session : IDisposable
{
    public const int RatchetIntervalRecords = 1 << 16;
    public const int MaximumRecordPlaintextLength = AqsCs4Session.MaximumRecordPlaintextLength;
    public const int MaximumApplicationAadLength = AqsCs4Session.MaximumApplicationAadLength;
    private const int FrameHeaderSize = 12;
    private const int MaximumFrameLength = FrameHeaderSize + 93 + 128 + MaximumRecordPlaintextLength + 16 + 32;
    private static ReadOnlySpan<byte> FrameMagic => "AQF4"u8;

    private readonly object _sync = new();
    private readonly byte[] _transcript;
    private readonly ulong _epoch;
    private readonly AqsCipher _cipher = new(12);
    private readonly AqsEnvelopeDecryptor _decryptor = new(12);
    private readonly Direction _send;
    private readonly Direction _receive;
    private bool _disposed;

    internal AqsCs12Session(ReadOnlySpan<byte> clientToServer, ReadOnlySpan<byte> serverToClient,
        ReadOnlySpan<byte> transcript, ulong epoch, bool isClient, ulong startSequence = 0)
    {
        if (clientToServer.Length != 32 || serverToClient.Length != 32 || transcript.Length != 64)
            throw new CryptographicException("AQS-CS-12 session key or transcript length is invalid.");
        _transcript = transcript.ToArray();
        _epoch = epoch;
        _send = new Direction(isClient ? clientToServer : serverToClient, startSequence);
        _receive = new Direction(isClient ? serverToClient : clientToServer, startSequence);
        _send.Advance(this);
        _receive.Advance(this);
    }

    /// <summary>Current ratchet generations (send, receive); exposed for tests and audit.</summary>
    internal (ulong Send, ulong Receive) Generations
    {
        get { lock (_sync) return (_send.Generation, _receive.Generation); }
    }

    public byte[] Seal(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
    {
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (plaintext.Length > MaximumRecordPlaintextLength || applicationAad.Length > MaximumApplicationAadLength)
                throw new CryptographicException("AQS record exceeds the CS-12 record/AAD limit.");
            if (_send.Exhausted) throw new CryptographicException("AQS-CS-12 send sequence exhausted; establish a new session.");
            _send.Advance(this);
            Span<byte> frameHeader = stackalloc byte[FrameHeaderSize];
            FrameMagic.CopyTo(frameHeader);
            BinaryPrimitives.WriteUInt64BigEndian(frameHeader[4..], _send.Sequence);
            byte[] boundAad = BuildBoundAad(frameHeader, applicationAad);
            try
            {
                byte[] inner = _cipher.SealWithKeys(_send.AeadKey, _send.CommitmentKey, keyId, _epoch, _transcript, plaintext, boundAad);
                byte[] frame = GC.AllocateUninitializedArray<byte>(checked(FrameHeaderSize + inner.Length));
                frameHeader.CopyTo(frame);
                inner.CopyTo(frame, FrameHeaderSize);
                CryptographicOperations.ZeroMemory(inner);
                _send.Step();
                return frame;
            }
            finally { CryptographicOperations.ZeroMemory(boundAad); }
        }
    }

    public byte[] Encrypt(string keyId, ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> applicationAad = default)
        => Seal(keyId, plaintext, applicationAad);

    public bool TryOpen(string expectedKeyId, ReadOnlySpan<byte> frame, Span<byte> destination,
        out int bytesWritten, ReadOnlySpan<byte> applicationAad = default)
    {
        bytesWritten = 0;
        lock (_sync)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            if (applicationAad.Length > MaximumApplicationAadLength || frame.Length > MaximumFrameLength ||
                _receive.Exhausted || frame.Length <= FrameHeaderSize || !frame[..4].SequenceEqual(FrameMagic) ||
                BinaryPrimitives.ReadUInt64BigEndian(frame.Slice(4, sizeof(ulong))) != _receive.Sequence)
            {
                CryptographicOperations.ZeroMemory(destination);
                return false;
            }
            _receive.Advance(this);
            byte[] boundAad = BuildBoundAad(frame[..FrameHeaderSize], applicationAad);
            try
            {
                if (!_decryptor.TryOpenWithKeys(_receive.AeadKey, _receive.CommitmentKey, expectedKeyId, _epoch,
                        _transcript, frame[FrameHeaderSize..], destination, out bytesWritten, boundAad))
                    return false;
                _receive.Step();
                return true;
            }
            finally { CryptographicOperations.ZeroMemory(boundAad); }
        }
    }

    public byte[] Decrypt(string expectedKeyId, ReadOnlySpan<byte> frame, ReadOnlySpan<byte> applicationAad = default)
    {
        if (applicationAad.Length > MaximumApplicationAadLength || frame.Length > MaximumFrameLength)
            throw new CryptographicException("AQS record exceeds the CS-12 record/AAD limit.");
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
            _send.Clear();
            _receive.Clear();
            CryptographicOperations.ZeroMemory(_transcript);
        }
    }

    private static byte[] BuildBoundAad(ReadOnlySpan<byte> frameHeader, ReadOnlySpan<byte> applicationAad)
    {
        byte[] result = GC.AllocateUninitializedArray<byte>(checked(FrameHeaderSize + sizeof(uint) + applicationAad.Length));
        frameHeader.CopyTo(result);
        BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(FrameHeaderSize), checked((uint)applicationAad.Length));
        applicationAad.CopyTo(result.AsSpan(FrameHeaderSize + sizeof(uint)));
        return result;
    }

    /// <summary>One traffic direction: sequence, generation, current traffic key, and its cached record keys.</summary>
    private sealed class Direction
    {
        private byte[] _trafficKey;
        private bool _keysValid;

        internal Direction(ReadOnlySpan<byte> initialTrafficKey, ulong startSequence)
        {
            _trafficKey = initialTrafficKey.ToArray();
            Sequence = startSequence;
            AeadKey = [];
            CommitmentKey = [];
        }

        internal ulong Sequence { get; private set; }
        internal ulong Generation { get; private set; }
        internal bool Exhausted { get; private set; }
        internal byte[] AeadKey { get; private set; }
        internal byte[] CommitmentKey { get; private set; }

        /// <summary>Ratchets forward to the generation of the current sequence and derives its record keys once.</summary>
        internal void Advance(AqsCs12Session owner)
        {
            ulong target = Sequence / RatchetIntervalRecords;
            while (Generation < target)
            {
                byte[] next = AqsCs12KeySchedule.Ratchet(_trafficKey, owner._epoch, Generation + 1);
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
