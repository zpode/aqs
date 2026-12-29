// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// AQS-CS-20 SLH-DSA support (FIPS 205).
//
// The normative engine is System.Security.Cryptography.SlhDsa. Everything in this file exists so the handshake
// can call it through one narrow surface, for two reasons:
//
//  1. SlhDsa has an API on every .NET 10 host but a backend on very few. On Windows it needs CNG support that
//     has not shipped; on Linux it needs OpenSSL 3.5 or later. Where there is no backend, SlhDsa.IsSupported is
//     false and GenerateKey throws PlatformNotSupportedException. A profile that calls it directly therefore
//     cannot be exercised at all on such a host, which means shipping an untested handshake.
//  2. The seam lets the validation suite drive the full CS-20 handshake with an engine that does work on this
//     host, so the protocol logic -- transcript binding, dual-signature verification, wire parsing, downgrade
//     refusal -- is covered by real tests rather than by inspection.
//
// The seam is deliberately NOT a mutable global. An engine is passed in explicitly at each call site, so no
// code path can have its signature verification swapped out by distant configuration.
//
// FIPS 205 parameter set: SLH-DSA-SHAKE-256f. Chosen because it is security category 5, matching ML-DSA-87;
// because SHAKE keeps CS-17's property that no SHA-2 appears above the record AEAD; and because the "f" set
// signs in roughly 88 ms against roughly 900 ms for "s", and a handshake performs two signatures. The price is
// a 49 856-byte signature against 29 792 for "s" (FIPS 205 Table 2).

using System.Security.Cryptography;

namespace System.Aqs.Cipher.Algorithms;

/// <summary>
/// An SLH-DSA private key able to sign. Obtain the normative implementation from
/// <see cref="AqsCs20SlhDsaBcl.GenerateKey"/> or <see cref="AqsCs20SlhDsaBcl.ImportPkcs8"/>.
/// </summary>
public abstract class AqsCs20SlhDsaKey : IDisposable
{
    /// <summary>The raw 64-byte SLH-DSA-SHAKE-256f public key (FIPS 205 Table 2).</summary>
    public abstract byte[] PublicKey { get; }

    /// <summary>Signs with the FIPS 205 context string <paramref name="context"/> (at most 255 bytes).</summary>
    public abstract byte[] SignData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context);

    public abstract void Dispose();
}

/// <summary>Verifies SLH-DSA signatures against a raw public key.</summary>
public abstract class AqsCs20SlhDsaVerifier
{
    public abstract bool VerifyData(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context);
}

/// <summary>
/// The normative CS-20 engine: <see cref="SlhDsa"/> from the base class library, at SLH-DSA-SHAKE-256f.
/// <see cref="IsSupported"/> is false wherever the platform has no SLH-DSA backend; CS-20 then fails closed
/// rather than falling back to anything weaker.
/// </summary>
public static class AqsCs20SlhDsaBcl
{
    /// <summary>The FIPS 205 public key size for SLH-DSA-SHAKE-256f.</summary>
    public const int PublicKeySize = 64;

    /// <summary>The FIPS 205 signature size for SLH-DSA-SHAKE-256f.</summary>
    public const int SignatureSize = 49856;

    /// <summary>Whether this host has an SLH-DSA backend. False on Windows without CNG support and on Linux before OpenSSL 3.5.</summary>
    public static bool IsSupported
    {
        get
        {
#pragma warning disable SYSLIB5006
            return SlhDsa.IsSupported;
#pragma warning restore SYSLIB5006
        }
    }

    /// <summary>The verifier backed by <see cref="SlhDsa"/>.</summary>
    public static AqsCs20SlhDsaVerifier Verifier { get; } = new BclVerifier();

    /// <summary>Generates a fresh SLH-DSA-SHAKE-256f key pair.</summary>
    public static AqsCs20SlhDsaKey GenerateKey()
    {
        RequireSupport();
#pragma warning disable SYSLIB5006
        return new BclKey(SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaShake256f));
#pragma warning restore SYSLIB5006
    }

    /// <summary>Imports an SLH-DSA-SHAKE-256f private key from PKCS#8.</summary>
    public static AqsCs20SlhDsaKey ImportPkcs8(ReadOnlySpan<byte> pkcs8)
    {
        RequireSupport();
#pragma warning disable SYSLIB5006
        SlhDsa key = SlhDsa.ImportPkcs8PrivateKey(pkcs8);
        if (key.Algorithm != SlhDsaAlgorithm.SlhDsaShake256f)
        {
            key.Dispose();
            throw new CryptographicException("AQS-CS-20 requires SLH-DSA-SHAKE-256f; another parameter set is rejected.");
        }
#pragma warning restore SYSLIB5006
        return new BclKey(key);
    }

    private static void RequireSupport()
    {
        if (!IsSupported)
            throw new PlatformNotSupportedException(
                "AQS-CS-20 requires SLH-DSA (FIPS 205), which this platform does not provide. " +
                "System.Security.Cryptography.SlhDsa needs Windows CNG support or OpenSSL 3.5 or later. " +
                "No weaker substitute is used.");
    }

    private sealed class BclKey : AqsCs20SlhDsaKey
    {
#pragma warning disable SYSLIB5006
        private readonly SlhDsa _key;
        private byte[]? _publicKey;

        internal BclKey(SlhDsa key) => _key = key;

        public override byte[] PublicKey => _publicKey ??= _key.ExportSlhDsaPublicKey();

        public override byte[] SignData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context)
        {
            byte[] signature = _key.SignData(data.ToArray(), context.ToArray());
            if (signature.Length != SignatureSize)
                throw new CryptographicException("AQS-CS-20 SLH-DSA signature has an unexpected length.");
            return signature;
        }

        public override void Dispose() => _key.Dispose();
#pragma warning restore SYSLIB5006
    }

    private sealed class BclVerifier : AqsCs20SlhDsaVerifier
    {
        public override bool VerifyData(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
        {
            if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
            if (!IsSupported) RequireSupport();
#pragma warning disable SYSLIB5006
            using SlhDsa key = SlhDsa.ImportSlhDsaPublicKey(SlhDsaAlgorithm.SlhDsaShake256f, publicKey);
            return key.VerifyData(data, signature, context);
#pragma warning restore SYSLIB5006
        }
    }
}
