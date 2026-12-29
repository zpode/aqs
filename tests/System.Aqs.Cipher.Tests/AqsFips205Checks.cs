// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// Validation for the managed FIPS 205 SLH-DSA-SHA2-256f engine.
//
// The checks that matter here are the CROSS-ENGINE ones. A hash-based signature scheme is trivially
// self-consistent: if signing and verification share a defect, every internal test still passes. That is
// not hypothetical -- the first version of this engine computed idx_tree as
// `value & ((1UL << (h - h/d)) - 1)` with h - h/d = 64, and C# masks a 64-bit shift count to 6 bits, so the
// mask was 0 and idx_tree was pinned to zero. Seventeen internal assertions passed; only verification
// against another implementation exposed it. Do not weaken these to self-checks.

using System;
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace System.Aqs.Cipher.Tests;

internal static class AqsFips205Checks
{
    private static readonly SlhDsaParameters ParameterSet = SlhDsaParameters.slh_dsa_sha2_256f;
    private static readonly byte[] Context = "AQS FIPS 205 SHA2-256f validation v1"u8.ToArray();

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"FIPS 205 check failed: {what}");
    }

    private static ICipherParameters WithContext(ICipherParameters key, byte[] context)
        => context.Length == 0 ? key : new ParametersWithContext(key, context);

    private static bool BcVerify(byte[] publicKey, byte[] message, byte[] signature, byte[] context)
    {
        var verifier = new SlhDsaSigner(ParameterSet, deterministic: false);
        verifier.Init(false, WithContext(SlhDsaPublicKeyParameters.FromEncoding(ParameterSet, publicKey), context));
        verifier.BlockUpdate(message, 0, message.Length);
        return verifier.VerifySignature(signature);
    }

    /// <summary>FIPS 205 Table 2 sizes, and agreement with BouncyCastle in both directions.</summary>
    internal static void CrossEngineAgreement()
    {
        var (pk, sk) = AqsFips205Sha2_256f.GenerateKeyPair();
        Require(pk.Length == 64, "the public key is 64 bytes (FIPS 205 Table 2)");
        Require(sk.Length == 128, "the private key is 128 bytes");

        byte[] message = "the message under test"u8.ToArray();
        byte[] signature = AqsFips205Sha2_256f.Sign(sk, message, Context);
        Require(signature.Length == 49856, "the signature is 49856 bytes (FIPS 205 Table 2)");
        Require(AqsFips205Sha2_256f.Verify(pk, message, signature, Context), "the engine verifies its own signature");

        Require(BcVerify(pk, message, signature, Context),
            "BouncyCastle verifies a signature made by the managed engine");

        var generator = new SlhDsaKeyPairGenerator();
        generator.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), ParameterSet));
        AsymmetricCipherKeyPair bcKeys = generator.GenerateKeyPair();
        byte[] bcPublic = ((SlhDsaPublicKeyParameters)bcKeys.Public).GetEncoded();
        var signer = new SlhDsaSigner(ParameterSet, deterministic: false);
        signer.Init(true, WithContext(bcKeys.Private, Context));
        signer.BlockUpdate(message, 0, message.Length);
        byte[] bcSignature = signer.GenerateSignature();
        Require(AqsFips205Sha2_256f.Verify(bcPublic, message, bcSignature, Context),
            "the managed engine verifies a signature made by BouncyCastle");
    }

    /// <summary>
    /// Byte-exact agreement from identical seeds. This is the strongest available check short of ACVP
    /// vectors: the deterministic variant must reproduce another implementation's signature exactly.
    /// </summary>
    internal static void DeterministicByteExactAgreement()
    {
        byte[] skSeed = new byte[32], skPrf = new byte[32], pkSeed = new byte[32];
        for (int i = 0; i < 32; i++) { skSeed[i] = (byte)i; skPrf[i] = (byte)(0x40 + i); pkSeed[i] = (byte)(0x80 + i); }

        var (pk, sk) = AqsFips205Sha2_256f.GenerateKeyPairFromSeeds(skSeed, skPrf, pkSeed);
        SlhDsaPrivateKeyParameters bcPrivate = SlhDsaPrivateKeyParameters.FromEncoding(ParameterSet, sk);
        byte[] bcPublic = bcPrivate.GetPublicKey().GetEncoded();
        Require(pk.AsSpan().SequenceEqual(bcPublic),
            "key generation reproduces BouncyCastle's public key byte for byte from the same seeds");

        byte[] message = "byte-exact"u8.ToArray();
        byte[] mine = AqsFips205Sha2_256f.SignDeterministic(sk, message, Array.Empty<byte>());
        var signer = new SlhDsaSigner(ParameterSet, deterministic: true);
        signer.Init(true, bcPrivate);
        signer.BlockUpdate(message, 0, message.Length);
        byte[] theirs = signer.GenerateSignature();
        Require(mine.AsSpan().SequenceEqual(theirs),
            "the deterministic signature is byte-identical to BouncyCastle's from the same seeds");

        byte[] again = AqsFips205Sha2_256f.SignDeterministic(sk, message, Array.Empty<byte>());
        Require(again.AsSpan().SequenceEqual(mine), "the deterministic variant reproduces itself");
    }

    /// <summary>Tampering in each of the signature's three regions, and context separation.</summary>
    internal static void RejectsTampering()
    {
        var (pk, sk) = AqsFips205Sha2_256f.GenerateKeyPair();
        byte[] message = "tamper"u8.ToArray();
        byte[] signature = AqsFips205Sha2_256f.Sign(sk, message, Context);

        // R is bytes 0..32, FORS is the next 11200, the hypertree is the remaining 38624.
        foreach ((int index, string region) in new[] { (0, "randomizer R"), (5000, "FORS"), (49855, "hypertree") })
        {
            byte[] bad = (byte[])signature.Clone();
            bad[index] ^= 0x01;
            Require(!AqsFips205Sha2_256f.Verify(pk, message, bad, Context), $"a corrupted {region} is rejected");
        }

        Require(!AqsFips205Sha2_256f.Verify(pk, "other"u8.ToArray(), signature, Context), "a different message is rejected");
        Require(!AqsFips205Sha2_256f.Verify(pk, message, signature, "other context"u8.ToArray()),
            "a signature made under a different FIPS 205 context is rejected");
        Require(!AqsFips205Sha2_256f.Verify(AqsFips205Sha2_256f.GenerateKeyPair().PublicKey, message, signature, Context),
            "a different public key is rejected");
        Require(!AqsFips205Sha2_256f.Verify(pk, message, new byte[49855], Context), "a short signature is rejected");
        Require(!AqsFips205Sha2_256f.Verify(new byte[63], message, signature, Context), "a short public key is rejected");
    }

    /// <summary>Boundary inputs: empty message, empty context, the 255-byte context limit.</summary>
    internal static void BoundaryInputs()
    {
        var (pk, sk) = AqsFips205Sha2_256f.GenerateKeyPair();

        byte[] empty = AqsFips205Sha2_256f.Sign(sk, Array.Empty<byte>(), Array.Empty<byte>());
        Require(AqsFips205Sha2_256f.Verify(pk, Array.Empty<byte>(), empty, Array.Empty<byte>()),
            "an empty message under an empty context round-trips");
        Require(BcVerify(pk, Array.Empty<byte>(), empty, Array.Empty<byte>()),
            "BouncyCastle verifies the empty-message, empty-context signature");

        byte[] ctx255 = new byte[255];
        RandomNumberGenerator.Fill(ctx255);
        byte[] sig255 = AqsFips205Sha2_256f.Sign(sk, "m"u8.ToArray(), ctx255);
        Require(AqsFips205Sha2_256f.Verify(pk, "m"u8.ToArray(), sig255, ctx255), "a 255-byte context is accepted");
        Require(BcVerify(pk, "m"u8.ToArray(), sig255, ctx255), "BouncyCastle verifies the 255-byte-context signature");

        bool threw = false;
        try { AqsFips205Sha2_256f.Sign(sk, "m"u8.ToArray(), new byte[256]); }
        catch (ArgumentException) { threw = true; }
        Require(threw, "a 256-byte context is refused, as FIPS 205 requires");

        byte[] big = new byte[1 << 20];
        RandomNumberGenerator.Fill(big);
        byte[] sigBig = AqsFips205Sha2_256f.Sign(sk, big, Context);
        Require(AqsFips205Sha2_256f.Verify(pk, big, sigBig, Context), "a 1 MiB message round-trips");
        Require(BcVerify(pk, big, sigBig, Context), "BouncyCastle verifies the 1 MiB-message signature");

        bool seedThrew = false;
        try { AqsFips205Sha2_256f.GenerateKeyPairFromSeeds(new byte[31], new byte[32], new byte[32]); }
        catch (ArgumentException) { seedThrew = true; }
        Require(seedThrew, "a short seed is refused");
    }

    /// <summary>Where a platform backend exists, check against it too: a third independent implementation.</summary>
    internal static void PlatformAgreementWhereAvailable()
    {
#pragma warning disable SYSLIB5006
        if (!SlhDsa.IsSupported) return;
        byte[] message = "platform"u8.ToArray();
        var (pk, sk) = AqsFips205Sha2_256f.GenerateKeyPair();
        byte[] mine = AqsFips205Sha2_256f.Sign(sk, message, Context);
        using (SlhDsa verifier = SlhDsa.ImportSlhDsaPublicKey(SlhDsaAlgorithm.SlhDsaSha2_256f, pk))
            Require(verifier.VerifyData(message, mine, Context),
                "the platform backend verifies a signature made by the managed engine");

        using SlhDsa key = SlhDsa.GenerateKey(SlhDsaAlgorithm.SlhDsaSha2_256f);
        Require(AqsFips205Sha2_256f.Verify(key.ExportSlhDsaPublicKey(), message, key.SignData(message, Context), Context),
            "the managed engine verifies a signature made by the platform backend");
#pragma warning restore SYSLIB5006
    }
}
