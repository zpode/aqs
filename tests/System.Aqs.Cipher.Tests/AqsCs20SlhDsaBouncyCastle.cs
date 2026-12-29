// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// A BouncyCastle-backed SLH-DSA engine, for the validation suite only.
//
// AQS-CS-20's normative engine is System.Security.Cryptography.SlhDsa (see AqsCs20SlhDsa.cs). On this host that
// type has an API but no backend: SlhDsa.IsSupported is false, because Windows CNG has not shipped SLH-DSA and
// Linux needs OpenSSL 3.5 or later. Calling it would throw PlatformNotSupportedException, so without an
// alternative engine the CS-20 handshake could not be executed here at all, and the profile would ship with no
// test evidence behind its protocol logic.
//
// This adapter exists so the suite can drive a real CS-20 handshake: transcript binding over paired identities,
// independent verification of both signatures, wire parsing, chain advance, downgrade refusal. It is in the
// TEST project on purpose. The shipped library has no code path that reaches it, and CS-20 in production uses
// SlhDsa or fails closed.
//
// BouncyCastle 2.7.0 implements FIPS 205 in Org.BouncyCastle.Crypto.Signers.SlhDsaSigner. Section 29 of the
// technical guide records the cross-check between this engine's sizes and FIPS 205 Table 2.

using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Security;

namespace System.Aqs.Cipher.Tests;

internal static class AqsCs20SlhDsaBouncyCastle
{
    private static readonly SlhDsaParameters ParameterSet = SlhDsaParameters.slh_dsa_shake_256f;

    internal static AqsCs20SlhDsaVerifier Verifier { get; } = new BcVerifier();

    internal static AqsCs20SlhDsaKey GenerateKey()
    {
        var generator = new SlhDsaKeyPairGenerator();
        generator.Init(new SlhDsaKeyGenerationParameters(new SecureRandom(), ParameterSet));
        return new BcKey(generator.GenerateKeyPair());
    }

    private sealed class BcKey : AqsCs20SlhDsaKey
    {
        private readonly SlhDsaPrivateKeyParameters _private;
        private readonly byte[] _publicKey;

        internal BcKey(AsymmetricCipherKeyPair pair)
        {
            _private = (SlhDsaPrivateKeyParameters)pair.Private;
            _publicKey = ((SlhDsaPublicKeyParameters)pair.Public).GetEncoded();
            if (_publicKey.Length != AqsCs20SlhDsaBcl.PublicKeySize)
                throw new CryptographicException("SLH-DSA-SHAKE-256f public key is not 64 bytes.");
        }

        public override byte[] PublicKey => (byte[])_publicKey.Clone();

        public override byte[] SignData(ReadOnlySpan<byte> data, ReadOnlySpan<byte> context)
        {
            var signer = new SlhDsaSigner(ParameterSet, deterministic: false);
            signer.Init(true, WithContext(_private, context));
            signer.BlockUpdate(data);
            byte[] signature = signer.GenerateSignature();
            if (signature.Length != AqsCs20SlhDsaBcl.SignatureSize)
                throw new CryptographicException("SLH-DSA-SHAKE-256f signature is not 49856 bytes.");
            return signature;
        }

        // BouncyCastle key parameters hold managed arrays with no explicit wipe; nothing to release here.
        public override void Dispose() { }
    }

    private sealed class BcVerifier : AqsCs20SlhDsaVerifier
    {
        public override bool VerifyData(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> data,
            ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
        {
            if (publicKey.Length != AqsCs20SlhDsaBcl.PublicKeySize ||
                signature.Length != AqsCs20SlhDsaBcl.SignatureSize) return false;
            var verifier = new SlhDsaSigner(ParameterSet, deterministic: false);
            verifier.Init(false, WithContext(SlhDsaPublicKeyParameters.FromEncoding(ParameterSet, publicKey.ToArray()), context));
            verifier.BlockUpdate(data);
            return verifier.VerifySignature(signature.ToArray());
        }
    }

    /// <summary>
    /// Passes the FIPS 205 context string to BouncyCastle rather than framing it by hand.
    ///
    /// An earlier version of this adapter built <c>0x00 ‖ len(ctx) ‖ ctx ‖ M</c> itself and signed that as a
    /// plain message. That was wrong: SlhDsaSigner already performs the FIPS 205 framing internally, so the
    /// hand-built prefix was applied twice and the resulting signatures, while self-consistent, did not match
    /// the standard. The cross-check in AqsCs20Checks caught it against a real OpenSSL 3.5 backend. Keeping
    /// that check is the reason the mistake did not reach the recorded evidence.
    /// </summary>
    private static ICipherParameters WithContext(ICipherParameters key, ReadOnlySpan<byte> context)
    {
        if (context.Length > 255) throw new CryptographicException("FIPS 205 context is limited to 255 bytes.");
        return context.IsEmpty ? key : new ParametersWithContext(key, context);
    }
}
