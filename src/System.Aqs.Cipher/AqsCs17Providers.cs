// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// AQS-CS-17 external primitive providers: X448 (RFC 7748) and HQC-256.
//
// WHY THIS FILE EXISTS, AND WHAT IT COSTS.
//
// Every AQS profile up to and including CS-16 used only the .NET base class library, so the component depended
// on nothing but the platform and the standards it implements. CS-17 breaks that, deliberately and for exactly
// two reasons, and this file is the whole of the breakage: it is the only place in the library that touches a
// third-party cryptographic implementation, so the cost is visible in one file and can be removed in one file.
//
//   X448  - .NET has no RFC 7748 implementation. Its named-curve "curve25519" is NOT X25519: it demands both
//           Q.X and Q.Y, rejects a u-coordinate-only public key, cannot import a peer key at all, and returns
//           an all-zero Y from key generation. It is unusable in a protocol. Verified on 2026-12-25.
//   HQC   - .NET has no second KEM. ML-KEM-1024 and ML-DSA-87 both rest on module lattices, so a single advance
//           against Module-LWE threatens key agreement and authentication together. HQC-256 rests on decoding
//           random quasi-cyclic codes, an unrelated problem.
//
// THE HONEST COST. BouncyCastle.Cryptography is not a FIPS-validated build; the separate BouncyCastle FIPS
// distribution is. HQC is not yet a published NIST standard: NIST selected it in March 2025, and this is the
// round-4 parameter set, so these bytes will very likely NOT match the eventual FIPS standard and MUST be
// treated as a research profile that will need a breaking revision. Adding a dependency also adds supply-chain
// surface that CS-11..CS-16 do not have. CS-17 therefore buys assumption diversity by spending implementation
// assurance. That trade is real, it is not obviously correct for every deployment, and CS-16 remains available
// and remains BCL-only for anyone who judges it the wrong trade.
//
// No primitive is implemented here. These are thin wrappers that convert to and from byte arrays so that the
// rest of the library never sees a BouncyCastle type.

using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Agreement;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Hqc;
using Org.BouncyCastle.Security;

namespace System.Aqs.Cipher.Algorithms;

/// <summary>X448 ephemeral key agreement (RFC 7748). Raw 56-byte public keys and shared secrets.</summary>
internal static class AqsCs17X448
{
    internal const int PublicKeySize = 56;
    internal const int SharedSecretSize = 56;

    /// <summary>An ephemeral X448 key pair. The private key never leaves this object.</summary>
    internal sealed class KeyPair : IDisposable
    {
        private X448PrivateKeyParameters? _private;

        private KeyPair(X448PrivateKeyParameters privateKey, byte[] publicKey)
        {
            _private = privateKey;
            PublicKey = publicKey;
        }

        internal byte[] PublicKey { get; }

        internal static KeyPair Generate()
        {
            var generator = new X448KeyPairGenerator();
            generator.Init(new X448KeyGenerationParameters(new SecureRandom()));
            var pair = generator.GenerateKeyPair();
            var priv = (X448PrivateKeyParameters)pair.Private;
            byte[] pub = ((X448PublicKeyParameters)pair.Public).GetEncoded();
            if (pub.Length != PublicKeySize)
                throw new CryptographicException("AQS-CS-17 X448 produced a public key of the wrong size.");
            return new KeyPair(priv, pub);
        }

        /// <summary>Agrees with a peer's raw 56-byte public key. Rejects an all-zero result, per RFC 7748 section 6.2.</summary>
        internal byte[] Agree(ReadOnlySpan<byte> peerPublicKey)
        {
            ObjectDisposedException.ThrowIf(_private is null, this);
            if (peerPublicKey.Length != PublicKeySize)
                throw new CryptographicException("AQS-CS-17 peer X448 public key has the wrong length.");
            var peer = new X448PublicKeyParameters(peerPublicKey.ToArray());
            var agreement = new X448Agreement();
            agreement.Init(_private);
            byte[] secret = new byte[agreement.AgreementSize];
            agreement.CalculateAgreement(peer, secret, 0);
            // An all-zero agreement means the peer sent a low-order point: fail closed rather than continue
            // with a shared secret the peer chose.
            if (AllZero(secret))
            {
                CryptographicOperations.ZeroMemory(secret);
                throw new CryptographicException("AQS-CS-17 X448 agreement produced an all-zero secret; the peer key is invalid.");
            }
            return secret;
        }

        private static bool AllZero(ReadOnlySpan<byte> value)
        {
            int accumulator = 0;
            foreach (byte b in value) accumulator |= b;
            return accumulator == 0;
        }

        public void Dispose()
        {
            _private = null;
        }
    }
}

/// <summary>
/// HQC-256 key encapsulation, the second KEM. Sizes are asserted against the implementation at first use so a
/// library upgrade that changes a parameter set fails loudly here rather than silently changing the wire format.
/// </summary>
internal static class AqsCs17Hqc
{
    internal const int PublicKeySize = 7237;
    internal const int CiphertextSize = 14421;
    internal const int SharedSecretSize = 32;

    /// <summary>An ephemeral HQC-256 key pair held by the client for one handshake.</summary>
    internal sealed class KeyPair : IDisposable
    {
        private HqcPrivateKeyParameters? _private;

        private KeyPair(HqcPrivateKeyParameters privateKey, byte[] publicKey)
        {
            _private = privateKey;
            PublicKey = publicKey;
        }

        internal byte[] PublicKey { get; }

        internal static KeyPair Generate()
        {
            var generator = new HqcKeyPairGenerator();
            generator.Init(new HqcKeyGenerationParameters(new SecureRandom(), HqcParameters.hqc256));
            var pair = generator.GenerateKeyPair();
            byte[] pub = ((HqcPublicKeyParameters)pair.Public).GetEncoded();
            if (pub.Length != PublicKeySize)
                throw new CryptographicException("AQS-CS-17 HQC-256 public key size does not match the profile.");
            return new KeyPair((HqcPrivateKeyParameters)pair.Private, pub);
        }

        internal byte[] Decapsulate(ReadOnlySpan<byte> ciphertext)
        {
            ObjectDisposedException.ThrowIf(_private is null, this);
            if (ciphertext.Length != CiphertextSize)
                throw new CryptographicException("AQS-CS-17 HQC-256 ciphertext has the wrong length.");
            byte[] secret = new HqcKemExtractor(_private).ExtractSecret(ciphertext.ToArray());
            if (secret.Length != SharedSecretSize)
                throw new CryptographicException("AQS-CS-17 HQC-256 shared secret size does not match the profile.");
            return secret;
        }

        /// <summary>
        /// The private key in BouncyCastle's round-4 encoding (7,333 bytes for HQC-256). Used only by AQS-CS-22,
        /// whose identities carry a <em>static</em> HQC key that must survive a restart. The public key cannot be
        /// recomputed from these bytes, so a caller persisting the pair stores <see cref="PublicKey"/> as well.
        /// </summary>
        internal byte[] ExportPrivateKey()
        {
            ObjectDisposedException.ThrowIf(_private is null, this);
            return _private.GetEncoded();
        }

        /// <summary>
        /// Rebuilds a static HQC-256 key pair. Because the two halves are stored separately, a mismatched pair is
        /// possible, and it would fail only later and only as a handshake that never authenticates. Import therefore
        /// proves the pair by one encapsulate/decapsulate round trip (about 1 ms, once per load) and refuses a
        /// pair whose halves do not belong together.
        /// </summary>
        internal static KeyPair Import(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> publicKey)
        {
            if (publicKey.Length != PublicKeySize || privateKey.Length is < 1 or > 65535)
                throw new CryptographicException("AQS-CS-22 static HQC-256 key has the wrong length.");
            var pair = new KeyPair(new HqcPrivateKeyParameters(HqcParameters.hqc256, privateKey.ToArray()), publicKey.ToArray());
            var (ciphertext, expected) = Encapsulate(publicKey);
            byte[] actual = [];
            try
            {
                actual = pair.Decapsulate(ciphertext);
                if (!CryptographicOperations.FixedTimeEquals(actual, expected))
                    throw new CryptographicException("AQS-CS-22 static HQC-256 private and public keys do not form a pair.");
                return pair;
            }
            catch
            {
                pair.Dispose();
                throw;
            }
            finally
            {
                CryptographicOperations.ZeroMemory(actual);
                CryptographicOperations.ZeroMemory(expected);
            }
        }

        public void Dispose()
        {
            _private = null;
        }
    }

    /// <summary>Encapsulates against a client's raw HQC-256 public key.</summary>
    internal static (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(ReadOnlySpan<byte> publicKey)
    {
        if (publicKey.Length != PublicKeySize)
            throw new CryptographicException("AQS-CS-17 HQC-256 public key has the wrong length.");
        var parameters = new HqcPublicKeyParameters(HqcParameters.hqc256, publicKey.ToArray());
        var encapsulated = new HqcKemGenerator(new SecureRandom()).GenerateEncapsulated(parameters);
        byte[] ciphertext = encapsulated.GetEncapsulation();
        byte[] secret = encapsulated.GetSecret();
        if (ciphertext.Length != CiphertextSize || secret.Length != SharedSecretSize)
            throw new CryptographicException("AQS-CS-17 HQC-256 encapsulation sizes do not match the profile.");
        return (ciphertext, secret);
    }
}
