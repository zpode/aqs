// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;

namespace AqsConsole.Tests;

internal static class JwtChecks
{
    private static string Part(string json) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(json));

    public static void Run()
    {
        const string pass = Fixtures.Passphrase;
        using MLDsa key = SigningKeyStore.LoadOrCreate();
        using MLDsa stranger = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        string claims = Jwt.SampleClaims();
        string mlDsa = Jwt.CreateMlDsa(claims, 60, key), hs = Jwt.CreateHs512(claims, 60, pass);
        string[] parts = mlDsa.Split('.');

        using (MLDsa publicKey = Jwt.ImportPublicKey(Jwt.PublicKeyPem(key)))
            Check.That(Jwt.VerifyMlDsa(mlDsa, publicKey).Contains("SIGNATURE VERIFIED"), "ML-DSA verify");
        Check.That(Jwt.VerifyHs512(hs, pass).Contains("SIGNATURE VERIFIED"), "HS512 verify");

        Check.Throws<JwtException>(() => Jwt.VerifyMlDsa(mlDsa, stranger), "untrusted key");
        Check.Throws<JwtException>(() => Jwt.VerifyHs512(hs, pass + "x"), "wrong passphrase");
        Check.Throws<JwtException>(() => Jwt.VerifyHs512(mlDsa, pass), "algorithm confusion: HS512");
        Check.Throws<JwtException>(() => Jwt.VerifyMlDsa(hs, key), "algorithm confusion: ML-DSA");
        Check.Throws<JwtException>(() => Jwt.VerifyMlDsa(
            $"{parts[0]}.{Part("{\"sub\":\"admin\",\"exp\":9999999999}")}.{parts[2]}", key), "changed claims");
        Check.Throws<JwtException>(
            () => Jwt.VerifyMlDsa($"{Part("{\"alg\":\"none\"}")}.{parts[1]}.", key), "alg none");
        Check.Throws<JwtException>(() => Jwt.VerifyMlDsa(
            $"{Part("{\"alg\":\"ML-DSA-87\",\"alg\":\"none\"}")}.{parts[1]}.{parts[2]}", key), "duplicate alg");
        Check.Throws<JwtException>(
            () => Jwt.VerifyMlDsa(Jwt.CreateMlDsa("{\"exp\":1000}", 60, key), key), "expired");
        Check.Throws<JwtException>(
            () => Jwt.VerifyMlDsa(Jwt.CreateMlDsa("{\"nbf\":9999999999}", 60, key), key), "not yet valid");
        Check.Throws<JwtException>(() => Jwt.CreateMlDsa("[1]", 60, key), "claims must be an object");

        foreach (int n in AqsCrypto.Profiles)
        {
            string jwe = AqsCrypto.IssueJwe(n, mlDsa, pass);
            Check.That(AqsCrypto.OpenJwe(jwe, pass) == mlDsa, $"JWE round trip {n}");
            string[] changed = jwe.Split('.');
            changed[0] = Part(Encoding.UTF8.GetString(Base64Url.DecodeFromChars(changed[0]))
                .Replace("\"cty\":\"JWT\"", "\"cty\":\"jwt\""));
            Check.Throws<CryptographicException>(
                () => AqsCrypto.OpenJwe(string.Join('.', changed), pass), $"JWE header is authenticated {n}");
        }
    }
}
