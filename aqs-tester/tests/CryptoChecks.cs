// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Security.Cryptography;

namespace AqsConsole.Tests;

internal static class CryptoChecks
{
    private const string Text = "static value ✓ üñî\r\nsecond line";

    public static async Task RunAsync()
    {
        Passphrase();
        LocalMethods();
        await CloudAsync();
    }

    private static string Flip(string token, Index at)
    {
        byte[] bytes = Convert.FromBase64String(token);
        bytes[at] ^= 1;
        return Convert.ToBase64String(bytes);
    }

    private static void Passphrase()
    {
        const string pass = Fixtures.Passphrase;
        foreach (int n in AqsCrypto.Profiles)
        {
            string token = AqsCrypto.Encrypt(n, Text, pass);
            Check.That(AqsCrypto.Decrypt(n, token, pass) == Text, $"pbkdf2 round trip {n}");
            Check.That(AqsCrypto.Encrypt(n, Text, pass) != token, $"fresh salt {n}");
            Check.Throws<CryptographicException>(() => AqsCrypto.Decrypt(n, token, pass + "x"), $"wrong passphrase {n}");
            Check.Throws<CryptographicException>(() => AqsCrypto.Decrypt(n, Flip(token, ^1), pass), $"tamper {n}");
            byte[] swapped = Convert.FromBase64String(token);
            swapped[4] = (byte)(n == 17 ? 18 : 17);
            Check.Throws<CryptographicException>(
                () => AqsCrypto.Decrypt(swapped[4], Convert.ToBase64String(swapped), pass), $"profile swap {n}");
        }
        Check.Throws<FormatException>(() => AqsCrypto.ReadProfile("hello!"), "not Base64");
        Check.Throws<FormatException>(() => AqsCrypto.ReadProfile("aGVsbG8="), "not a value");
    }

    private static void LocalMethods()
    {
        var good = new KeyMaterial(Fixtures.Passphrase, KeyFiles.Load(Fixtures.KeyFile));
        byte[] otherKey = KeyFiles.Load(Fixtures.OtherKeyFile);
        Check.Throws<KeyFileException>(() => KeyFiles.Create(Fixtures.KeyFile), "key files are never overwritten");

        foreach (KeyMethod method in Enum.GetValues<KeyMethod>().Skip(1))
        {
            // The slow derivations run on two profiles; the profile does not change them.
            bool slow = method is KeyMethod.Argon2id or KeyMethod.Scrypt or KeyMethod.KeyFileAndPassphrase;
            foreach (int n in slow ? [12, 17] : AqsCrypto.Profiles)
            {
                string token = AqsCrypto.EncryptWith(method, n, Text, good), tag = $"{method} {n}";
                Check.That(AqsCrypto.DecryptWith(n, token, good) == Text, $"round trip {tag}");
                Check.That(AqsCrypto.ReadMethod(token) == method, $"method detected {tag}");
                Check.Throws<CryptographicException>(
                    () => AqsCrypto.DecryptWith(n, Flip(token, ^1), good), $"tamper {tag}");
                Check.Throws<CryptographicException>(
                    () => AqsCrypto.DecryptWith(n, Flip(token, 8), good), $"header tamper {tag}");
                if (KeyMethods.UsesPassphrase(method))
                    Check.Throws<CryptographicException>(
                        () => AqsCrypto.DecryptWith(n, token, good with { Passphrase = "wrong passphrase" }),
                        $"wrong passphrase {tag}");
                if (KeyMethods.UsesKeyFile(method))
                    Check.Throws<CryptographicException>(
                        () => AqsCrypto.DecryptWith(n, token, good with { FileKey = otherKey }), $"wrong file {tag}");
            }
        }

        using MLKem stranger = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        string toStranger = AqsCrypto.EncryptWith(KeyMethod.MlKem, 17, "x",
            new KeyMaterial(RecipientPem: RecipientKeyStore.PublicKeyPem(stranger)));
        using (RecipientKeyStore.LoadOrCreate()) { }
        Check.Throws<CryptographicException>(
            () => AqsCrypto.DecryptWith(17, toStranger, new KeyMaterial()), "another recipient");
    }

    private static async Task CloudAsync()
    {
        FakeKeyService[] services = Fixtures.FakeServices();
        string[] otherKeys =
        [
            Fixtures.GoogleKey.Replace("/p/", "/x/"), Fixtures.HsmKey.Replace("example", "other"),
            Fixtures.VaultKey.Replace("example", "other"), Fixtures.AwsKey.Replace("000000000000", "111111111111"),
        ];
        for (int i = 0; i < services.Length; i++)
        {
            FakeKeyService service = services[i];
            string key = Fixtures.KeyFor(i);
            foreach (int n in AqsCrypto.Profiles)
            {
                string token = await AqsCrypto.EncryptWithKmsAsync(n, Text, key, service, default);
                string tag = $"{service.DisplayName} {n}";
                Check.That(await AqsCrypto.DecryptWithKmsAsync(n, token, key, service, default) == Text,
                    $"round trip {tag}");
                int calls = service.Calls;
                await Check.ThrowsAsync<KeyServiceException>(
                    () => AqsCrypto.DecryptWithKmsAsync(n, token, otherKeys[i], service, default), $"other key {tag}");
                Check.That(service.Calls == calls, $"other key is never called {tag}");
                await Check.ThrowsAsync<CryptographicException>(
                    () => AqsCrypto.DecryptWithKmsAsync(n, Flip(token, ^1), key, service, default), $"tamper {tag}");
            }
        }

        IKeyWrapper hsm = services[1];
        Check.That(!hsm.IsValidKeyName("https://evil.example/keys/k") &&
                   !hsm.IsValidKeyName("https://v.managedhsm.azure.net.evil.example/keys/k") &&
                   !hsm.IsValidKeyName(Fixtures.VaultKey), "only Azure HSM hosts are accepted");
        Check.That(!services[3].IsValidKeyName("arn:aws:kms:us-east-1:000000000000:alias/x"), "AWS aliases refused");
    }
}
