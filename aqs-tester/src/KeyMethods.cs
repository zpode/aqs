// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;

namespace AqsConsole;

/// <summary>Local ways of producing the secret for a value. The numbers are written into AQC3 values.</summary>
internal enum KeyMethod : byte
{
    Pbkdf2 = 0, // AQC1
    Argon2id = 1,
    Scrypt = 2,
    KeyFile = 3,
    KeyFileAndPassphrase = 4,
    MlKem = 5,
}

/// <summary>What the user supplied. Only the parts the chosen method needs are filled in.</summary>
internal sealed record KeyMaterial(string Passphrase = "", byte[]? FileKey = null, string RecipientPem = "");

internal static class KeyMethods
{
    public const int MlKemCiphertextSize = 1568;

    // Fixed here and never read from a value, so a crafted value cannot demand huge amounts of memory.
    private const int Argon2MemoryKiB = 64 * 1024, Argon2Passes = 3, Argon2Lanes = 4;
    private const int ScryptN = 1 << 17, ScryptR = 8, ScryptP = 1;

    public static string Name(KeyMethod method) => method switch
    {
        KeyMethod.Pbkdf2 => "Passphrase (PBKDF2)",
        KeyMethod.Argon2id => "Passphrase (Argon2id)",
        KeyMethod.Scrypt => "Passphrase (scrypt)",
        KeyMethod.KeyFile => "Key file (random 256-bit)",
        KeyMethod.KeyFileAndPassphrase => "Key file + passphrase",
        MlKemMethod => "ML-KEM-1024 recipient key",
        _ => throw new ArgumentOutOfRangeException(nameof(method)),
    };

    private const KeyMethod MlKemMethod = KeyMethod.MlKem;

    public static bool UsesPassphrase(KeyMethod method) => method is KeyMethod.Pbkdf2 or KeyMethod.Argon2id
        or KeyMethod.Scrypt or KeyMethod.KeyFileAndPassphrase;

    public static bool UsesKeyFile(KeyMethod method) =>
        method is KeyMethod.KeyFile or KeyMethod.KeyFileAndPassphrase;

    public static string Describe(KeyMethod method) => method switch
    {
        KeyMethod.Pbkdf2 => "Passphrase to key: PBKDF2-HMAC-SHA-512, 600,000 rounds, 128-bit random salt. " +
                            "Slows each guess; cannot fix a weak passphrase.",
        KeyMethod.Argon2id => "Passphrase to key: Argon2id (RFC 9106), 64 MiB, 3 passes, 4 lanes. Memory-hard, " +
                              "so GPU guessing is much costlier. Not FIPS approved.",
        KeyMethod.Scrypt => "Passphrase to key: scrypt (RFC 7914), N=2^17, r=8, p=1 (128 MiB). Memory-hard.",
        KeyMethod.KeyFile => "Key: 256 random bits from a key file, expanded with HKDF-SHA-512. Nothing to guess; " +
                             "anyone holding the file can decrypt.",
        KeyMethod.KeyFileAndPassphrase => "Key: a 256-bit key file AND a passphrase (Argon2id), combined with " +
                                          "HKDF-SHA-512. Both are needed.",
        _ => "Key: a secret encapsulated to the recipient with ML-KEM-1024 (FIPS 203, module lattices), then " +
             "HKDF-SHA-512. Anyone with the public key can create values, so this does not show who sent them.",
    };

    /// <summary>Secret for every method except ML-KEM, which needs its ciphertext as well.</summary>
    public static byte[] Derive(KeyMethod method, KeyMaterial material, byte[] salt)
    {
        switch (method)
        {
            case KeyMethod.Argon2id:
                return Argon2(material.Passphrase, salt);
            case KeyMethod.Scrypt:
                byte[] password = Encoding.UTF8.GetBytes(material.Passphrase);
                try { return SCrypt.Generate(password, salt, ScryptN, ScryptR, ScryptP, 64); }
                finally { CryptographicOperations.ZeroMemory(password); }
            case KeyMethod.KeyFile:
                return Expand(FileKey(material), salt, "aqs-console keyfile");
            case KeyMethod.KeyFileAndPassphrase:
                byte[] stretched = Argon2(material.Passphrase, salt);
                byte[] both = [.. stretched, .. FileKey(material)];
                try { return Expand(both, salt, "aqs-console keyfile+passphrase"); }
                finally
                {
                    CryptographicOperations.ZeroMemory(stretched);
                    CryptographicOperations.ZeroMemory(both);
                }
            default:
                throw new ArgumentOutOfRangeException(nameof(method));
        }
    }

    public static (byte[] Ciphertext, byte[] Secret) Encapsulate(MLKem recipient, byte[] salt)
    {
        byte[] ciphertext = new byte[MlKemCiphertextSize], shared = new byte[32];
        try
        {
            recipient.Encapsulate(ciphertext, shared);
            return (ciphertext, Expand(shared, salt, "aqs-console mlkem"));
        }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }

    public static byte[] Decapsulate(MLKem own, byte[] ciphertext, byte[] salt)
    {
        byte[] shared = new byte[32];
        try
        {
            own.Decapsulate(ciphertext, shared);
            return Expand(shared, salt, "aqs-console mlkem");
        }
        finally { CryptographicOperations.ZeroMemory(shared); }
    }

    private static byte[] FileKey(KeyMaterial material) =>
        material.FileKey is { Length: KeyFiles.KeySize } key ? key : throw new KeyFileException("No key file is loaded.");

    private static byte[] Expand(byte[] input, byte[] salt, string label) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA512, input, 64, salt, Encoding.ASCII.GetBytes(label));

    private static byte[] Argon2(string passphrase, byte[] salt)
    {
        var generator = new Argon2BytesGenerator();
        generator.Init(new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithVersion(Argon2Parameters.Version13)
            .WithSalt(salt)
            .WithMemoryAsKB(Argon2MemoryKiB)
            .WithIterations(Argon2Passes)
            .WithParallelism(Argon2Lanes)
            .Build());
        byte[] password = Encoding.UTF8.GetBytes(passphrase);
        byte[] output = new byte[64];
        try { generator.GenerateBytes(password, output); }
        finally { CryptographicOperations.ZeroMemory(password); }
        return output;
    }
}

/// <summary>A key file problem, with a message meant for the user.</summary>
internal sealed class KeyFileException(string message) : Exception(message);

/// <summary>A key file is a header line and 32 random bytes in Base64. It is not itself encrypted.</summary>
internal static class KeyFiles
{
    public const int KeySize = 32;
    private const string Header = "AQS-KEYFILE-1";

    /// <summary>Never overwrites: replacing a key file would make values encrypted with it unreadable.</summary>
    public static void Create(string path)
    {
        if (File.Exists(path))
            throw new KeyFileException("That file already exists. Choose a new name; key files are never overwritten.");
        byte[] key = RandomNumberGenerator.GetBytes(KeySize);
        try
        {
            using var writer = new StreamWriter(new FileStream(path, FileMode.CreateNew));
            writer.Write($"{Header}\r\n{Convert.ToBase64String(key)}\r\n");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static byte[] Load(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists) throw new KeyFileException("The key file was not found.");
        if (info.Length <= 1024)
        {
            string[] lines = File.ReadAllLines(path);
            byte[] key = new byte[KeySize];
            if (lines.Length >= 2 && lines[0] == Header &&
                Convert.TryFromBase64String(lines[1], key, out int written) && written == KeySize)
                return key;
        }
        throw new KeyFileException("That is not an AQS Console key file.");
    }
}

/// <summary>This PC user's ML-KEM-1024 decryption key, stored encrypted with Windows DPAPI.</summary>
internal static class RecipientKeyStore
{
    public static string FilePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AqsConsole", "mlkem-recipient.key");

    public static bool Exists => File.Exists(FilePath);

    public static MLKem LoadOrCreate()
    {
        if (!Exists) Create();
        byte[] pkcs8 = [];
        try
        {
            pkcs8 = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), null, DataProtectionScope.CurrentUser);
#pragma warning disable SYSLIB5006
            return MLKem.ImportPkcs8PrivateKey(pkcs8);
#pragma warning restore SYSLIB5006
        }
        catch (CryptographicException)
        {
            // Never replace it silently: values already encrypted depend on it.
            throw new KeyFileException($"The decryption key cannot be opened by this Windows user:\n{FilePath}");
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }

#pragma warning disable SYSLIB5006
    public static string PublicKeyPem(MLKem key) =>
        new(PemEncoding.Write("PUBLIC KEY", key.ExportSubjectPublicKeyInfo()));

    public static MLKem ImportPublicKey(string pem)
    {
        try
        {
            if (!pem.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal))
                throw new KeyFileException("Paste the recipient's PUBLIC KEY block in PEM form.");
            MLKem key = MLKem.ImportFromPem(pem);
            if (key.Algorithm == MLKemAlgorithm.MLKem1024) return key;
            key.Dispose();
            throw new KeyFileException("That is not an ML-KEM-1024 key.");
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            throw new KeyFileException("That public key could not be read. It must be an ML-KEM-1024 PEM.");
        }
    }

    private static void Create()
    {
        using MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        byte[] pkcs8 = key.ExportPkcs8PrivateKey();
        try
        {
            byte[] sealedKey = ProtectedData.Protect(pkcs8, null, DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            using var file = new FileStream(FilePath, FileMode.CreateNew);
            file.Write(sealedKey);
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }
#pragma warning restore SYSLIB5006
}
