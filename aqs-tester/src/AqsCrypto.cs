// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Buffers.Binary;
using System.Buffers.Text;
using System.Text.Json;
using System.Aqs.Provider;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;

namespace AqsConsole;

/// <summary>
/// Passphrase-based encryption over the AQS-CS-n record layer. This exercises the record layer only:
/// the profile's handshake (ML-KEM, HQC, X448, ML-DSA) is not run.
///
/// Passphrase token = Base64( "AQC1" || profile (1) || salt (16) || AQS envelope ).
/// Other local methods = Base64( "AQC3" || profile (1) || method (1) || salt (16) || [ML-KEM ciphertext] || envelope ).
/// Cloud KMS token  = Base64( "AQC2" || profile (1) || len (2) || key name || len (2) || wrapped DEK || AQS envelope ).
/// </summary>
internal static class AqsCrypto
{
    /// <summary>Profiles that have an AQS record layer in the library.</summary>
    public static readonly int[] Profiles = [2, 3, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22];
    /// <remarks>Where KMAC256 is missing (Windows 10), CS-17 cannot run, so CS-16 is the default there.</remarks>
    public static int DefaultProfile { get; } = Kmac256.IsSupported ? 17 : 16;

    private const string KeyId = "aqs-console";
    private const ulong Epoch = 1;
    private const int Iterations = 600_000;
    private const int SaltSize = 16;
    private const int PrefixSize = 4 + 1 + SaltSize;
    private static readonly byte[] Magic = "AQC1"u8.ToArray();
    private static readonly UTF8Encoding StrictUtf8 = new(false, true);
    private static readonly byte[] KmsMagic = "AQC2"u8.ToArray();
    private const int DataKeySize = 32;
    private static readonly byte[] MethodMagic = "AQC3"u8.ToArray();
    private const int MethodPrefixSize = 4 + 1 + 1 + SaltSize;

    /// <summary>CS-17 and later derive record keys with KMAC256, which needs Windows 11 24H2 / Server 2025.</summary>
    public static bool IsSupported(int profile) => profile < 17 || Kmac256.IsSupported;

    public static string Encrypt(int profile, string plaintext, string passphrase)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] data = StrictUtf8.GetBytes(plaintext);
        byte[] secret = DeriveSecret(passphrase, salt);
        try
        {
            var cipher = Create<AqsCipher>(profile);
            byte[] envelope = cipher.Encrypt(secret, KeyId, Epoch, Transcript(profile, salt), data);
            return Convert.ToBase64String([.. Magic, (byte)profile, .. salt, .. envelope]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>Encrypts with any method other than PBKDF2 (which keeps its original AQC1 format).</summary>
    public static string EncryptWith(KeyMethod method, int profile, string plaintext, KeyMaterial material)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] kemCiphertext = [];
        byte[] secret;
        if (method == KeyMethod.MlKem)
        {
            using MLKem recipient = material.RecipientPem.Length > 0
                ? RecipientKeyStore.ImportPublicKey(material.RecipientPem)
                : RecipientKeyStore.LoadOrCreate();
            (kemCiphertext, secret) = KeyMethods.Encapsulate(recipient, salt);
        }
        else secret = KeyMethods.Derive(method, material, salt);

        byte[] data = StrictUtf8.GetBytes(plaintext);
        try
        {
            byte[] envelope = Create<AqsCipher>(profile).Encrypt(
                secret, KeyId, Epoch, MethodTranscript(method, profile, salt, kemCiphertext), data);
            return Convert.ToBase64String(
                [.. MethodMagic, (byte)profile, (byte)method, .. salt, .. kemCiphertext, .. envelope]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public static string DecryptWith(int profile, string token, KeyMaterial material)
    {
        byte[] bytes = Parse(token);
        if (!bytes.AsSpan(0, 4).SequenceEqual(MethodMagic))
            throw new FormatException("This value needs a different key source.");
        var method = (KeyMethod)bytes[5];
        byte[] salt = bytes[6..MethodPrefixSize];
        int kemLength = method == KeyMethod.MlKem ? KeyMethods.MlKemCiphertextSize : 0;
        byte[] kemCiphertext = bytes[MethodPrefixSize..(MethodPrefixSize + kemLength)];

        byte[] secret;
        if (method == KeyMethod.MlKem)
        {
            if (!RecipientKeyStore.Exists)
                throw new KeyFileException("This PC has no ML-KEM decryption key, so it cannot open this value.");
            using MLKem own = RecipientKeyStore.LoadOrCreate();
            secret = KeyMethods.Decapsulate(own, kemCiphertext, salt);
        }
        else secret = KeyMethods.Derive(method, material, salt);

        byte[]? data = null;
        try
        {
            data = Create<AqsEnvelopeDecryptor>(profile).Decrypt(secret, KeyId, Epoch,
                MethodTranscript(method, profile, salt, kemCiphertext), bytes.AsSpan(MethodPrefixSize + kemLength));
            return StrictUtf8.GetString(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (data is not null) CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>The local method a value needs, or null when it needs a cloud key service.</summary>
    public static KeyMethod? ReadMethod(string token)
    {
        byte[] bytes = Parse(token);
        ReadOnlySpan<byte> magic = bytes.AsSpan(0, 4);
        return magic.SequenceEqual(Magic) ? KeyMethod.Pbkdf2
            : magic.SequenceEqual(MethodMagic) ? (KeyMethod)bytes[5]
            : null;
    }

    private static byte[] MethodTranscript(KeyMethod method, int profile, byte[] salt, byte[] kemCiphertext) =>
        SHA512.HashData(
            [.. Encoding.ASCII.GetBytes($"aqs-console v3 AQS-CS-{profile} {(byte)method}"), .. salt, .. kemCiphertext]);

    public static string Decrypt(int profile, string token, string passphrase)
    {
        byte[] bytes = Parse(token);
        if (!bytes.AsSpan(0, 4).SequenceEqual(Magic))
            throw new FormatException("This value needs a different key source.");
        byte[] salt = bytes[5..PrefixSize];
        byte[] secret = DeriveSecret(passphrase, salt);
        byte[]? data = null;
        try
        {
            var decryptor = Create<AqsEnvelopeDecryptor>(profile);
            data = decryptor.Decrypt(secret, KeyId, Epoch, Transcript(profile, salt), bytes.AsSpan(PrefixSize));
            return StrictUtf8.GetString(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (data is not null) CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>Encrypts under a fresh data key, which the key service wraps and the token carries.</summary>
    public static async Task<string> EncryptWithKmsAsync(
        int profile, string plaintext, string keyName, IKeyWrapper wrapper, CancellationToken cancellationToken)
    {
        byte[] dataKey = RandomNumberGenerator.GetBytes(DataKeySize);
        byte[] data = StrictUtf8.GetBytes(plaintext);
        try
        {
            var (reference, wrapped) = await wrapper.WrapAsync(keyName, dataKey, cancellationToken);
            byte[] name = StrictUtf8.GetBytes(reference);
            var cipher = Create<AqsCipher>(profile);
            byte[] envelope = cipher.Encrypt(dataKey, KeyId, Epoch, KmsTranscript(profile, reference), data);
            return Convert.ToBase64String(
                [.. KmsMagic, (byte)profile, .. Length(name), .. name, .. Length(wrapped), .. wrapped, .. envelope]);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
            CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>
    /// Decrypts a KMS token. The key name inside a token is untrusted, so it must equal the name the user
    /// configured before the key service is called.
    /// </summary>
    public static async Task<string> DecryptWithKmsAsync(
        int profile, string token, string keyName, IKeyWrapper wrapper, CancellationToken cancellationToken)
    {
        var (tokenKeyName, wrapped, envelope) = ParseKms(Parse(token));
        if (!wrapper.IsValidKeyName(tokenKeyName) || !wrapper.IsSameKey(keyName, tokenKeyName))
            throw new KeyServiceException(
                $"This value was encrypted with a different key:\n{tokenKeyName}\n\n" +
                "Enter that name as the KMS key only if you trust it.");

        byte[] dataKey = await wrapper.UnwrapAsync(tokenKeyName, wrapped, cancellationToken);
        byte[]? data = null;
        try
        {
            var decryptor = Create<AqsEnvelopeDecryptor>(profile);
            data = decryptor.Decrypt(dataKey, KeyId, Epoch, KmsTranscript(profile, tokenKeyName), envelope);
            return StrictUtf8.GetString(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
            if (data is not null) CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>True when the token needs Cloud KMS rather than a passphrase.</summary>
    public static bool IsKmsToken(string token) => Parse(token).AsSpan(0, 4).SequenceEqual(KmsMagic);

    /// <summary>The cloud key named in a KMS token.</summary>
    public static string ReadKeyReference(string token) => ParseKms(Parse(token)).KeyName;

    private static (string KeyName, byte[] WrappedKey, byte[] Envelope) ParseKms(byte[] bytes)
    {
        int offset = 5;
        byte[] Next()
        {
            if (bytes.Length - offset < 2) throw Damaged();
            int length = BinaryPrimitives.ReadUInt16BigEndian(bytes.AsSpan(offset));
            offset += 2;
            if (length == 0 || bytes.Length - offset < length) throw Damaged();
            byte[] field = bytes[offset..(offset + length)];
            offset += length;
            return field;
        }

        byte[] name = Next(), wrapped = Next();
        if (offset >= bytes.Length) throw Damaged();
        try { return (StrictUtf8.GetString(name), wrapped, bytes[offset..]); }
        catch (DecoderFallbackException) { throw Damaged(); }

        static FormatException Damaged() => new("The encrypted value is damaged or cut off.");
    }

    private static byte[] Length(byte[] field)
    {
        byte[] length = new byte[2];
        BinaryPrimitives.WriteUInt16BigEndian(length, checked((ushort)field.Length));
        return length;
    }

    private static byte[] KmsTranscript(int profile, string keyName) =>
        SHA512.HashData(StrictUtf8.GetBytes($"aqs-console v2 AQS-CS-{profile} {keyName}"));

    private const string JweAlgorithm = "AQS-PBKDF2-HS512";
    private const int CommitmentSize = 32;

    /// <summary>
    /// Issues a compact JWE: header..&lt;empty key&gt;.&lt;empty iv&gt;.ciphertext.tag. "alg" and "enc" are private to AQS,
    /// so standard JWT libraries cannot open it. The protected header is authenticated.
    /// </summary>
    public static string IssueJwe(int profile, string signedJwt, string passphrase)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        string header = Base64Url.EncodeToString(Encoding.UTF8.GetBytes(
            $"{{\"alg\":\"{JweAlgorithm}\",\"enc\":\"AQS-CS-{profile}\",\"cty\":\"JWT\",\"p2s\":\"{Base64Url.EncodeToString(salt)}\"}}"));
        byte[] data = StrictUtf8.GetBytes(signedJwt);
        byte[] secret = DeriveSecret(passphrase, salt);
        try
        {
            byte[] envelope = Create<AqsCipher>(profile).Encrypt(
                secret, KeyId, Epoch, JweTranscript(profile, salt), data, Encoding.ASCII.GetBytes(header));
            return $"{header}...{Base64Url.EncodeToString(envelope.AsSpan(0, envelope.Length - CommitmentSize))}." +
                   Base64Url.EncodeToString(envelope.AsSpan(envelope.Length - CommitmentSize));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            CryptographicOperations.ZeroMemory(data);
        }
    }

    public static string OpenJwe(string jwe, string passphrase)
    {
        if (!TryReadJwe(jwe, out int profile, out byte[] salt))
            throw new FormatException("That is not an AQS encrypted JWT (JWE).");
        string[] parts = Trim(jwe).Split('.');
        byte[] envelope;
        try { envelope = [.. Base64Url.DecodeFromChars(parts[3]), .. Base64Url.DecodeFromChars(parts[4])]; }
        catch (FormatException) { throw new FormatException("The encrypted JWT is damaged or cut off."); }

        byte[] secret = DeriveSecret(passphrase, salt);
        byte[]? data = null;
        try
        {
            data = Create<AqsEnvelopeDecryptor>(profile).Decrypt(
                secret, KeyId, Epoch, JweTranscript(profile, salt), envelope, Encoding.ASCII.GetBytes(parts[0]));
            return StrictUtf8.GetString(data);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
            if (data is not null) CryptographicOperations.ZeroMemory(data);
        }
    }

    /// <summary>Recognises an AQS JWE and reports its profile.</summary>
    public static bool TryReadJweProfile(string value, out int profile) => TryReadJwe(value, out profile, out _);

    private static bool TryReadJwe(string value, out int profile, out byte[] salt)
    {
        profile = 0;
        salt = [];
        string token = Trim(value);
        if (!token.StartsWith("eyJ", StringComparison.Ordinal)) return false;
        string[] parts = token.Split('.');
        if (parts.Length != 5 || parts[1].Length != 0 || parts[2].Length != 0) return false;
        try
        {
            using var header = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[0]));
            JsonElement root = header.RootElement;
            if (root.GetProperty("alg").GetString() != JweAlgorithm) return false;
            string enc = root.GetProperty("enc").GetString() ?? "";
            profile = Profiles.FirstOrDefault(n => enc == $"AQS-CS-{n}");
            salt = Base64Url.DecodeFromChars(root.GetProperty("p2s").GetString());
            return profile != 0 && salt.Length == SaltSize;
        }
        catch (Exception ex) when (ex is FormatException or JsonException or KeyNotFoundException or InvalidOperationException)
        {
            return false;
        }
    }

    private static byte[] JweTranscript(int profile, byte[] salt) =>
        SHA512.HashData([.. Encoding.ASCII.GetBytes($"aqs-console jwe v1 AQS-CS-{profile}"), .. salt]);

    /// <summary>Returns the profile a token says it was made with; throws FormatException if it is not a token.</summary>
    public static int ReadProfile(string token) => Parse(token)[4];

    /// <summary>Recognises an AQS Console token and reports the profile it was made with.</summary>
    public static bool TryDetectProfile(string value, out int profile)
    {
        profile = 0;
        // Every token starts with "AQC1" or "AQC2" in Base64; this skips decoding ordinary text on each keystroke.
        if (!Trim(value).StartsWith("QVFDM", StringComparison.Ordinal)) return false;
        try { profile = ReadProfile(value); return true; }
        catch (FormatException) { return false; }
    }

    // Values copied from JSON, chat or config files often arrive wrapped in quotes.
    private static string Trim(string token) => token.Trim().Trim('"', '\'').Trim();

    private static byte[] Parse(string token)
    {
        byte[] bytes;
        try { bytes = Convert.FromBase64String(Trim(token)); }
        catch (FormatException) { throw new FormatException("The input is not valid Base64. Paste the whole encrypted value."); }
        if (bytes.Length <= PrefixSize || !(bytes.AsSpan(0, 4).SequenceEqual(Magic) || bytes.AsSpan(0, 4).SequenceEqual(KmsMagic) ||
              IsCompleteMethodToken(bytes)) || !Profiles.Contains(bytes[4]))
            throw new FormatException("The input is not an AQS Console encrypted value.");
        return bytes;
    }

    private static bool IsCompleteMethodToken(byte[] bytes)
    {
        if (!bytes.AsSpan(0, 4).SequenceEqual(MethodMagic) || bytes.Length <= MethodPrefixSize) return false;
        var method = (KeyMethod)bytes[5];
        return method is > KeyMethod.Pbkdf2 and <= KeyMethod.MlKem &&
               (method != KeyMethod.MlKem || bytes.Length > MethodPrefixSize + KeyMethods.MlKemCiphertextSize);
    }

    private static byte[] DeriveSecret(string passphrase, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(passphrase, salt, Iterations, HashAlgorithmName.SHA512, 64);

    private static byte[] Transcript(int profile, byte[] salt) =>
        SHA512.HashData([.. Encoding.ASCII.GetBytes($"aqs-console v1 AQS-CS-{profile}"), .. salt]);

    // The library's public constructors only give CS-2; the per-profile constructor is internal.
    private static T Create<T>(int profile) where T : class
    {
        ConstructorInfo constructor = typeof(T).GetConstructor(
            BindingFlags.Instance | BindingFlags.NonPublic, [typeof(byte)])
            ?? throw new InvalidOperationException(
                $"{typeof(T).Name} no longer has a per-profile constructor; the AQS library has changed.");
        return (T)constructor.Invoke([checked((byte)profile)]);
    }
}
