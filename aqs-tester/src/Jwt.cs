// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace AqsConsole;

/// <summary>A token or claims problem, with a message meant for the user.</summary>
internal sealed class JwtException(string message) : Exception(message);

/// <summary>
/// Signed JWTs (compact JWS) in two forms: HS512 with a passphrase-derived key, and ML-DSA-87 (FIPS 204).
/// The algorithm is chosen by the caller; a token's own "alg" must match it and never selects it.
/// </summary>
internal static class Jwt
{
    private const string Hs512 = "HS512", MlDsa87 = "ML-DSA-87";
    private const int MaxTokenChars = 6_000_000;
    private static readonly TimeSpan ClockSkew = TimeSpan.FromMinutes(1);
    private static readonly JsonSerializerOptions Pretty = new()
    {
        WriteIndented = true,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping, // shown in a text box, never in HTML
    };

    public static string SampleClaims() =>
        "{\r\n  \"iss\": \"aqs-console\",\r\n  \"sub\": \"user@example.com\",\r\n" +
        "  \"aud\": \"my-api\",\r\n  \"role\": \"tester\"\r\n}";

    /// <summary>True for three Base64url parts that start like a JSON header.</summary>
    public static bool LooksSigned(string value)
    {
        string token = value.Trim();
        return token.StartsWith("eyJ", StringComparison.Ordinal) && token.Count(c => c == '.') == 2;
    }

    public static string CreateHs512(string claimsJson, int lifetimeMinutes, string passphrase)
    {
        JsonObject claims = Claims(claimsJson, lifetimeMinutes);
        byte[] key = HmacKey(passphrase, claims);
        try
        {
            string input = SigningInput(new JsonObject { ["alg"] = Hs512, ["typ"] = "JWT" }, claims);
            return $"{input}.{Base64Url.EncodeToString(HMACSHA512.HashData(key, Encoding.ASCII.GetBytes(input)))}";
        }
        finally { CryptographicOperations.ZeroMemory(key); }
    }

    public static string VerifyHs512(string token, string passphrase)
    {
        var (header, claims, input, signature) = Split(token, Hs512);
        byte[] key = HmacKey(passphrase, claims);
        try
        {
            if (!CryptographicOperations.FixedTimeEquals(HMACSHA512.HashData(key, input), signature))
                throw new JwtException("Signature check failed: the passphrase is wrong or the token was changed.");
        }
        finally { CryptographicOperations.ZeroMemory(key); }
        return Report(header, claims, "HS512 with your passphrase");
    }

    public static string CreateMlDsa(string claimsJson, int lifetimeMinutes, MLDsa key)
    {
        var header = new JsonObject { ["alg"] = MlDsa87, ["typ"] = "JWT", ["kid"] = KeyId(key) };
        string input = SigningInput(header, Claims(claimsJson, lifetimeMinutes));
        byte[] signature = key.SignData(Encoding.ASCII.GetBytes(input), Array.Empty<byte>());
        return $"{input}.{Base64Url.EncodeToString(signature)}";
    }

    /// <summary>Verifies against a key the user trusts. Keys named or embedded in the token are ignored.</summary>
    public static string VerifyMlDsa(string token, MLDsa trustedKey)
    {
        var (header, claims, input, signature) = Split(token, MlDsa87);
        if (signature.Length != MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes ||
            !trustedKey.VerifyData(input, signature, Array.Empty<byte>()))
            throw new JwtException("Signature check failed: the token was changed, or another key signed it.");
        return Report(header, claims, $"ML-DSA-87, trusted key {KeyId(trustedKey)}");
    }

#pragma warning disable SYSLIB5006 // .NET marks ML-DSA key export and import as evaluation APIs
    public static string PublicKeyPem(MLDsa key) =>
        new(PemEncoding.Write("PUBLIC KEY", key.ExportSubjectPublicKeyInfo()));

    private static string KeyId(MLDsa key) =>
        Base64Url.EncodeToString(SHA256.HashData(key.ExportSubjectPublicKeyInfo()).AsSpan(0, 16));
#pragma warning restore SYSLIB5006

    public static MLDsa ImportPublicKey(string pem)
    {
        try
        {
            if (!pem.Contains("BEGIN PUBLIC KEY", StringComparison.Ordinal))
                throw new JwtException("Paste a PUBLIC KEY block in PEM form.");
#pragma warning disable SYSLIB5006
            MLDsa key = MLDsa.ImportFromPem(pem);
#pragma warning restore SYSLIB5006
            if (key.Algorithm == MLDsaAlgorithm.MLDsa87) return key;
            key.Dispose();
            throw new JwtException("That is not an ML-DSA-87 key.");
        }
        catch (Exception ex) when (ex is ArgumentException or CryptographicException)
        {
            throw new JwtException("That public key could not be read. It must be an ML-DSA-87 PEM.");
        }
    }

    private static JsonObject Claims(string json, int lifetimeMinutes)
    {
        JsonObject claims = ParseObject(json, "The claims must be a JSON object, such as { \"sub\": \"name\" }.");
        long now = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        if (!claims.ContainsKey("iat")) claims["iat"] = now;
        if (!claims.ContainsKey("exp")) claims["exp"] = now + lifetimeMinutes * 60L;
        if (!claims.ContainsKey("jti")) claims["jti"] = Guid.NewGuid().ToString("N");
        Time(claims, "exp");
        if (claims["jti"] is not JsonValue jti || !jti.TryGetValue(out string? _))
            throw new JwtException("\"jti\" must be text.");
        return claims;
    }

    private static string SigningInput(JsonObject header, JsonObject claims) =>
        $"{Base64Url.EncodeToString(Encoding.UTF8.GetBytes(header.ToJsonString()))}." +
        Base64Url.EncodeToString(Encoding.UTF8.GetBytes(claims.ToJsonString()));

    private static (JsonObject Header, JsonObject Claims, byte[] Input, byte[] Signature) Split(
        string token, string algorithm)
    {
        string[] parts = token.Trim().Split('.');
        if (token.Length > MaxTokenChars || parts.Length != 3)
            throw new JwtException("That is not a signed JWT (three parts separated by dots).");
        const string bad = "The JWT is damaged or is not valid JSON.";
        JsonObject header = ParseObject(Decode(parts[0]), bad);
        string? actual = header["alg"] is JsonValue alg && alg.TryGetValue(out string? name) ? name : null;
        if (actual != algorithm)
            throw new JwtException($"This key source verifies {algorithm} only; the token says \"{actual}\".");
        if (header.ContainsKey("crit")) throw new JwtException("The token uses extensions this app does not support.");
        byte[] signature;
        try { signature = Base64Url.DecodeFromChars(parts[2]); }
        catch (FormatException) { throw new JwtException(bad); }
        return (header, ParseObject(Decode(parts[1]), bad),
            Encoding.ASCII.GetBytes($"{parts[0]}.{parts[1]}"), signature);

        static string Decode(string part)
        {
            try { return Encoding.UTF8.GetString(Base64Url.DecodeFromChars(part)); }
            catch (FormatException) { throw new JwtException(bad); }
        }
    }

    private static JsonObject ParseObject(string json, string message)
    {
        try
        {
            var node = JsonNode.Parse(json, documentOptions: new JsonDocumentOptions { AllowDuplicateProperties = false });
            return node as JsonObject ?? throw new JwtException(message);
        }
        catch (JsonException) { throw new JwtException(message); }
    }

    // The jti salts the key, so each token has its own HMAC key.
    private static byte[] HmacKey(string passphrase, JsonObject claims)
    {
        if (claims["jti"] is not JsonValue value || !value.TryGetValue(out string? jti))
            throw new JwtException("The token has no \"jti\", so it was not made by this key source.");
        return Rfc2898DeriveBytes.Pbkdf2(
            passphrase, Encoding.UTF8.GetBytes($"aqs-console jwt hs512 {jti}"), 600_000, HashAlgorithmName.SHA512, 64);
    }

    private static DateTimeOffset Time(JsonObject claims, string name)
    {
        if (claims[name] is JsonValue value && value.GetValueKind() == JsonValueKind.Number &&
            double.TryParse(value.ToJsonString(), System.Globalization.CultureInfo.InvariantCulture, out double seconds) &&
            seconds is >= 0 and <= 253_402_300_799)
            return DateTimeOffset.FromUnixTimeSeconds((long)seconds);
        throw new JwtException($"\"{name}\" must be a time in Unix seconds.");
    }

    private static string Report(JsonObject header, JsonObject claims, string verifiedBy)
    {
        DateTimeOffset now = DateTimeOffset.UtcNow, expires = Time(claims, "exp");
        if (now > expires + ClockSkew)
            throw new JwtException($"The signature is valid, but the token expired at {expires:u}.");
        if (claims.ContainsKey("nbf") && now + ClockSkew < Time(claims, "nbf"))
            throw new JwtException($"The signature is valid, but the token is not valid until {Time(claims, "nbf"):u}.");

        return $"SIGNATURE VERIFIED ({verifiedBy})\r\nExpires: {expires:u}\r\n" +
               "Issuer and audience are not checked: confirm \"iss\" and \"aud\" yourself.\r\n\r\n" +
               $"Header:\r\n{header.ToJsonString(Pretty)}\r\n\r\nClaims:\r\n{claims.ToJsonString(Pretty)}";
    }
}

/// <summary>This PC user's ML-DSA-87 signing key, stored encrypted with Windows DPAPI.</summary>
internal static class SigningKeyStore
{
    public static string FilePath { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AqsConsole", "jwt-signing.key");

    public static bool Exists => File.Exists(FilePath);

    public static MLDsa LoadOrCreate()
    {
        if (!Exists) Create();
        byte[] pkcs8 = [];
        try
        {
            pkcs8 = ProtectedData.Unprotect(File.ReadAllBytes(FilePath), null, DataProtectionScope.CurrentUser);
#pragma warning disable SYSLIB5006
            return MLDsa.ImportPkcs8PrivateKey(pkcs8);
#pragma warning restore SYSLIB5006
        }
        catch (CryptographicException)
        {
            // Never replace it silently: tokens already issued depend on it.
            throw new JwtException($"The signing key cannot be opened by this Windows user:\n{FilePath}");
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }

    private static void Create()
    {
        using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] pkcs8 = key.ExportPkcs8PrivateKey();
#pragma warning restore SYSLIB5006
        try
        {
            byte[] sealedKey = ProtectedData.Protect(pkcs8, null, DataProtectionScope.CurrentUser);
            Directory.CreateDirectory(Path.GetDirectoryName(FilePath)!);
            using var file = new FileStream(FilePath, FileMode.CreateNew);
            file.Write(sealedKey);
        }
        finally { CryptographicOperations.ZeroMemory(pkcs8); }
    }
}
