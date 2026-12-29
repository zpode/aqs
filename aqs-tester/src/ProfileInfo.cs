// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Text;

namespace AqsConsole;

/// <summary>
/// Plain-language facts about each profile, taken from the AQS specifications and technical guide,
/// kept apart into what this app runs and what only a full AQS session runs.
/// </summary>
internal static class ProfileInfo
{
    public sealed record UseCase(string Name, int Profile, string Why);

    public static readonly UseCase[] UseCases =
    [
        new("Encrypting text or config values", 17,
            "The library's default. KMAC256 record keys and commitment tag."),
        new("Must open on Windows 10 or older Server", 16,
            "Newest profile that needs no KMAC256. Uses HMAC-SHA-2."),
        new("Planning a live session: general", 17,
            "Fastest profile with two post-quantum key-exchange foundations (lattices and codes)."),
        new("Planning a live session: built-in .NET only", 18,
            "Handshake needs no third-party crypto. Only one post-quantum key exchange (ML-KEM). " +
            "This app still ships the library's BouncyCastle dependency."),
        new("Planning a live session: diverse authentication", 22,
            "Impersonation needs lattices AND codes broken, at about 1.6x the CS-17 handshake time."),
        new("Planning a live session: most signature diversity", 21,
            "Composite ML-DSA plus SLH-DSA. The most expensive: about 15x to 55x the CS-17 handshake time."),
    ];

    private static (string KeyExchange, string Authentication, string Adds) Handshake(int profile) => profile switch
    {
        2 => ("none (the caller supplies the secret)", "none", "Record format only."),
        3 => ("ML-KEM-768 + P-256", "none", "First hybrid handshake."),
        11 => ("ML-KEM-1024 + P-256", "ML-DSA-87", "Challenge and replay protection."),
        12 => ("ML-KEM-1024 + P-256", "ML-DSA-87", "Identity binding and a key ratchet."),
        13 => ("ML-KEM-1024 + P-256", "ML-DSA-87", "ML-KEM key updates during a session."),
        14 => ("ML-KEM-1024 + P-256, optional PSK", "ML-DSA-87", "Forward secrecy."),
        15 => ("ML-KEM-1024 + P-256, optional PSK", "ML-DSA-87", "Continuity chain between sessions."),
        16 => ("ML-KEM-1024 + P-256, optional PSK", "ML-DSA-87", "Dual-PRF key derivation and usage limits."),
        17 => ("ML-KEM-1024 + HQC-256 + X448", "ML-DSA-87", "Second post-quantum key exchange (codes)."),
        18 => ("ML-KEM-1024 + P-256", "ML-DSA-87", "CS-16 with SHA3/KMAC256; .NET libraries only."),
        19 => ("ML-KEM-1024 + P-256", "ML-DSA-87 + ECDSA-P384",
               "Classical signature fallback; not post-quantum diversity."),
        20 => ("ML-KEM-1024 + HQC-256 + X448", "ML-DSA-87 + SLH-DSA-SHAKE-256f", "Hash-based second signature."),
        21 => ("ML-KEM-1024 + HQC-256 + X448", "ML-DSA-87 + ECDSA-P384 + SLH-DSA-SHA2-256f", "Three signature schemes."),
        22 => ("ML-KEM-1024 + HQC-256 + X448", "ML-DSA-87 + static ML-KEM-1024 and HQC-256",
               "Authentication by key encapsulation; resumption."),
        _ => throw new ArgumentOutOfRangeException(nameof(profile)),
    };

    private static (string Derivation, string Commitment) Records(int profile) => profile switch
    {
        >= 17 => ("KMAC256 (Keccak sponge, SHA-3 family)", "KMAC256, 256-bit tag"),
        >= 13 => ("HMAC-SHA-512 (SHA-2 family)", "HMAC-SHA-256, 256-bit tag"),
        _ => ("HMAC-SHA-512 (SHA-2 family)", "HMAC-SHA-512 cut to 256 bits"),
    };

    /// <summary>
    /// A convention, not a standard: 128 bits leaves about 64 against Grover's search, the level of AES-128.
    /// </summary>
    public const int QuantumSafeBits = 128;

    /// <summary>Upper bound only: it assumes every character was chosen at random.</summary>
    public static int MaxPassphraseBits(string passphrase)
    {
        if (passphrase.Length == 0) return 0;
        int pool = 0;
        if (passphrase.Any(char.IsAsciiLetterLower)) pool += 26;
        if (passphrase.Any(char.IsAsciiLetterUpper)) pool += 26;
        if (passphrase.Any(char.IsAsciiDigit)) pool += 10;
        if (passphrase.Any(c => char.IsAscii(c) && !char.IsAsciiLetterOrDigit(c))) pool += 33;
        if (passphrase.Any(c => !char.IsAscii(c))) pool += 100;
        // Repeated characters add little, so cap the counted length by the number of distinct ones.
        int length = Math.Min(passphrase.Length, passphrase.Distinct().Count() * 2);
        return (int)(length * Math.Log2(pool));
    }

    public static string Describe(int profile, string? passphrase, IKeyWrapper? provider,
        KeyMethod method = KeyMethod.Pbkdf2)
    {
        var (derivation, commitment) = Records(profile);
        var (keyExchange, authentication, adds) = Handshake(profile);
        var text = new StringBuilder();

        text.AppendLine($"AQS-CS-{profile}").AppendLine();

        if (passphrase is not null && provider is not null)
            text.AppendLine("STRENGTH OF YOUR ENCRYPTED VALUE")
                .AppendLine("A random 256-bit data key per value (about 128 bits against a quantum search). " +
                            "Protection also rests on how that key is wrapped, and on who may use your cloud key.")
                .AppendLine();
        else if (passphrase is not null && method is KeyMethod.KeyFile or KeyMethod.MlKem)
            text.AppendLine("STRENGTH OF YOUR ENCRYPTED VALUE")
                .AppendLine(method == KeyMethod.KeyFile
                    ? "A random 256-bit key (about 128 bits against a quantum search). Protect the key file."
                    : "ML-KEM-1024, NIST security category 5. Protect the private key on the recipient's PC.")
                .AppendLine();
        else if (passphrase is not null)
        {
            text.AppendLine("STRENGTH OF YOUR ENCRYPTED VALUE");
            int bits = MaxPassphraseBits(passphrase);
            if (bits == 0) text.AppendLine("Type a passphrase to see an estimate.");
            else
            {
                string rating = bits < 60 ? "WEAK" : bits < 90 ? "FAIR" : bits < QuantumSafeBits ? "GOOD" : "STRONG";
                text.AppendLine($"Passphrase: {rating}, at most {Math.Min(bits, 256)} bits " +
                                $"(about {Math.Min(bits, 256) / 2} against a quantum search).");
                text.AppendLine("Words, names and patterns are much weaker than this figure.");
                if (method != KeyMethod.KeyFileAndPassphrase)
                    text.AppendLine(bits >= QuantumSafeBits
                        ? $"Quantum-safe mark ({QuantumSafeBits} bits): met, if the characters are random."
                        : $"Quantum-safe mark ({QuantumSafeBits} bits): NOT MET.");
                if (method == KeyMethod.KeyFileAndPassphrase)
                    text.AppendLine("It matters only if someone also has your key file.");
            }
            text.AppendLine("The cipher is 256-bit (about 128 quantum), so the passphrase is " +
                            "normally the weakest part.").AppendLine();
        }

        text.AppendLine("USED BY THIS APP")
            .AppendLine(provider is not null
                ? $"{provider.ProtectionNote} The data key travels to the service over its TLS connection, not " +
                  "AQS. Unless that connection uses post-quantum key exchange, traffic recorded today could later " +
                  "expose the key."
                : KeyMethods.Describe(method))
            .AppendLine($"Key derivation: {derivation}.")
            .AppendLine("Encryption: AES-256-GCM-SIV (RFC 8452). AES works on bytes in GF(2^8); the 128-bit " +
                        "authentication tag uses POLYVAL over GF(2^128). Random 96-bit nonce.")
            .AppendLine($"Key commitment: {commitment}, so a value is tied to one key.")
            .AppendLine();

        text.AppendLine("FULL AQS SESSION ONLY (not run here)")
            .AppendLine($"Key exchange: {keyExchange}.")
            .AppendLine($"Authentication: {authentication}.")
            .AppendLine($"Note: {adds}");

        string math = keyExchange + authentication;
        if (math.Contains("ML-")) text.AppendLine("ML-KEM, ML-DSA: module lattice problems.");
        if (math.Contains("HQC")) text.AppendLine("HQC: decoding random quasi-cyclic codes.");
        if (math.Contains("SLH")) text.AppendLine("SLH-DSA: security of hash functions.");
        if (math.Contains("P-256") || math.Contains("X448") || math.Contains("P384"))
            text.AppendLine("P-256, X448, P-384: elliptic-curve logarithms (a large quantum computer breaks these).");

        text.AppendLine()
            .AppendLine("Profile numbers are version labels, not security rankings. For values encrypted here, " +
                        "profiles in the same key-derivation family are equally strong.")
            .Append("Research cipher: no independent security review.");
        return text.ToString();
    }
}
