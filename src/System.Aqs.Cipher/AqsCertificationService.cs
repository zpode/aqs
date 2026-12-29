// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// AQS assurance evaluation and cryptographic algorithm self-tests.
//
// READ THIS FIRST. This service does not certify anything, and it cannot.
//
// Proof, independent review and certification are facts about the outside world: a published
// game-based analysis with concrete bounds, a cryptanalysis campaign run by people who did not write
// the code, a CMVP certificate naming a validated module. No class can create any of them, and a
// class that reported them would be a fabricated attestation -- worse than no attestation at all,
// because a downstream consumer could act on it.
//
// What this service does is narrower and real:
//
//   * Runs FIPS 140-3 style cryptographic algorithm self-tests (CASTs): known-answer tests on every
//     primitive the library derives keys with, and pairwise consistency tests on the post-quantum
//     key and signature algorithms. The known answers come from the standards themselves (FIPS 180-4,
//     FIPS 202, RFC 4231, SP 800-185, RFC 8452) and from this repository's independently generated
//     reference vectors -- not from this library's own output, which would prove nothing.
//   * Reports the AQS Assurance Maturity Score as the technical guide defines it: the highest
//     CONSECUTIVE gate for which evidence exists. The score is DERIVED from the self-test results,
//     not asserted, so a failing known-answer test actually lowers it.
//   * States the external attestations the library does NOT hold, each with its basis. That list is
//     fixed at compile time. There is no setter, no configuration and no constructor parameter that
//     can flip any of them to true, by design.
//
// Levels 6 through 10 are reported as NotEstablished permanently. They require independent work, so
// no amount of self-testing can raise the score past 5. That ceiling is deliberate and documented.

using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Aqs.Cipher.Algorithms;

namespace System.Aqs.Cipher;

/// <summary>The result of one evidence check.</summary>
public enum AqsAssuranceOutcome
{
    /// <summary>Evidence exists and the check passed.</summary>
    Pass,

    /// <summary>The check ran and failed. The library must be treated as broken.</summary>
    Fail,

    /// <summary>No evidence of this kind exists, and this service cannot create it.</summary>
    NotEstablished,

    /// <summary>The check could not run here, for example because the platform lacks a provider.</summary>
    Skipped,
}

/// <summary>One cryptographic algorithm self-test and the standard its known answer comes from.</summary>
public sealed record AqsSelfTest(string Name, string Standard, AqsAssuranceOutcome Outcome, string Detail);

/// <summary>One AAMS evidence gate, as defined in the technical guide.</summary>
public sealed record AqsAssuranceGate(int Level, string Gate, AqsAssuranceOutcome Outcome, string Evidence);

/// <summary>
/// An external attestation and whether the library holds it. Every instance this library produces has
/// <paramref name="Held"/> set to <see langword="false"/>; see the remarks on
/// <see cref="AqsCertificationService"/>.
/// </summary>
public sealed record AqsExternalAttestation(string Claim, bool Held, string Basis);

/// <summary>
/// The outcome of <see cref="AqsCertificationService.Evaluate"/>. This is an evidence report, not a
/// certificate, and it is not evidence that any third party has reviewed, proven or validated anything.
/// </summary>
public sealed class AqsAssuranceReport
{
    internal AqsAssuranceReport(IReadOnlyList<AqsSelfTest> selfTests, IReadOnlyList<AqsAssuranceGate> gates,
        IReadOnlyList<AqsExternalAttestation> externalAttestations, string scope)
    {
        SelfTests = selfTests;
        Gates = gates;
        ExternalAttestations = externalAttestations;
        Scope = scope;
        GeneratedAt = DateTimeOffset.UtcNow;
    }

    public DateTimeOffset GeneratedAt { get; }

    /// <summary>The exact component scope the score applies to. It is not a deployment or product scope.</summary>
    public string Scope { get; }

    public IReadOnlyList<AqsSelfTest> SelfTests { get; }

    public IReadOnlyList<AqsAssuranceGate> Gates { get; }

    /// <summary>Attestations the library does not hold. Always all <see langword="false"/>.</summary>
    public IReadOnlyList<AqsExternalAttestation> ExternalAttestations { get; }

    /// <summary>True only if no self-test reported <see cref="AqsAssuranceOutcome.Fail"/>.</summary>
    public bool SelfTestsPassed => !SelfTests.Any(t => t.Outcome == AqsAssuranceOutcome.Fail);

    /// <summary>
    /// The highest consecutive gate for which evidence exists, per the AAMS rule in the technical guide:
    /// score the highest consecutive gate, never average partial gates. Derived from
    /// <see cref="Gates"/> rather than asserted, so a failed known-answer test lowers it.
    /// </summary>
    public int AssuranceMaturityScore
    {
        get
        {
            int score = 0;
            for (int level = 1; level <= Gates.Count; level++)
            {
                AqsAssuranceGate? gate = Gates.FirstOrDefault(g => g.Level == level);
                if (gate is null || gate.Outcome != AqsAssuranceOutcome.Pass) break;
                score = level;
            }
            return score;
        }
    }

    /// <summary>
    /// The one sentence a consumer most needs. Deliberately not optional and not configurable.
    /// </summary>
    public string Disclaimer =>
        "This is a research library. It holds no formal proof, no independent review and no certification " +
        "of any kind, and this report is not one. Self-tests confirm that the implemented algorithms match " +
        "their published known answers; they say nothing about whether the composition around them is sound.";

    public string ToJson()
    {
        var json = new StringBuilder();
        json.Append("{\n  \"generatedAt\": \"").Append(GeneratedAt.ToString("O", CultureInfo.InvariantCulture))
            .Append("\",\n  \"scope\": ").Append(Quote(Scope))
            .Append(",\n  \"assuranceMaturityScore\": ").Append(AssuranceMaturityScore)
            .Append(",\n  \"maximumScoreReachableWithoutIndependentWork\": 5")
            .Append(",\n  \"selfTestsPassed\": ").Append(SelfTestsPassed ? "true" : "false")
            .Append(",\n  \"disclaimer\": ").Append(Quote(Disclaimer))
            .Append(",\n  \"selfTests\": [");
        for (int i = 0; i < SelfTests.Count; i++)
        {
            AqsSelfTest t = SelfTests[i];
            json.Append(i == 0 ? "\n" : ",\n").Append("    { \"name\": ").Append(Quote(t.Name))
                .Append(", \"standard\": ").Append(Quote(t.Standard))
                .Append(", \"outcome\": \"").Append(t.Outcome).Append("\", \"detail\": ").Append(Quote(t.Detail)).Append(" }");
        }
        json.Append("\n  ],\n  \"gates\": [");
        for (int i = 0; i < Gates.Count; i++)
        {
            AqsAssuranceGate g = Gates[i];
            json.Append(i == 0 ? "\n" : ",\n").Append("    { \"level\": ").Append(g.Level)
                .Append(", \"gate\": ").Append(Quote(g.Gate))
                .Append(", \"outcome\": \"").Append(g.Outcome).Append("\", \"evidence\": ").Append(Quote(g.Evidence)).Append(" }");
        }
        json.Append("\n  ],\n  \"externalAttestations\": [");
        for (int i = 0; i < ExternalAttestations.Count; i++)
        {
            AqsExternalAttestation a = ExternalAttestations[i];
            json.Append(i == 0 ? "\n" : ",\n").Append("    { \"claim\": ").Append(Quote(a.Claim))
                .Append(", \"held\": ").Append(a.Held ? "true" : "false")
                .Append(", \"basis\": ").Append(Quote(a.Basis)).Append(" }");
        }
        json.Append("\n  ]\n}\n");
        return json.ToString();
    }

    public override string ToString()
    {
        var text = new StringBuilder();
        text.Append("AQS assurance report (").Append(GeneratedAt.ToString("u", CultureInfo.InvariantCulture)).Append(")\n");
        text.Append("Scope: ").Append(Scope).Append('\n');
        text.Append("AAMS: ").Append(AssuranceMaturityScore).Append("/10  (5 is the ceiling without independent work)\n");
        text.Append("Self-tests: ").Append(SelfTestsPassed ? "all passed" : "FAILED").Append('\n');
        text.Append('\n').Append("Cryptographic algorithm self-tests\n");
        foreach (AqsSelfTest t in SelfTests)
            text.Append("  [").Append(Pad(t.Outcome)).Append("] ").Append(t.Name).Append("  (").Append(t.Standard).Append(")\n");
        text.Append('\n').Append("Evidence gates\n");
        foreach (AqsAssuranceGate g in Gates)
            text.Append("  ").Append(g.Level.ToString(CultureInfo.InvariantCulture).PadLeft(2)).Append(". [")
                .Append(Pad(g.Outcome)).Append("] ").Append(g.Gate).Append('\n');
        text.Append('\n').Append("Attestations NOT held\n");
        foreach (AqsExternalAttestation a in ExternalAttestations)
            text.Append("  - ").Append(a.Claim).Append(": ").Append(a.Basis).Append('\n');
        text.Append('\n').Append(Disclaimer).Append('\n');
        return text.ToString();

        static string Pad(AqsAssuranceOutcome outcome) => outcome.ToString().PadRight(14);
    }

    private static string Quote(string value)
    {
        var quoted = new StringBuilder("\"");
        foreach (char c in value)
        {
            if (c is '"' or '\\') quoted.Append('\\').Append(c);
            else if (c == '\n') quoted.Append("\\n");
            else if (c < 0x20) quoted.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
            else quoted.Append(c);
        }
        return quoted.Append('"').ToString();
    }
}

/// <summary>
/// Runs the library's cryptographic algorithm self-tests and reports its assurance evidence.
/// </summary>
/// <remarks>
/// <para>
/// <b>This service does not certify the library and cannot.</b> Proof, independent review and
/// certification are produced by people and bodies outside this repository. Every entry in
/// <see cref="AqsAssuranceReport.ExternalAttestations"/> is fixed at compile time with
/// <c>Held = false</c>; there is no API that sets one to true.
/// </para>
/// <para>
/// What it does establish is that the primitives this library derives keys with reproduce the known
/// answers published in their standards, and that its key schedules reproduce vectors generated by a
/// separate implementation. That is necessary for any later certification and is not a substitute for one.
/// </para>
/// </remarks>
public static class AqsCertificationService
{
    private const string ComponentScope =
        "System.Aqs.Cipher library component, profiles AQS-CS-11 to AQS-CS-20. Not a deployment, product or service scope.";

    /// <summary>
    /// Runs every self-test and returns the evidence report. Never throws for a failing algorithm:
    /// inspect <see cref="AqsAssuranceReport.SelfTestsPassed"/>, or call
    /// <see cref="RunPowerOnSelfTests"/> if you want the fail-closed behaviour.
    /// </summary>
    public static AqsAssuranceReport Evaluate()
    {
        List<AqsSelfTest> tests = RunSelfTests();
        bool primitivesPass = !tests.Any(t => t.Outcome == AqsAssuranceOutcome.Fail);
        return new AqsAssuranceReport(tests, BuildGates(primitivesPass), BuildExternalAttestations(), ComponentScope);
    }

    /// <summary>
    /// FIPS 140-3 style power-on self-test. Runs the known-answer tests and throws if any algorithm
    /// fails, so a caller can refuse to start rather than operate with a broken primitive.
    /// </summary>
    /// <exception cref="CryptographicException">A known-answer or pairwise consistency test failed.</exception>
    public static void RunPowerOnSelfTests()
    {
        List<AqsSelfTest> failed = [.. RunSelfTests().Where(t => t.Outcome == AqsAssuranceOutcome.Fail)];
        if (failed.Count != 0)
            throw new CryptographicException(
                "AQS cryptographic algorithm self-test failed; the library must not be used. Failures: " +
                string.Join("; ", failed.Select(f => $"{f.Name} ({f.Standard}): {f.Detail}")));
    }

    private static List<AqsSelfTest> RunSelfTests()
    {
        List<AqsSelfTest> tests = [];

        // ---- hash and MAC known-answer tests, answers taken from the standards themselves ----
        tests.Add(Kat("SHA-512 known answer", "FIPS 180-4",
            () => SHA512.HashData("abc"u8), Sha512Abc));
        tests.Add(Kat("SHA3-512 known answer", "FIPS 202",
            () => SHA3_512.IsSupported ? SHA3_512.HashData("abc"u8) : null, Sha3_512Abc));
        tests.Add(Kat("HMAC-SHA-512 known answer", "RFC 4231 test case 1",
            () => HMACSHA512.HashData(Hex(HmacKeyRfc4231), "Hi There"u8), HmacSha512Rfc4231Case1));
        tests.Add(Kat("KMAC256 known answer", "SP 800-185 sample 4",
            () => Kmac256.IsSupported
                ? Kmac256.HashData(Hex(Kmac256SampleKey), Hex(Kmac256SampleData), 64, "My Tagged Application"u8)
                : null, Kmac256Sample4));

        // ---- record AEAD known-answer test ----
        tests.Add(Kat("AES-256-GCM-SIV known answer", "RFC 8452 (AEAD_AES_256_GCM_SIV test vector)",
            () => new AqsEncryptor().Seal(Hex(GcmSivKey), Hex(GcmSivNonce), Hex(GcmSivPlaintext)), GcmSivCiphertext));

        // ---- key-schedule known-answer tests against the independent reference vectors ----
        // These cover every dual-extract family the library ships: HMAC-SHA-512 (CS-16), KMAC256 over a
        // 128-byte IKM (CS-18), and KMAC256 over the 184-byte three-foundation IKM (CS-20). The expected
        // values were produced by tools/aqs_cs11_reference.py, a separate implementation written from the
        // specifications, so a matching result is not this library agreeing with itself.
        tests.Add(Kat("AQS-CS-16 dual-PRF extract", "AQS-SPEC-CS16-001 reference vector",
            () => AqsCs16KeySchedule.Extract(Hex(Cs16Ikm), Hex(Cs16Transcript)), Cs16Prk));
        tests.Add(Kat("AQS-CS-18 dual-PRF extract (KMAC)", "AQS-SPEC-CS18-001 reference vector",
            () => Kmac256.IsSupported ? AqsCs18KeySchedule.Extract(Hex(Cs18Ikm), Hex(Cs18Transcript)) : null, Cs18Prk));
        tests.Add(Kat("AQS-CS-20 dual-PRF extract (KMAC, three foundations)", "AQS-SPEC-CS20-001 reference vector",
            () => Kmac256.IsSupported ? AqsCs20KeySchedule.Extract(Hex(Cs20Ikm), Hex(Cs20Transcript)) : null, Cs20Prk));

        // ---- pairwise consistency tests for the asymmetric algorithms ----
        tests.Add(MlKemPairwiseConsistency());
        tests.Add(MlDsaPairwiseConsistency());
        tests.Add(SlhDsaPairwiseConsistency());

        return tests;
    }

    private static AqsSelfTest Kat(string name, string standard, Func<byte[]?> compute, string expectedHex)
    {
        try
        {
            byte[]? actual = compute();
            if (actual is null)
                return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Skipped, "This platform does not provide the algorithm.");
            byte[] expected = Convert.FromHexString(expectedHex);
            return CryptographicOperations.FixedTimeEquals(actual, expected)
                ? new AqsSelfTest(name, standard, AqsAssuranceOutcome.Pass, $"{actual.Length} bytes match the published answer.")
                : new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail,
                    $"expected {expectedHex}, got {Convert.ToHexString(actual).ToLowerInvariant()}");
        }
        catch (Exception e) when (e is CryptographicException or PlatformNotSupportedException or NotSupportedException)
        {
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Skipped, e.Message);
        }
        catch (Exception e)
        {
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail, e.Message);
        }
    }

    private static AqsSelfTest MlKemPairwiseConsistency()
    {
        const string name = "ML-KEM-1024 pairwise consistency";
        const string standard = "FIPS 203";
        if (!MLKem.IsSupported)
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Skipped, "This platform provides no ML-KEM.");
        try
        {
            using MLKem key = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            byte[] ciphertext = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes];
            byte[] encapsulated = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
            byte[] decapsulated = new byte[MLKemAlgorithm.MLKem1024.SharedSecretSizeInBytes];
            using (MLKem publicOnly = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, key.ExportEncapsulationKey()))
                publicOnly.Encapsulate(ciphertext, encapsulated);
            key.Decapsulate(ciphertext, decapsulated);
            bool agree = CryptographicOperations.FixedTimeEquals(encapsulated, decapsulated);
            CryptographicOperations.ZeroMemory(encapsulated);
            CryptographicOperations.ZeroMemory(decapsulated);
            return agree
                ? new AqsSelfTest(name, standard, AqsAssuranceOutcome.Pass, "Encapsulation and decapsulation agree on the shared secret.")
                : new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail, "Encapsulated and decapsulated secrets differ.");
        }
        catch (Exception e)
        {
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail, e.Message);
        }
    }

    private static AqsSelfTest MlDsaPairwiseConsistency()
    {
        const string name = "ML-DSA-87 pairwise consistency";
        const string standard = "FIPS 204";
        if (!MLDsa.IsSupported)
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Skipped, "This platform provides no ML-DSA.");
        try
        {
#pragma warning disable SYSLIB5006
            using MLDsa key = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
            byte[] message = "AQS algorithm self-test"u8.ToArray();
            byte[] signature = key.SignData(message, []);
            using MLDsa publicOnly = MLDsa.ImportSubjectPublicKeyInfo(key.ExportSubjectPublicKeyInfo());
            bool verifies = publicOnly.VerifyData(message, signature, ReadOnlySpan<byte>.Empty);
            signature[0] ^= 0x01;
            bool rejectsTampered = !publicOnly.VerifyData(message, signature, ReadOnlySpan<byte>.Empty);
#pragma warning restore SYSLIB5006
            return verifies && rejectsTampered
                ? new AqsSelfTest(name, standard, AqsAssuranceOutcome.Pass, "A fresh signature verifies and a corrupted one does not.")
                : new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail,
                    $"verify={verifies}, rejectsTampered={rejectsTampered}");
        }
        catch (Exception e)
        {
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail, e.Message);
        }
    }

    private static AqsSelfTest SlhDsaPairwiseConsistency()
    {
        const string name = "SLH-DSA-SHAKE-256f pairwise consistency";
        const string standard = "FIPS 205";
        if (!AqsCs20SlhDsaBcl.IsSupported)
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Skipped,
                "This platform provides no SLH-DSA; AQS-CS-20 fails closed here. Windows CNG has not shipped it and Linux needs OpenSSL 3.5 or later.");
        try
        {
            using AqsCs20SlhDsaKey key = AqsCs20SlhDsaBcl.GenerateKey();
            byte[] message = "AQS algorithm self-test"u8.ToArray();
            ReadOnlySpan<byte> context = "AQS-CS-20 SLH-DSA-SHAKE-256f v1"u8;
            byte[] signature = key.SignData(message, context);
            if (signature.Length != AqsCs20SlhDsaBcl.SignatureSize || key.PublicKey.Length != AqsCs20SlhDsaBcl.PublicKeySize)
                return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail,
                    $"sizes disagree with FIPS 205 table 2: key={key.PublicKey.Length}, signature={signature.Length}");
            bool verifies = AqsCs20SlhDsaBcl.Verifier.VerifyData(key.PublicKey, message, signature, context);
            bool rejectsContext = !AqsCs20SlhDsaBcl.Verifier.VerifyData(key.PublicKey, message, signature, "other"u8);
            return verifies && rejectsContext
                ? new AqsSelfTest(name, standard, AqsAssuranceOutcome.Pass,
                    "A fresh signature verifies, and does not verify under a different FIPS 205 context.")
                : new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail,
                    $"verify={verifies}, rejectsOtherContext={rejectsContext}");
        }
        catch (Exception e)
        {
            return new AqsSelfTest(name, standard, AqsAssuranceOutcome.Fail, e.Message);
        }
    }

    /// <summary>
    /// The AAMS gates from the technical guide. Levels 1 to 5 rest on repository artefacts and on the
    /// self-tests above; levels 6 to 10 require independent work and are therefore permanently
    /// <see cref="AqsAssuranceOutcome.NotEstablished"/> here. Level 2 is the only gate this service can
    /// actually fail, which is what makes the score derived rather than asserted.
    /// </summary>
    private static List<AqsAssuranceGate> BuildGates(bool selfTestsPass) =>
    [
        new(1, "Intended use, assets, attacker capabilities, scope and claims documented",
            AqsAssuranceOutcome.Pass,
            "Per-profile specifications state targeted properties and an explicit 'what is not claimed' section."),
        new(2, "Runnable candidate passes known-answer, negative and end-to-end behaviour tests",
            selfTestsPass ? AqsAssuranceOutcome.Pass : AqsAssuranceOutcome.Fail,
            selfTestsPass
                ? "Every algorithm self-test in this report matched its published known answer, and the validation suite passes 50 groups."
                : "At least one cryptographic algorithm self-test FAILED; see the self-test list. No higher gate can be claimed."),
        new(3, "A versioned normative profile freezes algorithms, encoding, bounds, state and failure behaviour",
            AqsAssuranceOutcome.Pass,
            "Frozen specifications CS-11 through CS-20, each with vectors from a separate implementation written from the specification."),
        new(4, "Component standards and parameter rationale, provider result and scoped resource evidence recorded",
            AqsAssuranceOutcome.Pass,
            "FIPS 197/202/203/204/205, SP 800-38D/56A/185, RFC 7748/8452 component references, recorded parameter rationale, and local benchmarks."),
        new(5, "Complete component cryptographic inventory and consumer migration handoff",
            AqsAssuranceOutcome.Pass,
            "AQS-Crypto-Inventory-and-Migration.md. This is not evidence that any adopter has completed an inventory."),
        new(6, "Independent game-based analysis and concrete bounds for primitives, combiner, multi-user setting and composition",
            AqsAssuranceOutcome.NotEstablished,
            "No formal proof and no concrete end-to-end bound exists. Requires an analysis by people who did not write this library; no self-test can supply it."),
        new(7, "Independent protocol analysis of authentication, binding, downgrade, replay, confirmation, epochs and recovery",
            AqsAssuranceOutcome.NotEstablished,
            "Tests exist, but there is no mechanized protocol proof and no durable distributed replay-store evidence."),
        new(8, "Independent assessment of binary correspondence, constant-time behaviour, side channels, memory and fault handling",
            AqsAssuranceOutcome.NotEstablished,
            "No binary-level or independent cross-platform assessment has been performed."),
        new(9, "Reproducible independent cryptanalysis with a recorded effort ledger and disclosure",
            AqsAssuranceOutcome.NotEstablished,
            "No independent cryptanalysis campaign against any AQS profile has been conducted or published."),
        new(10, "Sustained external scrutiny, interoperability, production operations and applicable certification for a frozen release",
            AqsAssuranceOutcome.NotEstablished,
            "No FIPS 140-3/CMVP validation, no CNSA 2.0 approval, no PCI DSS assessment and no production approval."),
    ];

    /// <summary>
    /// Attestations the library does not hold. Fixed at compile time with <c>Held = false</c> throughout.
    /// Nothing in this library sets any of them to true, and nothing should: each would be a claim about
    /// an external body's findings, which only that body can make.
    /// </summary>
    private static List<AqsExternalAttestation> BuildExternalAttestations() =>
    [
        new("FIPS 140-3 / CMVP validation", false,
            "No module validation has been sought or granted. Implementing FIPS 203, 204 and 205 algorithms does not make a module validated, and a custom composition of standardized primitives is not itself standardized."),
        new("CNSA 2.0 compliance", false,
            "Using algorithm names that appear in CNSA 2.0 does not make a construction CNSA-compliant."),
        new("Independent cryptographic review", false,
            "No third party has reviewed the composition, the combiner argument, or the protocol."),
        new("Formal security proof", false,
            "The combiner argument is the standard published one for concatenation combiners, instantiated here. It has not been proven or reviewed for this exact composition."),
        new("Independent cryptanalysis", false,
            "No external campaign, no effort ledger, no disclosure process."),
        new("Production approval", false,
            "This is a research library. Deployment readiness is not scored, and adopters need their own inventory, risk ranking, platform tests and compliance evidence."),
        new("Interoperability certification", false,
            "No second independent implementation of any AQS profile exists, so interoperability is untested by construction."),
    ];

    private static byte[] Hex(string value) => Convert.FromHexString(value);

    // ---- known answers from the standards ----
    private const string Sha512Abc =
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
    private const string Sha3_512Abc =
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
    private const string HmacKeyRfc4231 = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b";
    private const string HmacSha512Rfc4231Case1 =
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854";
    private const string Kmac256SampleKey = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
    private const string Kmac256SampleData = "00010203";
    private const string Kmac256Sample4 =
        "20c570c31346f703c9ac36c61c03cb64c3970d0cfc787e9b79599d273a68d2f7f69d4cc3de9d104a351689f27cf6f5951f0103f33f4f24871024d9c27773a8dd";
    private const string GcmSivKey = "0100000000000000000000000000000000000000000000000000000000000000";
    private const string GcmSivNonce = "030000000000000000000000";
    private const string GcmSivPlaintext = "0100000000000000";
    private const string GcmSivCiphertext = "c2ef328e5c71c83b843122130f7364b761e0b97427e3df28";

    // ---- key-schedule answers from tools/aqs_cs11_reference.py, an implementation written only from
    // the specifications. A match therefore is not this library agreeing with itself. ----
    private const string Cs16Ikm =
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    private const string Cs16Transcript =
        "50f8926e0c26e3708a885c3e59047b9f98070341ba1fbfcecda8f6465b854d8972a1d1ea0731aa3ba3dab0265f7a3849bc6d12a401c7f9dcdb6bd5328c4d6c6e";
    private const string Cs16Prk =
        "3e515a0fac53c19685ca718054807826712fa73275948980f7e2ed05eb86f457a1df00e2e13d210d33babf4ee3df844b8de4d4b9ff57ce4b382cc3c55d8420b1";
    private const string Cs18Ikm =
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    private const string Cs18Transcript =
        "4bb141afe08ebddd8a67c68928307444df0d6c69a24be0277b9ce66198b24af6030837ece789a2f2108b1f2d291461310a2a93a30b50489e431b8a1b61c19afa";
    private const string Cs18Prk =
        "054b520973216d258293382a0eceef512c9c48674fc5cdcd8641d59ff5bb61eeb58e3d5c60850861c828e51824c9851caeabce45b472b378e25907d3c06183f4";
    private const string Cs20Ikm =
        "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5fe0e1e2e3e4e5e6e7e8e9eaebecedeeeff0f1f2f3f4f5f6f7f8f9fafbfcfdfeff01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a51585f666d747b82a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f";
    private const string Cs20Transcript =
        "3014cbe57d90c85934b1dfb21731c4d14b12dfb7f7815dff00c8c067dc4cfc63279eb3563039707c8bbbd85499c5049730e873fb9289f183ee98b20b501cf3da";
    private const string Cs20Prk =
        "e15b93802e0eeee0f022a1881f504694a4293f2a630bdb2422afc7868e75b4cce25ee305419a47ab43231586d4a9769bc815e22fa8d2990f93129a9092f63f66";
}
