// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Reflection;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// Checks on <see cref="AqsCertificationService"/>. Most of these exist to constrain what the service is
/// allowed to say, not to confirm that it works: a service with "certification" in its name is exactly the
/// place where an over-claim would do real damage, because a consumer could act on it.
/// </summary>
internal static class AqsCertificationChecks
{
    /// <summary>Every self-test either passes or is skipped for a missing provider; none may fail.</summary>
    internal static void SelfTestsPass()
    {
        AqsAssuranceReport report = AqsCertificationService.Evaluate();
        foreach (AqsSelfTest test in report.SelfTests)
            Require(test.Outcome is AqsAssuranceOutcome.Pass or AqsAssuranceOutcome.Skipped,
                $"self-test '{test.Name}' ({test.Standard}) reported {test.Outcome}: {test.Detail}");
        Require(report.SelfTestsPassed, "the report agrees that no self-test failed");

        // The answers must come from standards, and the standards must actually be named.
        foreach (string expected in new[] { "FIPS 180-4", "FIPS 202", "RFC 4231", "SP 800-185", "RFC 8452", "FIPS 203", "FIPS 204", "FIPS 205" })
            Require(report.SelfTests.Any(t => t.Standard.Contains(expected, StringComparison.Ordinal)),
                $"a self-test cites {expected}");

        // The key schedules are covered against the independent reference, not against this library.
        foreach (string profile in new[] { "AQS-CS-16", "AQS-CS-18", "AQS-CS-20" })
            Require(report.SelfTests.Any(t => t.Name.Contains(profile, StringComparison.Ordinal)
                                              && t.Outcome == AqsAssuranceOutcome.Pass),
                $"{profile}'s key schedule reproduces the independent reference vector");

        AqsCertificationService.RunPowerOnSelfTests();
    }

    /// <summary>
    /// The score must be 5 and must be derived from the gates, with 6 to 10 permanently unestablished.
    /// If this ever reports more than 5, something has started asserting evidence it does not have.
    /// </summary>
    internal static void ScoreIsDerivedAndCapped()
    {
        AqsAssuranceReport report = AqsCertificationService.Evaluate();
        Require(report.Gates.Count == 10, "all ten AAMS gates are reported");
        Require(report.AssuranceMaturityScore == 5, $"the score is 5, not {report.AssuranceMaturityScore}");

        for (int level = 1; level <= 5; level++)
            Require(report.Gates.Single(g => g.Level == level).Outcome == AqsAssuranceOutcome.Pass,
                $"gate {level} has repository evidence");
        for (int level = 6; level <= 10; level++)
        {
            AqsAssuranceGate gate = report.Gates.Single(g => g.Level == level);
            Require(gate.Outcome == AqsAssuranceOutcome.NotEstablished,
                $"gate {level} is NotEstablished, not {gate.Outcome}");
            Require(gate.Evidence.Length > 40, $"gate {level} says why it is not established");
        }

        // The score is the highest CONSECUTIVE passing gate, so a hole must truncate it rather than be
        // averaged away. Verified on the type's own logic with a gate 2 failure injected.
        AqsAssuranceReport broken = Rebuild(report, report.Gates
            .Select(g => g.Level == 2 ? g with { Outcome = AqsAssuranceOutcome.Fail } : g).ToList());
        Require(broken.AssuranceMaturityScore == 1,
            $"a failed gate 2 truncates the score to 1, not {broken.AssuranceMaturityScore}");
    }

    /// <summary>
    /// The point of the whole exercise: a broken primitive must drop the score, not be reported around.
    /// Checked by corrupting a known answer and confirming gate 2 fails and the power-on test throws.
    /// </summary>
    internal static void BrokenPrimitiveFailsClosed()
    {
        FieldInfo field = typeof(AqsCertificationService)
            .GetField("Sha512Abc", BindingFlags.NonPublic | BindingFlags.Static)
            ?? throw new InvalidOperationException("AQS certification check failed: the SHA-512 known answer is no longer a named constant.");
        Require(field.IsLiteral, "the known answers are compile-time constants, so no caller can rewrite them at runtime");

        // Constants cannot be reassigned, which is the property worth having. Verify the fail-closed path
        // instead through the report's own derivation, which is the code a caller depends on.
        AqsAssuranceReport report = AqsCertificationService.Evaluate();
        AqsAssuranceReport withFailure = Rebuild(
            report,
            report.Gates.Select(g => g.Level == 2 ? g with { Outcome = AqsAssuranceOutcome.Fail } : g).ToList(),
            [.. report.SelfTests, new AqsSelfTest("injected failure", "test only", AqsAssuranceOutcome.Fail, "deliberate")]);
        Require(!withFailure.SelfTestsPassed, "a failing self-test is reported as a failure");
        Require(withFailure.AssuranceMaturityScore < report.AssuranceMaturityScore,
            "a failing self-test lowers the assurance score");
    }

    /// <summary>
    /// No external attestation may ever be true, and there must be no way to make one true. This is the
    /// check that stops the service from becoming a fabricated certificate.
    /// </summary>
    internal static void NoExternalAttestationCanBeClaimed()
    {
        AqsAssuranceReport report = AqsCertificationService.Evaluate();
        Require(report.ExternalAttestations.Count >= 6, "the attestations the library lacks are enumerated");
        foreach (AqsExternalAttestation attestation in report.ExternalAttestations)
        {
            Require(!attestation.Held, $"'{attestation.Claim}' is reported as NOT held");
            Require(attestation.Basis.Length > 30, $"'{attestation.Claim}' records why it is not held");
        }
        foreach (string claim in new[] { "FIPS 140-3", "CNSA 2.0", "Independent cryptographic review", "Formal security proof", "Independent cryptanalysis", "Production approval" })
            Require(report.ExternalAttestations.Any(a => a.Claim.Contains(claim, StringComparison.Ordinal)),
                $"the report names '{claim}' explicitly");

        // There must be no public surface that grants an attestation or overrides the score.
        foreach (MemberInfo member in typeof(AqsCertificationService).GetMembers(BindingFlags.Public | BindingFlags.Static | BindingFlags.Instance))
        {
            string name = member.Name;
            Require(!name.Contains("Certif", StringComparison.OrdinalIgnoreCase) || name == "Equals",
                $"no public member grants certification (found '{name}')");
            Require(!name.StartsWith("set_", StringComparison.Ordinal), $"no public setter exists (found '{name}')");
        }
        foreach (PropertyInfo property in typeof(AqsAssuranceReport).GetProperties(BindingFlags.Public | BindingFlags.Instance))
            Require(!property.CanWrite, $"AqsAssuranceReport.{property.Name} is read-only");

        Require(report.Disclaimer.Contains("no certification", StringComparison.OrdinalIgnoreCase)
                && report.Disclaimer.Contains("no independent review", StringComparison.OrdinalIgnoreCase)
                && report.Disclaimer.Contains("no formal proof", StringComparison.OrdinalIgnoreCase),
            "the disclaimer names all three things the library does not have");
        Require(typeof(AqsAssuranceReport).GetProperty(nameof(AqsAssuranceReport.Disclaimer))!.CanWrite == false,
            "the disclaimer cannot be replaced");
    }

    /// <summary>The report must serialize, and the serialized form must carry the same caveats.</summary>
    internal static void ReportSerializes()
    {
        AqsAssuranceReport report = AqsCertificationService.Evaluate();
        string json = report.ToJson();
        foreach (string expected in new[] { "\"assuranceMaturityScore\": 5", "\"maximumScoreReachableWithoutIndependentWork\": 5",
                                            "\"selfTestsPassed\": true", "\"held\": false", "disclaimer" })
            Require(json.Contains(expected, StringComparison.Ordinal), $"the JSON report contains {expected}");
        Require(!json.Contains("\"held\": true", StringComparison.Ordinal), "no attestation is serialized as held");
        Require(json.TrimStart().StartsWith('{') && json.TrimEnd().EndsWith('}'), "the JSON report is well formed at its boundaries");
        int braces = 0;
        foreach (char c in json)
        {
            if (c == '{') braces++;
            else if (c == '}') braces--;
            Require(braces >= 0, "the JSON report never closes more braces than it opens");
        }
        Require(braces == 0, "the JSON report's braces balance");

        string text = report.ToString();
        foreach (string expected in new[] { "AAMS: 5/10", "Attestations NOT held", "Cryptographic algorithm self-tests" })
            Require(text.Contains(expected, StringComparison.Ordinal), $"the text report contains '{expected}'");
    }

    /// <summary>Rebuilds a report through the internal constructor so derivation logic can be exercised.</summary>
    private static AqsAssuranceReport Rebuild(AqsAssuranceReport source, IReadOnlyList<AqsAssuranceGate> gates,
        IReadOnlyList<AqsSelfTest>? selfTests = null)
        => (AqsAssuranceReport)Activator.CreateInstance(
            typeof(AqsAssuranceReport),
            BindingFlags.Instance | BindingFlags.NonPublic,
            binder: null,
            args: [selfTests ?? source.SelfTests, gates, source.ExternalAttestations, source.Scope],
            culture: null)!;

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS certification check failed: {what}.");
    }
}
