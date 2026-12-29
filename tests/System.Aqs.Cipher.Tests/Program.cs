// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Aqs.Cipher.Algorithms;
using System.Aqs.Provider;
using System.Aqs.Cipher.Tests;
using System.Security.Cryptography;

var passed = 0;
Run("AES-256-GCM-SIV matches RFC 8452 AES-256 vector", Rfc8452Vector);
Run("AES-256-GCM-SIV round-trips plaintext with AAD", RoundTrip);
Run("AES-256-GCM-SIV batched CTR handles block and batch boundaries", BatchedCtrBoundaries);
Run("AES-256-GCM-SIV rejects tampering without releasing plaintext", TamperRejected);
Run("AES-256-GCM-SIV rejects invalid key and nonce sizes", InvalidParametersRejected);
Run("AQS-CS-8 scalar GHASH kernel matches the bitwise reference", AqsCs8GhashDifferential);
Run("AQS-CS-9 CTR batch sizes are wire-equivalent across partial and full blocks", AqsCs9CtrBatchDifferential);
Run("Advanced Quantum-Safe Cryptography candidate derives and binds a record key to transcript and epoch", CandidateRoundTrip);
Run("Advanced Quantum-Safe Cryptography candidate rejects changed authenticated context", CandidateRejectsContextChange);
Run("versioned AQS envelope round-trips and binds key identity", VersionedEnvelopeRoundTrip);
Run("AQS envelope commitment rejects wrong key and commitment-tag mutation", EnvelopeCommitmentRejectsWrongKeyAndMutation);
Run("versioned AQS envelope rejects a stale key epoch", VersionedEnvelopeRejectsStaleEpoch);
Run("AQS-CS-11 implementation matches independent spec-derived reference vectors", AqsCs11SpecVectors.Run);
if (AqsPolyvalClmul.IsSupported)
    Run($"AQS-CS-12 hardware POLYVAL ({AqsPolyvalClmul.Instruction}) matches the scalar kernel", PolyvalClmulDifferential);
else
    Console.WriteLine("SKIP AQS-CS-12 hardware POLYVAL differential: no PCLMULQDQ/PMULL; scalar kernel in use.");
Run("AQS-CS-12 implementation matches independent reference vectors across a ratchet boundary", AqsCs12Checks.ReferenceVectors);
Run("AQS-CS-13 implementation matches independent reference vectors across a key update", AqsCs13Checks.ReferenceVectors);
Run("AQS-CS-14 implementation matches independent reference vectors (PSK and no-PSK, exporter, key update)", AqsCs14Checks.ReferenceVectors);
Run("AQS-CS-15 implementation matches independent reference vectors (bootstrap, chain, chain+PSK, binder)", AqsCs15Checks.ReferenceVectors);
Run("AQS-CS-16 implementation matches independent reference vectors (three combiner modes)", AqsCs16Checks.ReferenceVectors);
Run("AQS-CS-16 M1 dual-PRF extract: XOR of salt-keyed and secret-keyed HMAC, both inputs covered", AqsCs16Checks.DualPrfExtract);
Run("AQS-CS-16 M2 key-committing record layer: one record binds one key, checked before decryption", AqsCs16Checks.KeyCommitment);
Run("AQS-CS-16 M3 usage limits: record and byte caps per phase fail closed; a key update resets them", AqsCs16Checks.UsageLimits);
Run("AQS-CS-17 implementation matches independent reference vectors (three combiner modes, KMAC schedule)", AqsCs17Checks.ReferenceVectors);
Run("AQS-CS-17 Gap B: KMAC-256 and SHA3-512 key schedule, no SHA-2 above the record AEAD", AqsCs17Checks.Sha3KeySchedule);
Run("AQS-CS-17 Gap A: X448 agreement, 56-byte secret, low-order peer key rejected", AqsCs17Checks.X448KnownAnswer);
Run("AQS-CS-17 Gap C: HQC-256 second KEM round trip and combiner dependence", AqsCs17Checks.SecondKemIsIndependent);
Run("AQS-CS-22 implementation matches independent reference vectors (full and resumed, 312-byte schedule, KMAC record layer)", AqsCs22Checks.ReferenceVectors);
Run("AQS-CS-18 implementation matches independent reference vectors (KMAC schedule, BCL-only)", AqsCs18Checks.ReferenceVectors);
Run("AQS-CS-18 Keccak key schedule with no third-party dependency", AqsCs18Checks.Sha3KeyScheduleWithoutDependency);
Run("AQS-CS-19 implementation matches independent reference vectors (composite identities)", AqsCs19Checks.ReferenceVectors);
Run("AQS-CS-19 Keccak key schedule with no third-party dependency", AqsCs19Checks.Sha3KeyScheduleWithoutDependency);
Run("AQS-CS-20 implementation matches independent reference vectors (paired identities)", AqsCs20Checks.ReferenceVectors);
Run("Assurance self-tests: every primitive matches its published known answer", AqsCertificationChecks.SelfTestsPass);
Run("Assurance score is derived from the gates and capped at 5", AqsCertificationChecks.ScoreIsDerivedAndCapped);
Run("Assurance: a broken primitive lowers the score instead of being reported around", AqsCertificationChecks.BrokenPrimitiveFailsClosed);
Run("Assurance: no certification, proof or review can be claimed through the API", AqsCertificationChecks.NoExternalAttestationCanBeClaimed);
Run("Assurance report serializes with its caveats intact", AqsCertificationChecks.ReportSerializes);
Run("AQS-CS-20 Keccak key schedule", AqsCs20Checks.Sha3KeySchedule);
Run("AQS-CS-21 implementation matches independent reference vectors (composite + SLH-DSA identities)", AqsCs21Checks.ReferenceVectors);
Run("AQS-CS-21 Keccak key schedule", AqsCs21Checks.Sha3KeySchedule);
Run("FIPS 205 managed engine agrees with BouncyCastle in both directions", AqsFips205Checks.CrossEngineAgreement);
Run("FIPS 205 managed engine is byte-exact with BouncyCastle from identical seeds", AqsFips205Checks.DeterministicByteExactAgreement);
Run("FIPS 205 managed engine rejects tampering in R, FORS and the hypertree", AqsFips205Checks.RejectsTampering);
Run("FIPS 205 managed engine handles boundary inputs (empty, 255-byte context, 1 MiB)", AqsFips205Checks.BoundaryInputs);
Run("FIPS 205 managed engine agrees with the platform backend where present", AqsFips205Checks.PlatformAgreementWhereAvailable);
Run("AQS-CS-20 SLH-DSA engine: FIPS 205 sizes, and fails closed with no platform backend", AqsCs20Checks.BclEngineFailsClosedWithoutBackend);
Run("AQS-CS-21 SLH-DSA engine: FIPS 205 SHA2-256f sizes, and fails closed with no platform backend", AqsCs21Checks.BclEngineFailsClosedWithoutBackend);
Console.WriteLine($"     AQS-CS-20 SLH-DSA engine in use: {AqsCs20Checks.EngineName}");
Console.WriteLine($"     AQS-CS-21 SLH-DSA engine in use: {AqsCs21Checks.EngineName}");
if (MLKem.IsSupported)
    Run("AQS-CS-3 hybrid setup and AQS-CS-4 replay/order rejection", AqsCs3HybridRoundTrip);
else
    Console.WriteLine("SKIP AQS-CS-3 hybrid test: this .NET platform has no ML-KEM provider.");
if (MLKem.IsSupported && MLDsa.IsSupported)
    Run("AQS-CS-5 ML-DSA-65 server authentication over hybrid transcript", AqsCs5AuthenticatedHybridRoundTrip);
else
    Console.WriteLine("SKIP AQS-CS-5 authentication test: this .NET platform lacks ML-KEM or ML-DSA provider.");
if (MLKem.IsSupported && MLDsa.IsSupported)
    Run("AQS-CS-6 mutual ML-DSA-65 authentication and hybrid session", AqsCs6MutualAuthenticationRoundTrip);
else
    Console.WriteLine("SKIP AQS-CS-6 mutual authentication test: this .NET platform lacks ML-KEM or ML-DSA provider.");
if (MLKem.IsSupported && MLDsa.IsSupported)
    Run("AQS-CS-7 canonical identity context, fresh challenge, and replay-store enforcement", AqsCs7FreshContextAndReplay);
else
    Console.WriteLine("SKIP AQS-CS-7 test: this .NET platform lacks ML-KEM or ML-DSA provider.");
if (MLKem.IsSupported && MLDsa.IsSupported)
    Run("AQS-CS-11 ML-KEM-1024 and ML-DSA-87 fail-closed authenticated session", AqsCs11HighParameterRoundTrip);
else
    Console.WriteLine("SKIP AQS-CS-11 test: this .NET platform lacks ML-KEM or ML-DSA provider.");

if (MLKem.IsSupported && MLDsa.IsSupported)
{
    Run("AQS-CS-12 handshake: key binding, freshness, downgrade rejection, lockstep ratchet", AqsCs12Checks.HandshakeAndSession);
    Run("AQS-CS-13 handshake and ML-KEM-1024 healing key updates (3 phases, both directions), downgrade rejection", AqsCs13Checks.HandshakeAndKeyUpdate);
    Run("AQS-CS-14 ephemeral ML-KEM-1024 handshake: PSK binding, exporter, tampering, replay, downgrade", AqsCs14Checks.HandshakeAndKeyAgreement);
    Run("AQS-CS-15 continuity chain: bootstrap, advance, desync recovery, fail-closed stripping, downgrade", AqsCs15Checks.ContinuityChain);
    Run("AQS-CS-16 handshake: continuity inherited, one-step recovery, CS-15 downgrade rejection", AqsCs16Checks.ContinuityChain);
    Run("AQS-CS-16 M3 key update resets a spent phase budget (control records are not capped)", AqsCs16Checks.UsageLimitsResetByKeyUpdate);
    Run("AQS-CS-17 handshake: three foundations, records, key update, chain advance, CS-16 downgrade rejection", AqsCs17Checks.Handshake);
    Run("AQS-CS-18 handshake: BCL-only KMAC profile, records, chain advance, CS-16 and CS-17 downgrade rejection", AqsCs18Checks.Handshake);
    Run("AQS-CS-19 handshake: composite ML-DSA identities, variable-length signatures, no lattice-only fallback", AqsCs19Checks.Handshake);
    Run("AQS-CS-20 handshake: ML-DSA-87 and SLH-DSA-SHAKE-256f over one transcript, records, chain advance", AqsCs20Checks.Handshake);
    Run("AQS-CS-20 authentication needs both forgeries: each signature corrupted independently", AqsCs20Checks.BothSignaturesRequired);
    Run("AQS-CS-21 handshake: composite MLDSA87-ECDSA-P384 and SLH-DSA-SHA2-256f over one transcript", AqsCs21Checks.Handshake);
    Run("AQS-CS-21 authentication needs both forgeries: each signature corrupted independently", AqsCs21Checks.BothSignaturesRequired);
    Run("AQS-CS-22 handshake: static-KEM + ML-DSA-87 full mode, chain-authenticated resumption, records, key update", AqsCs22Checks.Handshake);
    Run("AQS-CS-22 refusals: mode flip, static-ciphertext tampering, ML-DSA-only impostor, resumption limit, downgrade", AqsCs22Checks.Refusals);
    Run("AQS-CS-22 static KEM identity keys: export, import, mismatched-pair and malformed refusals", AqsCs22Checks.StaticKeys);
    Run("AQS-CS-22 robustness: mutation fuzzing of responses, proofs, records, offers, stored state and identities", AqsCs22Checks.Robustness);
    Run("AQS-CS-22 concurrency: one server identity shared by 16 parallel clients, full then resumed", AqsCs22Checks.Concurrency);
    Run("AQS-CS-22 overlapping handshakes for one peer pair over shared chain objects", AqsCs22Checks.SamePeerOverlap);
    Run("AQS-CS-17 (default) overlapping handshakes: chain-commit guard ported from CS-22", AqsChainConcurrencyChecks.Cs17);
    Run("AQS-CS-18 overlapping handshakes: chain-commit guard ported from CS-22", AqsChainConcurrencyChecks.Cs18);
}
else
{
    Console.WriteLine("SKIP AQS-CS-12 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-13 handshake and key-update test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-14 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-15 continuity-chain test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-16 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-16 key-update budget-reset test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-17 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-18 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-19 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-20 handshake test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Console.WriteLine("SKIP AQS-CS-20 dual-signature test: this .NET platform lacks ML-KEM or ML-DSA provider.");
    Run("AQS-CS-11/CS-12/CS-13/CS-14/CS-15/CS-16/CS-17 fail closed without ML-KEM/ML-DSA providers (no fallback)", ProvidersMissingFailClosed);
}

Run("key-service unit and repository integration checks", AqsServiceChecks.RunAll);

Console.WriteLine($"Passed {passed} AQS validation groups.");
// CI guard: groups that need a platform provider are skipped, not failed, when it is missing (for example
// OpenSSL older than 3.5 on Linux). AQS_MIN_GROUPS turns a silently shortened run into a failure.
if (int.TryParse(Environment.GetEnvironmentVariable("AQS_MIN_GROUPS"), out int minGroups) && passed < minGroups)
{
    Console.Error.WriteLine($"FAIL only {passed} groups ran; AQS_MIN_GROUPS requires {minGroups}. A provider is missing.");
    return 1;
}
if (Environment.GetEnvironmentVariable("AQS_RUN_CS11_BENCHMARK") == "1")
    RunAqsCs11Benchmark();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS12_BENCHMARK") == "1")
    RunAqsCs12RecordComparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS13_BENCHMARK") == "1")
    RunAqsCs13Comparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS14_BENCHMARK") == "1")
    RunAqsCs14HandshakeComparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS15_BENCHMARK") == "1")
    RunAqsCs15ContinuityComparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS16_BENCHMARK") == "1")
    RunAqsCs16MechanismCosts();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS17_BENCHMARK") == "1")
    RunAqsCs17Comparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS19_BENCHMARK") == "1")
    RunAqsCs19Comparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS20_BENCHMARK") == "1")
    RunAqsCs20Comparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS21_BENCHMARK") == "1")
    RunAqsCs21Comparison();
if (Environment.GetEnvironmentVariable("AQS_RUN_CS22_BENCHMARK") == "1" && MLKem.IsSupported && MLDsa.IsSupported)
    AqsCs22Checks.Benchmark();
if (Environment.GetEnvironmentVariable("AQS_RUN_P256_PROFILE") == "1")
    RunAqsP256Profile();
if (Environment.GetEnvironmentVariable("AQS_RUN_PROFILE") == "1")
    RunRecordCostBreakdown();
return 0;

// CS-13 vs CS-14 full handshakes (alternating, medians) and handshake message sizes.
void RunAqsCs14HandshakeComparison()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
    using ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
    byte[] kemSpki = serverKem.ExportSubjectPublicKeyInfo();
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] p256Spki = serverP256.ExportSubjectPublicKeyInfo();
    using var psk = new AqsCs14Psk("bench"u8, RandomNumberGenerator.GetBytes(32));
    var t13 = new List<double>(); var t14 = new List<double>(); var t14p = new List<double>();
    int offer13 = 0, resp13 = 0, offer14 = 0, resp14 = 0;
    for (int i = 0; i < 41; i++)
    {
        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(1000 + i));
        var store = new InMemoryAqsCs7ReplayStore(); store.TryIssue(ctx);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        using (var c = AqsCs13ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, ctx))
        {
            byte[] sig = AqsCs13ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, c.Offer, ctx);
            using var proof = c.VerifyServerAndCreateClientProof(sig, clientAuth);
            using var srv = AqsCs13ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki, kemSpki, p256Spki, c.Offer, ctx, clientAuthSpki, proof, store);
            using var cs = c.Complete(srv.ServerConfirmation);
            offer13 = c.Offer.Length; resp13 = sig.Length;
        }
        if (i > 0) t13.Add(sw.Elapsed.TotalMilliseconds);
        foreach (AqsCs14Psk? p in new[] { null, psk })
        {
            var ctx14 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(5000 + i));
            var store14 = new InMemoryAqsCs7ReplayStore(); store14.TryIssue(ctx14);
            sw.Restart();
            using (var c = AqsCs14ClientHandshake.Start(serverAuthSpki, clientAuthSpki, ctx14, p))
            using (var srv = AqsCs14ServerHandshake.Respond(serverAuth, clientAuthSpki, c.Offer, ctx14, p))
            {
                using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
                using var acc = srv.Accept(proof, store14);
                using var cs = c.Complete(acc.ServerConfirmation);
                offer14 = c.Offer.Length; resp14 = srv.Response.Length;
            }
            if (i > 0) (p is null ? t14 : t14p).Add(sw.Elapsed.TotalMilliseconds);
        }
    }
    t13.Sort(); t14.Sort(); t14p.Sort();
    Console.WriteLine($"BENCH handshake n=40 median_ms CS-13={t13[20]:F3} CS-14={t14[20]:F3} CS-14+PSK={t14p[20]:F3} min_ms CS-13={t13[0]:F3} CS-14={t14[0]:F3}");
    Console.WriteLine($"BENCH handshake-bytes CS-13 offer={offer13} server={resp13} | CS-14 offer={offer14} server={resp14} (PSK id adds its length)");
}

// CS-14 vs CS-15 full handshakes (alternating, medians): what the continuity chain costs in time and bytes.
void RunAqsCs15ContinuityComparison()
{
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    List<double> t14 = [], t15 = [], t15c = [];
    int offer14 = 0, offer15 = 0, offer15c = 0, resp15 = 0;
    using var chain = new AqsCs15ContinuityChain(serverAuthSpki, clientAuthSpki);
    var sw = new System.Diagnostics.Stopwatch();
    for (int i = 0; i < 41; i++)
    {
        var ctx14 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(7000 + i));
        var store = new InMemoryAqsCs7ReplayStore(); store.TryIssue(ctx14);
        sw.Restart();
        using (var c = AqsCs14ClientHandshake.Start(serverAuthSpki, clientAuthSpki, ctx14))
        using (var srv = AqsCs14ServerHandshake.Respond(serverAuth, clientAuthSpki, c.Offer, ctx14))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, store);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer14 = c.Offer.Length;
        }
        if (i > 0) t14.Add(sw.Elapsed.TotalMilliseconds);

        // Chainless CS-15, then CS-15 carrying the chain. Both sides share one chain object here, which is
        // exactly the state a real pair would each hold.
        foreach (bool withChain in new[] { false, true })
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(8000 + (i * 2) + (withChain ? 1 : 0)));
            var st = new InMemoryAqsCs7ReplayStore(); st.TryIssue(ctx);
            AqsCs15ContinuityChain? use = withChain ? chain : null;
            sw.Restart();
            using (var c = AqsCs15ClientHandshake.Start(serverAuthSpki, clientAuthSpki, ctx, use))
            using (var srv = AqsCs15ServerHandshake.Respond(serverAuth, clientAuthSpki, c.Offer, ctx, use))
            {
                using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
                using var acc = srv.Accept(proof, st);
                using var cs = c.Complete(acc.ServerConfirmation);
                if (withChain) { offer15c = c.Offer.Length; resp15 = srv.Response.Length; }
                else offer15 = c.Offer.Length;
            }
            if (i > 0) (withChain ? t15c : t15).Add(sw.Elapsed.TotalMilliseconds);
        }
    }
    t14.Sort(); t15.Sort(); t15c.Sort();
    Console.WriteLine($"BENCH continuity n=40 median_ms CS-14={t14[20]:F3} CS-15={t15[20]:F3} CS-15+chain={t15c[20]:F3} min_ms CS-14={t14[0]:F3} CS-15+chain={t15c[0]:F3}");
    Console.WriteLine($"BENCH continuity-bytes CS-14 offer={offer14} | CS-15 offer={offer15} CS-15+chain offer={offer15c} server={resp15} | chain state at rest={chain.Export().Length}");
}

// CS-17 against CS-16: what three foundations, X448 and a KMAC schedule cost.
void RunAqsCs17Comparison()
{
    if (!MLKem.IsSupported || !MLDsa.IsSupported) { Console.WriteLine("BENCH CS-17 skipped: no provider."); return; }
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
    byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    using var chain16 = new AqsCs16ContinuityChain(serverSpki, clientSpki);
    using var chain17 = new AqsCs17ContinuityChain(serverSpki, clientSpki);
    List<double> t16 = [], t17 = [];
    int offer16 = 0, offer17 = 0, resp16 = 0, resp17 = 0;
    var sw = new System.Diagnostics.Stopwatch();
    for (int i = 0; i < 41; i++)
    {
        var c16 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(11000 + i));
        var s16 = new InMemoryAqsCs7ReplayStore(); s16.TryIssue(c16);
        sw.Restart();
        using (var c = AqsCs16ClientHandshake.Start(serverSpki, clientSpki, c16, chain16))
        using (var srv = AqsCs16ServerHandshake.Respond(serverAuth, clientSpki, c.Offer, c16, chain16))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, s16);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer16 = c.Offer.Length; resp16 = srv.Response.Length;
        }
        if (i > 0) t16.Add(sw.Elapsed.TotalMilliseconds);

        var c17 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(11500 + i));
        var s17 = new InMemoryAqsCs7ReplayStore(); s17.TryIssue(c17);
        sw.Restart();
        using (var c = AqsSessionBootstrap.StartClient(serverSpki, clientSpki, c17, chain17))
        using (var srv = AqsCs17ServerHandshake.Respond(serverAuth, clientSpki, c.Offer, c17, chain17))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, s17);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer17 = c.Offer.Length; resp17 = srv.Response.Length;
        }
        if (i > 0) t17.Add(sw.Elapsed.TotalMilliseconds);
    }
    t16.Sort(); t17.Sort();
    Console.WriteLine($"BENCH CS-17 handshake n=40 median_ms CS-16={t16[20]:F3} CS-17={t17[20]:F3} min_ms CS-16={t16[0]:F3} CS-17={t17[0]:F3}");
    Console.WriteLine($"BENCH CS-17 bytes offer CS-16={offer16} CS-17={offer17} response CS-16={resp16} CS-17={resp17}");
}

// CS-17 (BouncyCastle, second KEM) against CS-18 (BCL-only KMAC) and CS-19 (CS-18 plus composite identities).
// Measures what the composite signature actually costs on the wire and in time, and reports the observed
// signature-length spread, which is why CS-19 length-prefixes the signature instead of assuming a fixed size.
void RunAqsCs19Comparison()
{
    if (!MLKem.IsSupported || !MLDsa.IsSupported) { Console.WriteLine("BENCH CS-19 skipped: no provider."); return; }
#pragma warning disable SYSLIB5006
    using MLDsa bareServer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa bareClient = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    byte[] bareServerSpki = bareServer.ExportSubjectPublicKeyInfo();
    byte[] bareClientSpki = bareClient.ExportSubjectPublicKeyInfo();
    using CompositeMLDsa compServer = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
    using CompositeMLDsa compClient = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
    byte[] compServerSpki = compServer.ExportSubjectPublicKeyInfo();
    byte[] compClientSpki = compClient.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    using var chain17 = new AqsCs17ContinuityChain(bareServerSpki, bareClientSpki);
    using var chain18 = new AqsCs18ContinuityChain(bareServerSpki, bareClientSpki);
    using var chain19 = new AqsCs19ContinuityChain(compServerSpki, compClientSpki);
    List<double> t17 = [], t18 = [], t19 = [];
    int offer17 = 0, offer18 = 0, offer19 = 0, resp17 = 0, resp18 = 0, resp19 = 0;
    int sigMin = int.MaxValue, sigMax = 0;
    var sw = new System.Diagnostics.Stopwatch();
    for (int i = 0; i < 41; i++)
    {
        var c17 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(21000 + i));
        var st17 = new InMemoryAqsCs7ReplayStore(); st17.TryIssue(c17);
        sw.Restart();
        using (var c = AqsSessionBootstrap.StartClient(bareServerSpki, bareClientSpki, c17, chain17))
        using (var srv = AqsCs17ServerHandshake.Respond(bareServer, bareClientSpki, c.Offer, c17, chain17))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, bareClient);
            using var acc = srv.Accept(proof, st17);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer17 = c.Offer.Length; resp17 = srv.Response.Length;
        }
        if (i > 0) t17.Add(sw.Elapsed.TotalMilliseconds);

        var c18 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(21500 + i));
        var st18 = new InMemoryAqsCs7ReplayStore(); st18.TryIssue(c18);
        sw.Restart();
        using (var c = AqsCs18ClientHandshake.Start(bareServerSpki, bareClientSpki, c18, chain18))
        using (var srv = AqsCs18ServerHandshake.Respond(bareServer, bareClientSpki, c.Offer, c18, chain18))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, bareClient);
            using var acc = srv.Accept(proof, st18);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer18 = c.Offer.Length; resp18 = srv.Response.Length;
        }
        if (i > 0) t18.Add(sw.Elapsed.TotalMilliseconds);

        var c19 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(22000 + i));
        var st19 = new InMemoryAqsCs7ReplayStore(); st19.TryIssue(c19);
        sw.Restart();
        using (var c = AqsCs19ClientHandshake.Start(compServerSpki, compClientSpki, c19, chain19))
        using (var srv = AqsCs19ServerHandshake.Respond(compServer, compClientSpki, c.Offer, c19, chain19))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, compClient);
            using var acc = srv.Accept(proof, st19);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer19 = c.Offer.Length; resp19 = srv.Response.Length;
        }
        if (i > 0) { t19.Add(sw.Elapsed.TotalMilliseconds); sigMin = Math.Min(sigMin, resp19); sigMax = Math.Max(sigMax, resp19); }
    }
    t17.Sort(); t18.Sort(); t19.Sort();
    Console.WriteLine($"BENCH CS-19 handshake n=40 median_ms CS-17={t17[20]:F3} CS-18={t18[20]:F3} CS-19={t19[20]:F3}");
    Console.WriteLine($"BENCH CS-19 bytes offer CS-17={offer17} CS-18={offer18} CS-19={offer19} response CS-17={resp17} CS-18={resp18} CS-19={resp19}");
    Console.WriteLine($"BENCH CS-19 response length spread over 40 handshakes: min={sigMin} max={sigMax} (why the signature is length-prefixed)");
}

// CS-17 against CS-20: what a second, hash-based signature costs. SLH-DSA-SHAKE-256f signatures are 49 856
// bytes each (FIPS 205 Table 2) and a handshake makes two, so this is by far the most expensive profile. The
// SLH-DSA engine is the BouncyCastle adapter, because this host has no backend for the platform SlhDsa.
void RunAqsCs20Comparison()
{
    if (!MLKem.IsSupported || !MLDsa.IsSupported) { Console.WriteLine("BENCH CS-20 skipped: no provider."); return; }
#pragma warning disable SYSLIB5006
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    byte[] serverMldsaSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientMldsaSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    var sw = new System.Diagnostics.Stopwatch();
    sw.Restart();
    using AqsCs20SlhDsaKey serverSlh = AqsCs20SlhDsaBouncyCastle.GenerateKey();
    double slhKeygen = sw.Elapsed.TotalMilliseconds;
    using AqsCs20SlhDsaKey clientSlh = AqsCs20SlhDsaBouncyCastle.GenerateKey();
    AqsCs20SlhDsaVerifier verifier = AqsCs20SlhDsaBouncyCastle.Verifier;
    byte[] serverId = AqsCs20Identity.Encode(serverMldsaSpki, serverSlh.PublicKey);
    byte[] clientId = AqsCs20Identity.Encode(clientMldsaSpki, clientSlh.PublicKey);

    // Isolated SLH-DSA cost, warm.
    byte[] probe = new byte[64];
    for (int i = 0; i < 3; i++) serverSlh.SignData(probe, "warm"u8);
    sw.Restart();
    byte[] probeSig = serverSlh.SignData(probe, "warm"u8);
    double slhSign = sw.Elapsed.TotalMilliseconds;
    sw.Restart();
    verifier.VerifyData(serverSlh.PublicKey, probe, probeSig, "warm"u8);
    double slhVerify = sw.Elapsed.TotalMilliseconds;

    using var chain17 = new AqsCs17ContinuityChain(serverMldsaSpki, clientMldsaSpki);
    using var chain20 = new AqsCs20ContinuityChain(serverId, clientId);
    List<double> t17 = [], t20 = [];
    int offer17 = 0, offer20 = 0, resp17 = 0, resp20 = 0;
    for (int i = 0; i < 21; i++)
    {
        var c17 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(31000 + i));
        var st17 = new InMemoryAqsCs7ReplayStore(); st17.TryIssue(c17);
        sw.Restart();
        using (var c = AqsSessionBootstrap.StartClient(serverMldsaSpki, clientMldsaSpki, c17, chain17))
        using (var srv = AqsCs17ServerHandshake.Respond(serverAuth, clientMldsaSpki, c.Offer, c17, chain17))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, st17);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer17 = c.Offer.Length; resp17 = srv.Response.Length;
        }
        if (i > 0) t17.Add(sw.Elapsed.TotalMilliseconds);

        var c20 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(31500 + i));
        var st20 = new InMemoryAqsCs7ReplayStore(); st20.TryIssue(c20);
        sw.Restart();
        using (var c = AqsCs20ClientHandshake.Start(serverId, clientId, c20, chain20))
        using (var srv = AqsCs20ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, c.Offer, c20, chain20))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth, clientSlh, verifier);
            using var acc = srv.Accept(proof, st20);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer20 = c.Offer.Length; resp20 = srv.Response.Length;
        }
        if (i > 0) t20.Add(sw.Elapsed.TotalMilliseconds);
    }
    t17.Sort(); t20.Sort();
    Console.WriteLine($"BENCH CS-20 handshake n=20 median_ms CS-17={t17[10]:F3} CS-20={t20[10]:F3} delta={t20[10] - t17[10]:F3}");
    Console.WriteLine($"BENCH CS-20 bytes offer CS-17={offer17} CS-20={offer20} response CS-17={resp17} CS-20={resp20} delta={resp20 - resp17}");
    Console.WriteLine($"BENCH CS-20 SLH-DSA-SHAKE-256f keygen={slhKeygen:F1}ms sign={slhSign:F1}ms verify={slhVerify:F2}ms sig={probeSig.Length}B pk={serverSlh.PublicKey.Length}B");
}

// CS-16's three mechanisms: what M1 costs in the extract, and what the profile costs in a full handshake.
void RunAqsCs16MechanismCosts()
{
    byte[] ikm = RandomNumberGenerator.GetBytes(128);
    byte[] th = RandomNumberGenerator.GetBytes(64);
    const int iterations = 200_000;

    // M1: the dual extract is two HMAC-SHA-512 calls and a 64-byte XOR, against one call for RFC 5869.
    for (int warm = 0; warm < 10_000; warm++) { _ = HMACSHA512.HashData(th, ikm); _ = AqsCs16KeySchedule.Extract(ikm, th); }
    var sw = System.Diagnostics.Stopwatch.StartNew();
    for (int i = 0; i < iterations; i++) _ = HMACSHA512.HashData(th, ikm);
    double single = sw.Elapsed.TotalMilliseconds * 1000.0 / iterations;
    sw.Restart();
    for (int i = 0; i < iterations; i++) _ = AqsCs16KeySchedule.Extract(ikm, th);
    double dual = sw.Elapsed.TotalMilliseconds * 1000.0 / iterations;
    Console.WriteLine($"BENCH M1 extract n={iterations} us single-term={single:F3} dual-PRF={dual:F3} delta={dual - single:F3}");

    if (!MLKem.IsSupported || !MLDsa.IsSupported)
    {
        Console.WriteLine("BENCH CS-16 handshake skipped: no ML-KEM/ML-DSA provider.");
        return;
    }
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
    byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    List<double> t15 = [], t16 = [];
    int offer15 = 0, offer16 = 0, resp16 = 0;
    using var chain15 = new AqsCs15ContinuityChain(serverSpki, clientSpki);
    using var chain16 = new AqsCs16ContinuityChain(serverSpki, clientSpki);
    for (int i = 0; i < 41; i++)
    {
        var c15 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(9000 + i));
        var s15 = new InMemoryAqsCs7ReplayStore(); s15.TryIssue(c15);
        sw.Restart();
        using (var c = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, c15, chain15))
        using (var srv = AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, c.Offer, c15, chain15))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, s15);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer15 = c.Offer.Length;
        }
        if (i > 0) t15.Add(sw.Elapsed.TotalMilliseconds);

        var c16 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(9500 + i));
        var s16 = new InMemoryAqsCs7ReplayStore(); s16.TryIssue(c16);
        sw.Restart();
        using (var c = AqsCs16ClientHandshake.Start(serverSpki, clientSpki, c16, chain16))
        using (var srv = AqsCs16ServerHandshake.Respond(serverAuth, clientSpki, c.Offer, c16, chain16))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, s16);
            using var cs = c.Complete(acc.ServerConfirmation);
            offer16 = c.Offer.Length; resp16 = srv.Response.Length;
        }
        if (i > 0) t16.Add(sw.Elapsed.TotalMilliseconds);
    }
    t15.Sort(); t16.Sort();
    Console.WriteLine($"BENCH CS-16 handshake n=40 median_ms CS-15={t15[20]:F3} CS-16={t16[20]:F3} min_ms CS-15={t15[0]:F3} CS-16={t16[0]:F3}");
    Console.WriteLine($"BENCH CS-16 bytes offer CS-15={offer15} CS-16={offer16} server CS-16={resp16} (wire format unchanged by M1/M2/M3)");
}

// CS-12 vs CS-13 record round trips (alternating, medians) and the cost of one CS-13 healing key update.
void RunAqsCs13Comparison()
{
    byte[] c2s = RandomNumberGenerator.GetBytes(32), s2c = RandomNumberGenerator.GetBytes(32);
    byte[] th = RandomNumberGenerator.GetBytes(64), rk = RandomNumberGenerator.GetBytes(64);
    byte[] aad = "tenant=a"u8.ToArray();
    const int rounds = 21, records = 200;
    foreach (int size in new[] { 128, 4096, 65536 })
    {
        byte[] message = new byte[size];
        var cs12 = new List<double>();
        var cs13 = new List<double>();
        for (int r = 0; r < rounds + 1; r++)
        {
            using (var a = new AqsCs12Session(c2s, s2c, th, 1, isClient: true))
            using (var b = new AqsCs12Session(c2s, s2c, th, 1, isClient: false))
            {
                var t = System.Diagnostics.Stopwatch.StartNew();
                for (int n = 0; n < records; n++) b.Decrypt("k", a.Encrypt("k", message, aad), aad);
                if (r > 0) cs12.Add(t.Elapsed.TotalMilliseconds / records);
            }
            using (var a = new AqsCs13Session(c2s, s2c, rk, th, 1, isClient: true))
            using (var b = new AqsCs13Session(c2s, s2c, rk, th, 1, isClient: false))
            {
                var t = System.Diagnostics.Stopwatch.StartNew();
                for (int n = 0; n < records; n++) b.Decrypt("k", a.Encrypt("k", message, aad), aad);
                if (r > 0) cs13.Add(t.Elapsed.TotalMilliseconds / records);
            }
        }
        cs12.Sort(); cs13.Sort();
        Console.WriteLine($"BENCH record-roundtrip payload={size} rounds={rounds}x{records} median_ms CS-12={cs12[rounds / 2]:F4} CS-13={cs13[rounds / 2]:F4} min_ms CS-12={cs12[0]:F4} CS-13={cs13[0]:F4}");
    }
    if (!MLKem.IsSupported) return;
    var update = new List<double>();
    int wireBytes = 0;
    using (var a = new AqsCs13Session(c2s, s2c, rk, th, 1, isClient: true))
    using (var b = new AqsCs13Session(c2s, s2c, rk, th, 1, isClient: false))
    {
        for (int i = 0; i < 41; i++)
        {
            var t = System.Diagnostics.Stopwatch.StartNew();
            byte[] request = a.CreateKeyUpdateRequest();
            AqsCs13Inbound answer = b.Open("k", request);
            a.Open("k", answer.Reply!);
            wireBytes = request.Length + answer.Reply!.Length;
            b.Decrypt("k", a.Encrypt("k", [1]));
            a.Decrypt("k", b.Encrypt("k", [1]));
            if (i > 0) update.Add(t.Elapsed.TotalMilliseconds);
        }
    }
    update.Sort();
    Console.WriteLine($"BENCH cs13-key-update n=40 (request, response, first record each way) median_ms={update[20]:F3} min_ms={update[0]:F3} wire_bytes={wireBytes}");
}

void Run(string name, Action check)
{
    check();
    passed++;
    Console.WriteLine($"PASS {name}");
}

void Rfc8452Vector()
{
    byte[] key = Convert.FromHexString("0100000000000000000000000000000000000000000000000000000000000000");
    byte[] nonce = Convert.FromHexString("030000000000000000000000");
    byte[] plaintext = Convert.FromHexString("0100000000000000");
    byte[] expected = Convert.FromHexString("c2ef328e5c71c83b843122130f7364b761e0b97427e3df28");
    byte[] actual = new AqsEncryptor().Seal(key, nonce, plaintext);
    if (!actual.SequenceEqual(expected)) throw new Exception($"RFC vector mismatch: {Convert.ToHexString(actual)}");
}

void ProvidersMissingFailClosed()
{
    // Every CS-11/CS-12/CS-13/CS-14/CS-15 entry point must refuse to run, rather than fall back to a lower suite,
    // when the platform lacks ML-KEM or ML-DSA. Arguments are placeholders: the provider check comes first.
    byte[] placeholder = new byte[128];
    AqsCs7HandshakeContext context = AqsCs7HandshakeContext.Create("client.example", "server.example", 1);
    void Expect(Action action, string label)
    {
        try { action(); }
        catch (PlatformNotSupportedException) { return; }
        throw new Exception($"{label} did not fail closed with PlatformNotSupportedException.");
    }
    Expect(() => AqsSessionBootstrap.StartClient(placeholder, placeholder, context), "CS-17 bootstrap");
    Expect(() => AqsCs16ClientHandshake.Start(placeholder, placeholder, context), "CS-16 entry point");
    Expect(() => AqsCs15ClientHandshake.Start(placeholder, placeholder, context), "CS-15 entry point");
    Expect(() => AqsCs14ClientHandshake.Start(placeholder, placeholder, context), "CS-14 entry point");
    Expect(() => AqsCs12ClientHandshake.Start(placeholder, placeholder, placeholder, placeholder, context), "CS-12 entry point");
    Expect(() => AqsCs13ClientHandshake.Start(placeholder, placeholder, placeholder, placeholder, context), "CS-13 entry point");
    Expect(() => AqsSessionBootstrap.StartClient(placeholder, placeholder, placeholder, context), "CS-11 bootstrap");
    if (AqsSessionBootstrap.DefaultNewSessionProfile != "AQS-CS-17") throw new Exception("Default profile changed.");
}

void PolyvalClmulDifferential()
{
    // RFC 8452 Appendix A POLYVAL example, then randomized lengths across block boundaries.
    byte[] rfcH = Convert.FromHexString("25629347589242761d31f826ba4b757b");
    byte[] rfcX = Convert.FromHexString("4f4f95668c83dfb6401762bb2d01a262d1a24ddd2721d006bbe45f20d3c9f362");
    var rng = new Random(12);
    byte[] fast = new byte[16];
    byte[] slow = new byte[16];
    for (int i = 0; i < 2048; i++)
    {
        byte[] h = new byte[16];
        rng.NextBytes(h);
        byte[] aad = new byte[rng.Next(0, 97)];
        byte[] text = new byte[i < 64 ? i : rng.Next(0, 4099)];
        rng.NextBytes(aad);
        rng.NextBytes(text);
        AqsPolyvalClmul.Polyval(h, fast, aad, text);
        AqsEncryptor.PolyvalScalar(h, slow, aad, text);
        if (!fast.AsSpan().SequenceEqual(slow)) throw new Exception($"{AqsPolyvalClmul.Instruction} POLYVAL mismatch at case {i}.");
    }
    // The RFC example is a raw POLYVAL over two blocks with no length block; check it via Dot.
    ulong s0 = 0, s1 = 0;
    ulong h0 = BinaryPrimitives.ReadUInt64LittleEndian(rfcH), h1 = BinaryPrimitives.ReadUInt64LittleEndian(rfcH.AsSpan(8));
    for (int b = 0; b < 32; b += 16)
    {
        s0 ^= BinaryPrimitives.ReadUInt64LittleEndian(rfcX.AsSpan(b));
        s1 ^= BinaryPrimitives.ReadUInt64LittleEndian(rfcX.AsSpan(b + 8));
        AqsPolyvalClmul.Dot(ref s0, ref s1, h0, h1);
    }
    byte[] got = new byte[16];
    BinaryPrimitives.WriteUInt64LittleEndian(got, s0);
    BinaryPrimitives.WriteUInt64LittleEndian(got.AsSpan(8), s1);
    if (Convert.ToHexString(got) != "F7A3B47B846119FAE5B7866CF5E5B77E") throw new Exception("RFC 8452 POLYVAL example mismatch.");
}

void RoundTrip()
{
    byte[] key = Enumerable.Range(0, 32).Select(static i => (byte)i).ToArray();
    byte[] nonce = Enumerable.Range(0, 12).Select(static i => (byte)(i + 20)).ToArray();
    byte[] aad = "tenant|object|profile=1|key=v7"u8.ToArray();
    byte[] plaintext = "PQ-ready, not PQ-established"u8.ToArray();
    byte[] envelope = new AqsEncryptor().Seal(key, nonce, plaintext, aad);
    byte[] output = new byte[plaintext.Length];
    bool ok = new AqsDecryptor().TryOpen(key, nonce, envelope, output, out int written, aad);
    if (!ok || written != plaintext.Length || !output.SequenceEqual(plaintext))
        throw new Exception("Authenticated round-trip failed.");
}

void BatchedCtrBoundaries()
{
    byte[] key = Enumerable.Range(0, 32).Select(static i => (byte)(i * 7)).ToArray();
    byte[] nonce = Enumerable.Range(0, 12).Select(static i => (byte)(i * 11)).ToArray();
    byte[] aad = "batch-boundary"u8.ToArray();
    var encryptor = new AqsEncryptor();
    var decryptor = new AqsDecryptor();

    foreach (int length in new[] { 0, 1, 15, 16, 17, 511, 512, 513, 1023, 1024, 1025, 4097 })
    {
        byte[] plaintext = Enumerable.Range(0, length).Select(static i => (byte)(i * 13)).ToArray();
        byte[] envelope = encryptor.Seal(key, nonce, plaintext, aad);
        byte[] opened = new byte[length];
        if (!decryptor.TryOpen(key, nonce, envelope, opened, out int written, aad) ||
            written != length || !opened.SequenceEqual(plaintext))
            throw new Exception($"Batched CTR round-trip failed for {length} bytes.");
    }
}

void TamperRejected()
{
    byte[] key = new byte[32];
    byte[] nonce = new byte[12];
    byte[] envelope = new AqsEncryptor().Seal(key, nonce, "secret"u8);
    envelope[0] ^= 0x80;
    byte[] output = Enumerable.Repeat((byte)0xa5, 6).ToArray();
    bool ok = new AqsDecryptor().TryOpen(key, nonce, envelope, output, out int written);
    if (ok || written != 0 || output.Any(static b => b != 0))
        throw new Exception("Tampered data was accepted or plaintext buffer was not cleared.");
}

void InvalidParametersRejected()
{
    try { _ = new AqsEncryptor().Seal(new byte[31], new byte[12], ReadOnlySpan<byte>.Empty); }
    catch (ArgumentException) { goto Nonce; }
    throw new Exception("Invalid key size was accepted.");
Nonce:
    try { _ = new AqsEncryptor().Seal(new byte[32], new byte[11], ReadOnlySpan<byte>.Empty); }
    catch (ArgumentException) { return; }
    throw new Exception("Invalid nonce size was accepted.");
}

void AqsCs8GhashDifferential()
{
    var random = new Random(0xA517);
    Span<byte> initial = stackalloc byte[16];
    Span<byte> h = stackalloc byte[16];
    Span<byte> block = stackalloc byte[16];
    Span<byte> optimized = stackalloc byte[16];
    Span<byte> reference = stackalloc byte[16];
    for (int testCase = 0; testCase < 1024; testCase++)
    {
        random.NextBytes(initial);
        random.NextBytes(h);
        random.NextBytes(block);
        initial.CopyTo(optimized);
        initial.CopyTo(reference);
        AqsEncryptor.GhashBlock(optimized, h, block);
        AqsEncryptor.GhashBlockReference(reference, h, block);
        if (!optimized.SequenceEqual(reference))
            throw new Exception($"AQS-CS-8 GHASH mismatch at deterministic test case {testCase}.");
    }

    if (Environment.GetEnvironmentVariable("AQS_RUN_KERNEL_BENCHMARK") == "1")
    {
        const int iterations = 50_000;
        random.NextBytes(initial);
        random.NextBytes(h);
        random.NextBytes(block);
        var timer = System.Diagnostics.Stopwatch.StartNew();
        for (int i = 0; i < iterations; i++) AqsEncryptor.GhashBlock(optimized, h, block);
        timer.Stop();
        double optimizedMilliseconds = timer.Elapsed.TotalMilliseconds;
        timer.Restart();
        for (int i = 0; i < iterations; i++) AqsEncryptor.GhashBlockReference(reference, h, block);
        timer.Stop();
        Console.WriteLine($"INFO AQS-CS-8 local scalar/reference kernel: {iterations} blocks; scalar={optimizedMilliseconds:F2}ms; reference={timer.Elapsed.TotalMilliseconds:F2}ms");
    }
}

void AqsCs9CtrBatchDifferential()
{
    byte[] key = Enumerable.Range(0, 32).Select(static i => (byte)(i * 17 + 3)).ToArray();
    byte[] tag = Enumerable.Range(0, 16).Select(static i => (byte)(i * 19 + 5)).ToArray();
    var random = new Random(0xC7A9);
    int[] batchSizes = [1, 8, 32, 64, 128, 256];
    int[] lengths = [0, 1, 15, 16, 17, 511, 512, 513, 4095, 4096, 4097, 65_537, 1_048_579];
    using Aes aes = AqsEncryptor.CreateAes(key);
    foreach (int length in lengths)
    {
        byte[] input = new byte[length];
        random.NextBytes(input);
        byte[] baseline = new byte[length];
        AqsEncryptor.CryptCtr(aes, key, tag, input, baseline, 32);
        foreach (int batchSize in batchSizes)
        {
            byte[] actual = new byte[length];
            AqsEncryptor.CryptCtr(aes, key, tag, input, actual, batchSize);
            if (!actual.SequenceEqual(baseline))
                throw new Exception($"AQS-CS-9 CTR batch {batchSize} differed for {length} bytes.");
        }
    }

    if (Environment.GetEnvironmentVariable("AQS_RUN_CTR_BENCHMARK") == "1")
    {
        const int payloadBytes = 1_048_576;
        const int iterations = 16;
        byte[] input = new byte[payloadBytes];
        byte[] output = new byte[payloadBytes];
        random.NextBytes(input);
        foreach (int batchSize in batchSizes)
        {
            AqsEncryptor.CryptCtr(aes, key, tag, input, output, batchSize);
            var timer = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < iterations; i++)
                AqsEncryptor.CryptCtr(aes, key, tag, input, output, batchSize);
            timer.Stop();
            Console.WriteLine($"INFO AQS-CS-9 CTR batch={batchSize}; bytes={payloadBytes * iterations}; elapsed={timer.Elapsed.TotalMilliseconds:F2}ms");
        }
    }

    bool invalidBatchRejected = false;
    try { AqsEncryptor.CryptCtr(aes, key, tag, ReadOnlySpan<byte>.Empty, Span<byte>.Empty, 257); }
    catch (ArgumentOutOfRangeException) { invalidBatchRejected = true; }
    if (!invalidBatchRejected) throw new Exception("AQS-CS-9 accepted an out-of-range CTR batch size.");
}

void CandidateRoundTrip()
{
    byte[] shared = Enumerable.Range(0, 32).Select(static i => (byte)(i + 11)).ToArray();
    byte[] transcript = Enumerable.Range(0, 64).Select(static i => (byte)i).ToArray();
    byte[] nonce = new byte[12];
    byte[] aad = "tenant=7;object=42"u8.ToArray();
    byte[] message = "candidate payload"u8.ToArray();
    var candidate = new AdvancedQuantumCipherStandard();
    byte[] envelope = candidate.Seal(shared, transcript, 9, nonce, message, aad);
    byte[] output = new byte[message.Length];
    if (!candidate.TryOpen(shared, transcript, 9, nonce, envelope, output, out int written, aad) ||
        written != message.Length || !output.SequenceEqual(message))
        throw new Exception("Advanced Quantum-Safe Cryptography candidate round-trip failed.");
}

void CandidateRejectsContextChange()
{
    byte[] shared = new byte[32];
    byte[] transcript = new byte[64];
    byte[] nonce = new byte[12];
    var candidate = new AdvancedQuantumCipherStandard();
    byte[] envelope = candidate.Seal(shared, transcript, 4, nonce, "x"u8, "tenant-a"u8);
    byte[] output = [0xff];
    bool ok = candidate.TryOpen(shared, transcript, 5, nonce, envelope, output, out int written, "tenant-a"u8);
    if (ok || written != 0 || output[0] != 0) throw new Exception("Changed epoch was accepted or output was not cleared.");
}

void VersionedEnvelopeRoundTrip()
{
    byte[] shared = Enumerable.Range(0, 32).Select(static i => (byte)(i + 1)).ToArray();
    byte[] transcript = Enumerable.Range(0, 64).Select(static i => (byte)(255 - i)).ToArray();
    byte[] message = "versioned candidate record"u8.ToArray();
    byte[] aad = "tenant=example;record=17"u8.ToArray();
    byte[] envelope = new AqsCipher().Seal(shared, "dek-prod-7", 7, transcript, message, aad);
    byte[] output = new byte[message.Length];
    bool ok = new AqsEnvelopeDecryptor().TryOpen(shared, "dek-prod-7", 7, transcript, envelope, output, out int written, aad);
    if (!ok || written != message.Length || !output.SequenceEqual(message))
        throw new Exception("Versioned AQS envelope failed round-trip.");
}

void EnvelopeCommitmentRejectsWrongKeyAndMutation()
{
    byte[] shared = Enumerable.Range(0, 32).Select(static i => (byte)(i + 19)).ToArray();
    byte[] wrongShared = Enumerable.Range(0, 32).Select(static i => (byte)(i + 20)).ToArray();
    byte[] transcript = Enumerable.Range(0, 64).Select(static i => (byte)(i * 3)).ToArray();
    byte[] plaintext = "commit-bound payload"u8.ToArray();
    byte[] envelope = new AqsCipher().Seal(shared, "dek-commit-1", 1, transcript, plaintext);
    var opener = new AqsEnvelopeDecryptor();

    byte[] output = Enumerable.Repeat((byte)0xa5, plaintext.Length).ToArray();
    bool opened = opener.TryOpen(wrongShared, "dek-commit-1", 1, transcript,
        envelope, output, out int written);
    if (opened || written != 0 || output.Any(static value => value != 0))
        throw new Exception("Envelope commitment accepted a different shared secret or released output.");

    byte[] changed = envelope.ToArray();
    changed[^1] ^= 0x80;
    output.AsSpan().Fill(0xa5);
    opened = opener.TryOpen(shared, "dek-commit-1", 1, transcript,
        changed, output, out written);
    if (opened || written != 0 || output.Any(static value => value != 0))
        throw new Exception("Envelope commitment accepted a modified commitment tag or released output.");
}

void VersionedEnvelopeRejectsStaleEpoch()
{
    byte[] shared = new byte[32];
    byte[] transcript = new byte[64];
    byte[] envelope = new AqsCipher().Seal(shared, "dek-2", 2, transcript, "x"u8);
    byte[] output = [0x77];
    bool ok = new AqsEnvelopeDecryptor().TryOpen(shared, "dek-2", 1, transcript, envelope, output, out int written);
    if (ok || written != 0 || output[0] != 0) throw new Exception("Stale epoch accepted or destination not cleared.");
}

void AqsCs3HybridRoundTrip()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    using ECDiffieHellman serverClassical = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
#pragma warning disable SYSLIB5006 // .NET marks ML-KEM SPKI import/export as evaluation APIs.
    byte[] serverKemSpki = serverKem.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] serverClassicalSpki = serverClassical.ExportSubjectPublicKeyInfo();
    byte[] context = "client=test-peer;server=test-peer;auth=test-fixture;policy=hybrid-required"u8.ToArray();

    using AqsCs3ClientHandshake client = AqsCs3ClientHandshake.Start(
        serverKemSpki, serverClassicalSpki, context, epoch: 8);
    byte[] clientConfirmation = client.CreateClientConfirmation();
    using AqsCs3ServerAcceptance server = AqsCs3ServerHandshake.Accept(
        serverKem, serverClassical, serverKemSpki, serverClassicalSpki,
        client.Offer, context, clientConfirmation, epoch: 8);
    using AqsCs3Session clientSession = client.Complete(server.ServerConfirmation);

    byte[] plaintext = "AQS-CS-3 combined-session secret"u8.ToArray();
    byte[] aad = "tenant=7;record=42"u8.ToArray();
    byte[] envelope = clientSession.Seal("dek-cs3-v8", plaintext, aad);
    if (envelope[6] != 3) throw new Exception("AQS-CS-3 emitted the wrong profile marker.");
    byte[] opened = new byte[plaintext.Length];
    if (!server.Session.TryOpen("dek-cs3-v8", envelope, opened, out int written, aad) ||
        written != plaintext.Length || !opened.SequenceEqual(plaintext))
        throw new Exception("AQS-CS-3 peer sessions did not derive matching record keys.");

    byte[] reply = "server-to-client traffic key"u8.ToArray();
    byte[] replyEnvelope = server.Session.Seal("dek-cs3-v8", reply, aad);
    byte[] openedReply = new byte[reply.Length];
    if (!clientSession.TryOpen("dek-cs3-v8", replyEnvelope, openedReply, out written, aad) ||
        written != reply.Length || !openedReply.SequenceEqual(reply))
        throw new Exception("AQS-CS-3 directional record keys did not interoperate.");

    using AqsCs4Session clientCs4 = new(clientSession);
    using AqsCs4Session serverCs4 = new(server.Session);
    byte[] cs4Envelope0 = clientCs4.Seal("dek-cs4-v8", plaintext, aad);
    if (!cs4Envelope0.AsSpan(0, 4).SequenceEqual("AQF4"u8) ||
        BinaryPrimitives.ReadUInt64BigEndian(cs4Envelope0.AsSpan(4, 8)) != 0)
        throw new Exception("AQS-CS-4 emitted an invalid first sequence frame.");
    byte[] cs4Opened = new byte[plaintext.Length];
    if (!serverCs4.TryOpen("dek-cs4-v8", cs4Envelope0, cs4Opened, out written, aad) ||
        written != plaintext.Length || !cs4Opened.SequenceEqual(plaintext))
        throw new Exception("AQS-CS-4 ordered record did not open.");
    if (serverCs4.TryOpen("dek-cs4-v8", cs4Envelope0, cs4Opened, out written, aad) || written != 0)
        throw new Exception("AQS-CS-4 accepted a replay.");
    byte[] cs4Envelope1 = clientCs4.Seal("dek-cs4-v8", reply, aad);
    byte[] outOfOrder = cs4Envelope1.ToArray();
    BinaryPrimitives.WriteUInt64BigEndian(outOfOrder.AsSpan(4, 8), 2);
    if (serverCs4.TryOpen("dek-cs4-v8", outOfOrder, cs4Opened, out written, aad) || written != 0)
        throw new Exception("AQS-CS-4 accepted an out-of-order frame.");
    byte[] cs4OpenedReply = new byte[reply.Length];
    if (!serverCs4.TryOpen("dek-cs4-v8", cs4Envelope1, cs4OpenedReply, out written, aad) ||
        written != reply.Length || !cs4OpenedReply.SequenceEqual(reply))
        throw new Exception("AQS-CS-4 failed to preserve the receive sequence after rejection.");

    byte[] changedContext = "client=other;server=test-peer;auth=test-fixture;policy=hybrid-required"u8.ToArray();
    bool rejected = false;
    try
    {
        using AqsCs3ServerAcceptance _ = AqsCs3ServerHandshake.Accept(
            serverKem, serverClassical, serverKemSpki, serverClassicalSpki,
            client.Offer, changedContext, clientConfirmation, epoch: 8);
    }
    catch (CryptographicException) { rejected = true; }
    if (!rejected) throw new Exception("AQS-CS-3 accepted changed authenticated transcript context.");
}

void AqsCs5AuthenticatedHybridRoundTrip()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    using ECDiffieHellman serverClassical = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
#pragma warning disable SYSLIB5006 // .NET marks ML-KEM SPKI import/export as evaluation APIs.
    byte[] serverKemSpki = serverKem.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] serverClassicalSpki = serverClassical.ExportSubjectPublicKeyInfo();
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI export as evaluation APIs.
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] context = "client=cs5-test;server=cs5-test;policy=authenticated-hybrid;challenge=unique-41"u8.ToArray();

    using AqsCs5ClientHandshake client = AqsCs5ClientHandshake.Start(
        serverAuthSpki, serverKemSpki, serverClassicalSpki, context, epoch: 11);
    byte[] signature = AqsCs5ServerHandshake.CreateAuthenticationSignature(
        serverAuth, serverKemSpki, serverClassicalSpki, client.Offer, context);
    byte[] changedSignature = signature.ToArray();
    changedSignature[^1] ^= 1;
    bool rejected = false;
    try { _ = client.VerifyServerAndCreateClientConfirmation(changedSignature); }
    catch (CryptographicException) { rejected = true; }
    if (!rejected) throw new Exception("AQS-CS-5 accepted a mutated server signature.");

    byte[] clientConfirmation = client.VerifyServerAndCreateClientConfirmation(signature);
    using AqsCs5ServerAcceptance server = AqsCs5ServerHandshake.Accept(
        serverKem, serverClassical, serverKemSpki, serverClassicalSpki,
        client.Offer, context, clientConfirmation, epoch: 11);
    using AqsCs4Session clientSession = client.Complete(server.ServerConfirmation);

    byte[] plaintext = "AQS-CS-5 authenticated channel"u8.ToArray();
    byte[] envelope = clientSession.Seal("dek-cs5-v11", plaintext);
    byte[] opened = new byte[plaintext.Length];
    if (!server.Session.TryOpen("dek-cs5-v11", envelope, opened, out int written) ||
        written != plaintext.Length || !opened.SequenceEqual(plaintext))
        throw new Exception("AQS-CS-5 failed authenticated record exchange.");
}

void AqsCs6MutualAuthenticationRoundTrip()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    using ECDiffieHellman serverClassical = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
#pragma warning disable SYSLIB5006 // .NET marks ML-KEM SPKI import/export as evaluation APIs.
    byte[] serverKemSpki = serverKem.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] serverClassicalSpki = serverClassical.ExportSubjectPublicKeyInfo();
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI import/export as evaluation APIs.
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] context = "client=workload-A;server=service-B;roles=client,server;profile=CS6;challenge=nonce-20261222-88"u8.ToArray();

    using AqsCs6ClientHandshake client = AqsCs6ClientHandshake.Start(
        serverAuthSpki, serverKemSpki, serverClassicalSpki, context, epoch: 12);
    byte[] serverSignature = AqsCs5ServerHandshake.CreateAuthenticationSignature(
        serverAuth, serverKemSpki, serverClassicalSpki, client.Offer, context);
    using AqsCs6ClientProof proof = client.VerifyServerAndCreateClientProof(serverSignature, clientAuth);

    byte[] invalidClientSignature = proof.ClientSignature.ToArray();
    invalidClientSignature[^1] ^= 1;
    bool rejected = false;
    try
    {
        using AqsCs6ServerAcceptance _ = AqsCs6ServerHandshake.Accept(
            serverKem, serverClassical, serverKemSpki, serverClassicalSpki, client.Offer,
            context, clientAuthSpki, invalidClientSignature, proof.ClientConfirmation, epoch: 12);
    }
    catch (CryptographicException) { rejected = true; }
    if (!rejected) throw new Exception("AQS-CS-6 accepted an invalid client identity signature.");

    using AqsCs6ServerAcceptance server = AqsCs6ServerHandshake.Accept(
        serverKem, serverClassical, serverKemSpki, serverClassicalSpki, client.Offer,
        context, clientAuthSpki, proof.ClientSignature, proof.ClientConfirmation, epoch: 12);
    using AqsCs4Session clientSession = client.Complete(server.ServerConfirmation);
    byte[] plaintext = "mutually authenticated AQS-CS-6 record"u8.ToArray();
    byte[] frame = clientSession.Seal("dek-cs6-v12", plaintext);
    byte[] opened = new byte[plaintext.Length];
    if (!server.Session.TryOpen("dek-cs6-v12", frame, opened, out int written) ||
        written != plaintext.Length || !opened.SequenceEqual(plaintext))
        throw new Exception("AQS-CS-6 mutual-authenticated record flow failed.");
}

void AqsCs7FreshContextAndReplay()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
    using ECDiffieHellman serverClassical = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
#pragma warning disable SYSLIB5006 // .NET marks ML-KEM SPKI import/export as evaluation APIs.
    byte[] serverKemSpki = serverKem.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] serverClassicalSpki = serverClassical.ExportSubjectPublicKeyInfo();
#pragma warning disable SYSLIB5006 // .NET marks ML-DSA SPKI export as evaluation-purpose APIs.
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006

    AqsCs7HandshakeContext issued = AqsCs7HandshakeContext.Create(
        "workload-A", "service-B", epoch: 13, TimeSpan.FromMinutes(2));
    byte[] contextBytes = issued.ToProtocolContext();
    AqsCs7HandshakeContext parsed = AqsCs7HandshakeContext.Parse(contextBytes);
    if (!parsed.ToProtocolContext().SequenceEqual(contextBytes) || parsed.Epoch != 13 ||
        parsed.ClientIdentity != "workload-A" || parsed.ServerIdentity != "service-B")
        throw new Exception("AQS-CS-7 context did not round-trip canonically.");

    byte[] changedVersion = contextBytes.ToArray();
    changedVersion[4] = 2;
    bool malformedRejected = false;
    try { _ = AqsCs7HandshakeContext.Parse(changedVersion); }
    catch (CryptographicException) { malformedRejected = true; }
    if (!malformedRejected) throw new Exception("AQS-CS-7 accepted an unknown context version.");

    using AqsCs7ClientHandshake client = AqsCs7ClientHandshake.Start(
        serverAuthSpki, serverKemSpki, serverClassicalSpki, issued);
    byte[] serverSignature = AqsCs5ServerHandshake.CreateAuthenticationSignature(
        serverAuth, serverKemSpki, serverClassicalSpki, client.Offer, contextBytes);
    using AqsCs7ClientProof proof = client.VerifyServerAndCreateClientProof(serverSignature, clientAuth);

    byte[] contextWithChangedClient = contextBytes.ToArray();
    contextWithChangedClient[65] ^= 1;
    AqsCs7HandshakeContext changedContext = AqsCs7HandshakeContext.Parse(contextWithChangedClient);
    var replayStore = new InMemoryAqsCs7ReplayStore();
    if (!replayStore.TryIssue(issued)) throw new Exception("AQS-CS-7 test store failed to issue a fresh challenge.");
    byte[] expiredContextBytes = contextBytes.ToArray();
    long expiredIssuedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds() - 60;
    BinaryPrimitives.WriteInt64BigEndian(expiredContextBytes.AsSpan(13), expiredIssuedAt);
    BinaryPrimitives.WriteInt64BigEndian(expiredContextBytes.AsSpan(21), expiredIssuedAt + 30);
    AqsCs7HandshakeContext expiredContext = AqsCs7HandshakeContext.Parse(expiredContextBytes);
    bool expiredRejected = false;
    try
    {
        using AqsCs7ServerAcceptance _ = AqsCs7ServerHandshake.Accept(serverKem, serverClassical,
            serverKemSpki, serverClassicalSpki, client.Offer, expiredContext,
            clientAuthSpki, proof, replayStore);
    }
    catch (CryptographicException) { expiredRejected = true; }
    if (!expiredRejected || replayStore.Count != 0)
        throw new Exception("AQS-CS-7 accepted an expired challenge or consumed it before checking expiry.");

    bool contextMismatchRejected = false;
    try
    {
        using AqsCs7ServerAcceptance _ = AqsCs7ServerHandshake.Accept(serverKem, serverClassical,
            serverKemSpki, serverClassicalSpki, client.Offer, changedContext,
            clientAuthSpki, proof, replayStore);
    }
    catch (CryptographicException) { contextMismatchRejected = true; }
    if (!contextMismatchRejected || replayStore.Count != 0)
        throw new Exception("AQS-CS-7 accepted a changed identity context or consumed a mismatched challenge.");

    using AqsCs7ServerAcceptance server = AqsCs7ServerHandshake.Accept(serverKem, serverClassical,
        serverKemSpki, serverClassicalSpki, client.Offer, issued,
        clientAuthSpki, proof, replayStore);
    using AqsCs4Session clientSession = client.Complete(server.ServerConfirmation);
    byte[] plaintext = "AQS-CS-7 context-bound and fresh session"u8.ToArray();
    byte[] frame = clientSession.Seal("dek-cs7-v13", plaintext);
    byte[] opened = new byte[plaintext.Length];
    if (!server.Session.TryOpen("dek-cs7-v13", frame, opened, out int written) ||
        written != plaintext.Length || !opened.SequenceEqual(plaintext))
        throw new Exception("AQS-CS-7 failed authenticated record exchange.");

    bool replayRejected = false;
    try
    {
        using AqsCs7ServerAcceptance _ = AqsCs7ServerHandshake.Accept(serverKem, serverClassical,
            serverKemSpki, serverClassicalSpki, client.Offer, issued,
            clientAuthSpki, proof, replayStore);
    }
    catch (CryptographicException) { replayRejected = true; }
    if (!replayRejected) throw new Exception("AQS-CS-7 accepted a consumed challenge.");

    AqsCs7HandshakeContext concurrentContext = AqsCs7HandshakeContext.Create(
        "workload-A", "service-B", epoch: 14);
    if (!replayStore.TryIssue(concurrentContext))
        throw new Exception("AQS-CS-9 test store failed to issue a concurrent-claim challenge.");
    int successfulClaims = 0;
    Parallel.For(0, 64, _ =>
    {
        if (replayStore.TryConsume(concurrentContext)) Interlocked.Increment(ref successfulClaims);
    });
    if (successfulClaims != 1)
        throw new Exception($"AQS-CS-9 replay store accepted {successfulClaims} concurrent claims instead of exactly one.");
}

void AqsCs11HighParameterRoundTrip()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
    using ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
    byte[] kemSpki = serverKem.ExportSubjectPublicKeyInfo();
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] p256Spki = serverP256.ExportSubjectPublicKeyInfo();
    AqsCs7HandshakeContext context = AqsCs7HandshakeContext.Create("workload-cs11", "service-cs11", 11);
    byte[] wireContext = context.Export();
    AqsCs7HandshakeContext parsedContext = AqsCs7HandshakeContext.Parse(wireContext);
    if (!parsedContext.Export().AsSpan().SequenceEqual(wireContext))
        throw new Exception("CS-11 public context export/parse was not canonical.");
    var replayStore = new InMemoryAqsCs7ReplayStore();
    if (!replayStore.TryIssue(context)) throw new Exception("CS-11 challenge issue failed.");

    using AqsCs11ClientHandshake client = AqsSessionBootstrap.StartClient(serverAuthSpki, kemSpki, p256Spki, context);
    byte[] serverSignature = AqsCs11ServerHandshake.CreateServerSignature(serverAuth, kemSpki, p256Spki, client.Offer, context);
    using AqsCs11ClientProof proof = client.VerifyServerAndCreateClientProof(serverSignature, clientAuth);
    using AqsCs11ServerAcceptance server = AqsCs11ServerHandshake.Accept(serverKem, serverP256,
        kemSpki, p256Spki, client.Offer, context, clientAuthSpki, proof, replayStore);
    using AqsCs4Session clientSession = client.Complete(server.ServerConfirmation);

    byte[] plaintext = "CS-11 high-parameter authenticated record"u8.ToArray();
    byte[] envelope = clientSession.Encrypt("dek-cs11-v1", plaintext);
    if (envelope.Length < 19 || envelope[12 + 6] != 11)
        throw new Exception("CS-11 framed envelope did not carry its distinct profile marker.");
    byte[] opened = server.Session.Decrypt("dek-cs11-v1", envelope);
    if (!opened.SequenceEqual(plaintext))
        throw new Exception("CS-11 high-parameter authenticated record exchange failed.");

    bool oversizeRecordRejected = false;
    byte[] oversizeRecord = new byte[AqsCs4Session.MaximumRecordPlaintextLength + 1];
    try { _ = clientSession.Encrypt("dek-cs11-v1", oversizeRecord); }
    catch (ArgumentOutOfRangeException) { oversizeRecordRejected = true; }
    if (!oversizeRecordRejected) throw new Exception("CS-11 accepted an oversized plaintext record.");
    CryptographicOperations.ZeroMemory(oversizeRecord);

    bool oversizeAadRejected = false;
    byte[] oversizeAad = new byte[AqsCs4Session.MaximumApplicationAadLength + 1];
    try { _ = clientSession.Encrypt("dek-cs11-v1", ReadOnlySpan<byte>.Empty, oversizeAad); }
    catch (ArgumentOutOfRangeException) { oversizeAadRejected = true; }
    if (!oversizeAadRejected) throw new Exception("CS-11 accepted oversized application AAD.");
    CryptographicOperations.ZeroMemory(oversizeAad);

    bool replayRejected = false;
    try
    {
        using AqsCs11ServerAcceptance _ = AqsCs11ServerHandshake.Accept(serverKem, serverP256,
            kemSpki, p256Spki, client.Offer, context, clientAuthSpki, proof, replayStore);
    }
    catch (CryptographicException) { replayRejected = true; }
    if (!replayRejected) throw new Exception("CS-11 accepted the consumed context a second time.");

    byte[] downgradeOffer = client.Offer.ToArray();
    downgradeOffer[6] = 1;
    bool offerDowngradeRejected = false;
    try { _ = AqsCs11Offer.Import(downgradeOffer); }
    catch (CryptographicException) { offerDowngradeRejected = true; }
    if (!offerDowngradeRejected) throw new Exception("CS-11 accepted a downgraded suite identifier.");

    using MLKem lowerKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768);
#pragma warning disable SYSLIB5006
    byte[] lowerSpki = lowerKem.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    bool lowerParameterRejected = false;
    try { _ = AqsCs11ClientHandshake.Start(serverAuthSpki, lowerSpki, p256Spki, context); }
    catch (CryptographicException) { lowerParameterRejected = true; }
    if (!lowerParameterRejected) throw new Exception("CS-11 accepted ML-KEM-768 under its strict high-parameter suite.");

    using MLDsa lowerSignature = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
#pragma warning disable SYSLIB5006
    byte[] lowerSignatureSpki = lowerSignature.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    bool lowerSignatureRejected = false;
    try { _ = AqsCs11ClientHandshake.Start(lowerSignatureSpki, kemSpki, p256Spki, context); }
    catch (CryptographicException) { lowerSignatureRejected = true; }
    if (!lowerSignatureRejected) throw new Exception("CS-11 accepted ML-DSA-65 under its strict high-parameter suite.");
}

void RunRecordCostBreakdown()
{
    // Splits one-direction sealing of a 64 KiB record into its main costs (median of 7 x 200).
    const int size = 65536, reps = 200, rounds = 7;
    byte[] key = RandomNumberGenerator.GetBytes(32), tag = RandomNumberGenerator.GetBytes(16);
    byte[] h = RandomNumberGenerator.GetBytes(16), input = new byte[size], output = new byte[size];
    byte[] aad = new byte[256], commitKey = RandomNumberGenerator.GetBytes(32), polyOut = new byte[16];
    using Aes aes = AqsEncryptor.CreateAes(key);
    double Median(Action a)
    {
        a();
        var list = new List<double>();
        for (int r = 0; r < rounds; r++)
        {
            var t = System.Diagnostics.Stopwatch.StartNew();
            for (int i = 0; i < reps; i++) a();
            list.Add(t.Elapsed.TotalMilliseconds * 1000 / reps);
        }
        list.Sort();
        return list[rounds / 2];
    }
    double ctr = Median(() => AqsEncryptor.CryptCtr(aes, key, tag, input, output));
    foreach (int batch in new[] { 64, 128, 256 })
        Console.WriteLine($"PROFILE 64KiB aes-ctr batch={batch} us={Median(() => AqsEncryptor.CryptCtr(aes, key, tag, input, output, batch)):F1}");
    double poly = Median(() => AqsEncryptor.Polyval(h, polyOut, aad, input));
    double hmac = Median(() =>
    {
        using var mac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA512, commitKey);
        mac.AppendData(aad); mac.AppendData(input); mac.GetHashAndReset();
    });
    byte[] nonce = RandomNumberGenerator.GetBytes(12);
    double seal = Median(() => new AqsEncryptor().Seal(key, nonce, input, aad));
    Console.WriteLine($"PROFILE 64KiB us: aes-ctr={ctr:F1} polyval({AqsPolyvalClmul.Instruction})={poly:F1} hmac-sha512={hmac:F1} gcm-siv-seal={seal:F1}");
}

void RunAqsCs12RecordComparison()
{
    // Same random traffic keys and transcript for both profiles; alternating rounds; median of 5.
    byte[] c2s = RandomNumberGenerator.GetBytes(32), s2c = RandomNumberGenerator.GetBytes(32), th = RandomNumberGenerator.GetBytes(64);
    byte[] aad = "AQS record comparison v1"u8.ToArray();
    const int rounds = 5, records = 200;
    using (MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024))
    using (ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256))
    using (MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87))
    using (MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87))
    {
#pragma warning disable SYSLIB5006
        byte[] kemSpki = serverKem.ExportSubjectPublicKeyInfo();
        byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] p256Spki = serverP256.ExportSubjectPublicKeyInfo();
        var hs11 = new List<double>();
        var hs12 = new List<double>();
        for (int i = 0; i < 22; i++)
        {
            var ctx = AqsCs7HandshakeContext.Create("bench-client", "bench-server", (ulong)(i + 1));
            var store = new InMemoryAqsCs7ReplayStore();
            store.TryIssue(ctx);
            var t = System.Diagnostics.Stopwatch.StartNew();
            using (var c = AqsSessionBootstrap.StartClient(serverAuthSpki, kemSpki, p256Spki, ctx))
            {
                byte[] sig = AqsCs11ServerHandshake.CreateServerSignature(serverAuth, kemSpki, p256Spki, c.Offer, ctx);
                using var proof = c.VerifyServerAndCreateClientProof(sig, clientAuth);
                using var srv = AqsCs11ServerHandshake.Accept(serverKem, serverP256, kemSpki, p256Spki, c.Offer, ctx, clientAuthSpki, proof, store);
                using var sess = c.Complete(srv.ServerConfirmation);
            }
            if (i >= 2) hs11.Add(t.Elapsed.TotalMilliseconds);
            var ctx12 = AqsCs7HandshakeContext.Create("bench-client", "bench-server", (ulong)(i + 100));
            store.TryIssue(ctx12);
            t.Restart();
            using (var c = AqsCs12ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, ctx12))
            {
                byte[] sig = AqsCs12ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, c.Offer, ctx12);
                using var proof = c.VerifyServerAndCreateClientProof(sig, clientAuth);
                using var srv = AqsCs12ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki, kemSpki, p256Spki, c.Offer, ctx12, clientAuthSpki, proof, store);
                using var sess = c.Complete(srv.ServerConfirmation);
            }
            if (i >= 2) hs12.Add(t.Elapsed.TotalMilliseconds);
        }
        hs11.Sort(); hs12.Sort();
        Console.WriteLine($"BENCH handshake alternating n=20 median_ms CS-11={hs11[10]:F3} CS-12={hs12[10]:F3} min_ms CS-11={hs11[0]:F3} CS-12={hs12[0]:F3}");
    }
    foreach (int size in new[] { 128, 4096, 65536 })
    {
        byte[] message = new byte[size];
        var cs11 = new List<double>();
        var cs12 = new List<double>();
        for (int r = 0; r < rounds + 1; r++)
        {
            using (var a = new AqsCs4Session(new AqsCs3Session(c2s, s2c, th, 1, true, 11)))
            using (var b = new AqsCs4Session(new AqsCs3Session(c2s, s2c, th, 1, false, 11)))
            {
                var t = System.Diagnostics.Stopwatch.StartNew();
                for (int n = 0; n < records; n++) b.Decrypt("k", a.Encrypt("k", message, aad), aad);
                if (r > 0) cs11.Add(t.Elapsed.TotalMilliseconds / records);
            }
            using (var a = new AqsCs12Session(c2s, s2c, th, 1, isClient: true))
            using (var b = new AqsCs12Session(c2s, s2c, th, 1, isClient: false))
            {
                var t = System.Diagnostics.Stopwatch.StartNew();
                for (int n = 0; n < records; n++) b.Decrypt("k", a.Encrypt("k", message, aad), aad);
                if (r > 0) cs12.Add(t.Elapsed.TotalMilliseconds / records);
            }
        }
        cs11.Sort(); cs12.Sort();
        Console.WriteLine($"BENCH record-roundtrip payload={size} rounds={rounds}x{records} median_ms CS-11={cs11[rounds / 2]:F4} CS-12={cs12[rounds / 2]:F4} min_ms CS-11={cs11[0]:F4} CS-12={cs12[0]:F4} polyval={AqsPolyvalClmul.Instruction}");
    }
}

void RunAqsCs11Benchmark()
{
    using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
    using ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
    using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
    byte[] kemSpki = serverKem.ExportSubjectPublicKeyInfo();
    byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
    byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
    byte[] p256Spki = serverP256.ExportSubjectPublicKeyInfo();

    long totalHandshakeTicks = 0;
    const int warmups = 2;
    const int handshakes = 10;
    for (int i = 0; i < warmups + handshakes; i++)
    {
        AqsCs7HandshakeContext context = AqsCs7HandshakeContext.Create("bench-client", "bench-server", (ulong)(i + 1));
        var replayStore = new InMemoryAqsCs7ReplayStore();
        if (!replayStore.TryIssue(context)) throw new Exception("CS-11 benchmark challenge issue failed.");
        var timer = System.Diagnostics.Stopwatch.StartNew();
        using AqsCs11ClientHandshake client = AqsSessionBootstrap.StartClient(serverAuthSpki, kemSpki, p256Spki, context);
        byte[] signature = AqsCs11ServerHandshake.CreateServerSignature(serverAuth, kemSpki, p256Spki, client.Offer, context);
        using AqsCs11ClientProof proof = client.VerifyServerAndCreateClientProof(signature, clientAuth);
        using AqsCs11ServerAcceptance server = AqsCs11ServerHandshake.Accept(serverKem, serverP256,
            kemSpki, p256Spki, client.Offer, context, clientAuthSpki, proof, replayStore);
        using AqsCs4Session clientSession = client.Complete(server.ServerConfirmation);
        timer.Stop();
        if (i >= warmups) totalHandshakeTicks += timer.ElapsedTicks;
        CryptographicOperations.ZeroMemory(signature);
    }

    const int recordsPerSize = 20;
    foreach (int size in new[] { 128, 4096, 65536 })
    {
        AqsCs7HandshakeContext context = AqsCs7HandshakeContext.Create("bench-client", "bench-server", 1000UL + (ulong)size);
        var replayStore = new InMemoryAqsCs7ReplayStore();
        if (!replayStore.TryIssue(context)) throw new Exception("CS-11 benchmark challenge issue failed.");
        using AqsCs11ClientHandshake client = AqsSessionBootstrap.StartClient(serverAuthSpki, kemSpki, p256Spki, context);
        byte[] signature = AqsCs11ServerHandshake.CreateServerSignature(serverAuth, kemSpki, p256Spki, client.Offer, context);
        using AqsCs11ClientProof proof = client.VerifyServerAndCreateClientProof(signature, clientAuth);
        using AqsCs11ServerAcceptance server = AqsCs11ServerHandshake.Accept(serverKem, serverP256,
            kemSpki, p256Spki, client.Offer, context, clientAuthSpki, proof, replayStore);
        using AqsCs4Session clientSession = client.Complete(server.ServerConfirmation);
        byte[] message = new byte[size];
        byte[] aad = "AQS-CS-11 local benchmark v1"u8.ToArray();
        var timer = System.Diagnostics.Stopwatch.StartNew();
        for (int n = 0; n < recordsPerSize; n++)
        {
            byte[] record = clientSession.Encrypt("bench-dek-v1", message, aad);
            byte[] opened = server.Session.Decrypt("bench-dek-v1", record, aad);
            if (opened.Length != message.Length || !opened.AsSpan().SequenceEqual(message)) throw new Exception("CS-11 benchmark record mismatch.");
            CryptographicOperations.ZeroMemory(record);
            CryptographicOperations.ZeroMemory(opened);
        }
        timer.Stop();
        Console.WriteLine($"BENCH AQS-CS-11 payload={size} bytes records={recordsPerSize} total_ms={timer.Elapsed.TotalMilliseconds:F3} avg_ms={(timer.Elapsed.TotalMilliseconds / recordsPerSize):F3}");
        CryptographicOperations.ZeroMemory(signature);
        CryptographicOperations.ZeroMemory(message);
        CryptographicOperations.ZeroMemory(aad);
    }
    Console.WriteLine($"BENCH AQS-CS-11 handshake warmups={warmups} measured={handshakes} avg_ms={1000.0 * totalHandshakeTicks / handshakes / System.Diagnostics.Stopwatch.Frequency:F3}");
    CryptographicOperations.ZeroMemory(kemSpki);
    CryptographicOperations.ZeroMemory(serverAuthSpki);
    CryptographicOperations.ZeroMemory(clientAuthSpki);
    CryptographicOperations.ZeroMemory(p256Spki);
}

// CS-21 against CS-20: isolates the two changes CS-21 makes, namely the composite identity and the move from
// SLH-DSA-SHAKE-256f to SLH-DSA-SHA2-256f. Both signatures stay mandatory, so this is not a security trade.
void RunAqsCs21Comparison()
{
#pragma warning disable SYSLIB5006
    if (!MLKem.IsSupported || !MLDsa.IsSupported || !CompositeMLDsa.IsSupported)
    { Console.WriteLine("BENCH CS-21 skipped: no provider."); return; }
    using MLDsa bareAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
    byte[] bareSpki = bareAuth.ExportSubjectPublicKeyInfo();
    using CompositeMLDsa serverComposite = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
    using CompositeMLDsa clientComposite = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
    byte[] serverCompositeSpki = serverComposite.ExportSubjectPublicKeyInfo();
    byte[] clientCompositeSpki = clientComposite.ExportSubjectPublicKeyInfo();

    AqsCs20SlhDsaKey mk20() => AqsCs20SlhDsaBcl.IsSupported ? AqsCs20SlhDsaBcl.GenerateKey() : AqsCs20SlhDsaBouncyCastle.GenerateKey();
    AqsCs21SlhDsaKey mk21() => AqsCs21SlhDsaBcl.IsSupported ? AqsCs21SlhDsaBcl.GenerateKey() : AqsCs21SlhDsaBouncyCastle.GenerateKey();
    AqsCs20SlhDsaVerifier v20 = AqsCs20SlhDsaBcl.IsSupported ? AqsCs20SlhDsaBcl.Verifier : AqsCs20SlhDsaBouncyCastle.Verifier;
    AqsCs21SlhDsaVerifier v21 = AqsCs21SlhDsaBcl.IsSupported ? AqsCs21SlhDsaBcl.Verifier : AqsCs21SlhDsaBouncyCastle.Verifier;
    string engine = AqsCs21SlhDsaBcl.IsSupported ? "platform backend" : "BouncyCastle adapter";

    using AqsCs20SlhDsaKey serverSlh20 = mk20();
    using AqsCs20SlhDsaKey clientSlh20 = mk20();
    using AqsCs21SlhDsaKey serverSlh21 = mk21();
    using AqsCs21SlhDsaKey clientSlh21 = mk21();
#pragma warning restore SYSLIB5006

    // Isolated signing cost of the two FIPS 205 parameter sets, warm.
    var sw = new System.Diagnostics.Stopwatch();
    byte[] probe = new byte[64];
    for (int i = 0; i < 3; i++) { serverSlh20.SignData(probe, "warm"u8); serverSlh21.SignData(probe, "warm"u8); }
    sw.Restart(); serverSlh20.SignData(probe, "warm"u8); double sign20 = sw.Elapsed.TotalMilliseconds;
    sw.Restart(); serverSlh21.SignData(probe, "warm"u8); double sign21 = sw.Elapsed.TotalMilliseconds;

    byte[] id20 = AqsCs20Identity.Encode(bareSpki, serverSlh20.PublicKey);
    byte[] cid20 = AqsCs20Identity.Encode(bareSpki, clientSlh20.PublicKey);
    byte[] id21 = AqsCs21Identity.Encode(serverCompositeSpki, serverSlh21.PublicKey);
    byte[] cid21 = AqsCs21Identity.Encode(clientCompositeSpki, clientSlh21.PublicKey);

    List<double> t20 = [], t21 = [];
    int resp20 = 0, resp21 = 0, id20Len = id20.Length, id21Len = id21.Length;
    for (int i = 0; i < 11; i++)
    {
        var c20 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(41000 + i));
        var st20 = new InMemoryAqsCs7ReplayStore(); st20.TryIssue(c20);
        sw.Restart();
        using (var c = AqsCs20ClientHandshake.Start(id20, cid20, c20))
        using (var srv = AqsCs20ServerHandshake.Respond(bareAuth, serverSlh20, v20, cid20, c.Offer, c20))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, bareAuth, clientSlh20, v20);
            using var acc = srv.Accept(proof, st20);
            using var cs = c.Complete(acc.ServerConfirmation);
            resp20 = srv.Response.Length;
        }
        if (i > 0) t20.Add(sw.Elapsed.TotalMilliseconds);

        var c21 = AqsCs7HandshakeContext.Create("client.example", "server.example", (ulong)(41500 + i));
        var st21 = new InMemoryAqsCs7ReplayStore(); st21.TryIssue(c21);
        sw.Restart();
        using (var c = AqsCs21ClientHandshake.Start(id21, cid21, c21))
        using (var srv = AqsCs21ServerHandshake.Respond(serverComposite, serverSlh21, v21, cid21, c.Offer, c21))
        {
            using var proof = c.VerifyServerAndCreateClientProof(srv.Response, clientComposite, clientSlh21, v21);
            using var acc = srv.Accept(proof, st21);
            using var cs = c.Complete(acc.ServerConfirmation);
            resp21 = srv.Response.Length;
        }
        if (i > 0) t21.Add(sw.Elapsed.TotalMilliseconds);
    }
    t20.Sort(); t21.Sort();
    double m20 = t20[t20.Count / 2], m21 = t21[t21.Count / 2];
    Console.WriteLine($"BENCH CS-20 vs CS-21 (n={t20.Count}, SLH-DSA engine: {engine})");
    Console.WriteLine($"  SLH-DSA sign, isolated : SHAKE-256f {sign20:F2} ms | SHA2-256f {sign21:F2} ms | {sign20 / sign21:F2}x faster");
    Console.WriteLine($"  handshake median       : CS-20 {m20:F3} ms | CS-21 {m21:F3} ms | {m20 / m21:F2}x");
    Console.WriteLine($"  response bytes         : CS-20 {resp20} | CS-21 {resp21} (+{resp21 - resp20})");
    Console.WriteLine($"  identity bytes         : CS-20 {id20Len} | CS-21 {id21Len} (+{id21Len - id20Len})");
}


// Profiles the classical-DH cost inside a CS-18 handshake, and tests whether that cost is CNG object churn
// (it is not) or the curve arithmetic itself (it mostly is). Variant B is the hypothesis test: reusing the
// importer instances is what "cut the handle churn" would mean, and it saves nothing. Variant D is the floor
// no managed caller can get under. The X448 rows are what CS-17 pays for the same role.
void RunAqsP256Profile()
{
    const int N = 200;
    static double Median(Action act, int n)
    {
        for (int i = 0; i < 30; i++) act();
        double[] t = new double[n];
        for (int i = 0; i < n; i++)
        {
            long s = System.Diagnostics.Stopwatch.GetTimestamp();
            act();
            t[i] = (System.Diagnostics.Stopwatch.GetTimestamp() - s) * 1000.0 / System.Diagnostics.Stopwatch.Frequency;
        }
        Array.Sort(t);
        return t[n / 2];
    }
    static void Row(string label, double ms) => Console.WriteLine($"  {label,-50} {ms,8:F3} ms");

    ECCurve curve = ECCurve.NamedCurves.nistP256;
    using ECDiffieHellman fixedKey = ECDiffieHellman.Create(curve);
    byte[] fixedSpki = fixedKey.ExportSubjectPublicKeyInfo();
    using ECDiffieHellman peer = ECDiffieHellman.Create(curve);
    ECDiffieHellmanPublicKey peerPub = peer.PublicKey;

    Console.WriteLine("BENCH CS-18 classical DH profile (CNG P-256), medians over n=" + N);
    Console.WriteLine(" per primitive operation:");
    Row("Create(nistP256) [keygen]", Median(() => { using var k = ECDiffieHellman.Create(curve); }, N));
    Row("ExportSPKI [existing key]", Median(() => fixedKey.ExportSubjectPublicKeyInfo(), N));
    Row("Create() + ImportSPKI", Median(() => { using var k = ECDiffieHellman.Create(); k.ImportSubjectPublicKeyInfo(fixedSpki, out _); }, N));
    Row(".PublicKey [property access]", Median(() => { var p = fixedKey.PublicKey; }, N));
    Row("DeriveRawSecretAgreement", Median(() => fixedKey.DeriveRawSecretAgreement(peerPub), N));

    Console.WriteLine(" one handshake's worth (2 keygen, 2 import, 2 export, 2 agreement):");
    Row("A current: 4 objects, SPKI per peer key", Median(() =>
    {
        using var cEph = ECDiffieHellman.Create(curve);
        byte[] cSpki = cEph.ExportSubjectPublicKeyInfo();
        using var sImp = ECDiffieHellman.Create(); sImp.ImportSubjectPublicKeyInfo(cSpki, out _);
        using var sEph = ECDiffieHellman.Create(curve);
        byte[] sSpki = sEph.ExportSubjectPublicKeyInfo();
        sEph.DeriveRawSecretAgreement(sImp.PublicKey);
        using var cImp = ECDiffieHellman.Create(); cImp.ImportSubjectPublicKeyInfo(sSpki, out _);
        cEph.DeriveRawSecretAgreement(cImp.PublicKey);
    }, N));

    using ECDiffieHellman impA = ECDiffieHellman.Create(curve);
    using ECDiffieHellman impB = ECDiffieHellman.Create(curve);
    Row("B reuse importers, wire unchanged", Median(() =>
    {
        using var cEph = ECDiffieHellman.Create(curve);
        byte[] cSpki = cEph.ExportSubjectPublicKeyInfo();
        impA.ImportSubjectPublicKeyInfo(cSpki, out _);
        using var sEph = ECDiffieHellman.Create(curve);
        byte[] sSpki = sEph.ExportSubjectPublicKeyInfo();
        sEph.DeriveRawSecretAgreement(impA.PublicKey);
        impB.ImportSubjectPublicKeyInfo(sSpki, out _);
        cEph.DeriveRawSecretAgreement(impB.PublicKey);
    }, N));

    Row("C raw point + ImportParameters (wire CHANGES)", Median(() =>
    {
        using var cEph = ECDiffieHellman.Create(curve);
        ECParameters cp = cEph.ExportParameters(false);
        using var sImp = ECDiffieHellman.Create(new ECParameters { Curve = curve, Q = cp.Q });
        using var sEph = ECDiffieHellman.Create(curve);
        ECParameters sp = sEph.ExportParameters(false);
        sEph.DeriveRawSecretAgreement(sImp.PublicKey);
        using var cImp = ECDiffieHellman.Create(new ECParameters { Curve = curve, Q = sp.Q });
        cEph.DeriveRawSecretAgreement(cImp.PublicKey);
    }, N));

    Row("D floor: 2 keygen + 2 derive, no marshalling", Median(() =>
    {
        using var a = ECDiffieHellman.Create(curve);
        using var b = ECDiffieHellman.Create(curve);
        a.DeriveRawSecretAgreement(peerPub);
        b.DeriveRawSecretAgreement(peerPub);
    }, N));

    Console.WriteLine(" every named curve the BCL offers, keygen+export (fastest wins; none is Montgomery):");
    foreach (System.Reflection.PropertyInfo p in typeof(ECCurve.NamedCurves)
        .GetProperties(System.Reflection.BindingFlags.Public | System.Reflection.BindingFlags.Static))
    {
        ECCurve c;
        try { c = (ECCurve)p.GetValue(null)!; } catch { continue; }
        try { Row(p.Name, Median(() => { using var k = ECDiffieHellman.Create(c); k.ExportSubjectPublicKeyInfo(); }, 60)); }
        catch (Exception e) { Console.WriteLine($"  {p.Name,-50} unavailable ({e.GetType().Name})"); }
    }

    Console.WriteLine(" BouncyCastle X448, the same role in CS-17:");
    var rng = new Org.BouncyCastle.Security.SecureRandom();
    var xg = new Org.BouncyCastle.Crypto.Generators.X448KeyPairGenerator();
    xg.Init(new Org.BouncyCastle.Crypto.Parameters.X448KeyGenerationParameters(rng));
    var xa = xg.GenerateKeyPair();
    var xb = xg.GenerateKeyPair();
    byte[] xout = new byte[56];
    Row("X448 GenerateKeyPair [keygen]", Median(() => xg.GenerateKeyPair(), N));
    Row("X448Agreement.CalculateAgreement", Median(() =>
    {
        var ag = new Org.BouncyCastle.Crypto.Agreement.X448Agreement();
        ag.Init(xa.Private);
        ag.CalculateAgreement(xb.Public, xout, 0);
    }, N));
}


sealed class InMemoryAqsCs7ReplayStore : IAqsCs7ReplayStore
{
    private readonly object _sync = new();
    private readonly Dictionary<string, byte[]> _issued = new(StringComparer.Ordinal);
    private readonly HashSet<string> _consumed = new(StringComparer.Ordinal);

    internal int Count { get { lock (_sync) return _consumed.Count; } }

    public bool TryIssue(AqsCs7HandshakeContext context)
    {
        if (context.ExpiresAtUtc <= DateTimeOffset.UtcNow) return false;
        string key = Convert.ToHexString(context.Challenge);
        byte[] canonical = context.ToProtocolContext();
        lock (_sync)
        {
            if (_issued.ContainsKey(key))
            {
                CryptographicOperations.ZeroMemory(canonical);
                return false;
            }
            _issued.Add(key, canonical);
            return true;
        }
    }

    public bool TryConsume(AqsCs7HandshakeContext context)
    {
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;
        if (nowUtc < context.IssuedAtUtc.AddSeconds(-30) || nowUtc >= context.ExpiresAtUtc) return false;
        string key = Convert.ToHexString(context.Challenge);
        byte[] canonical = context.ToProtocolContext();
        lock (_sync)
        {
            bool exactIssued = _issued.TryGetValue(key, out byte[]? issued) &&
                CryptographicOperations.FixedTimeEquals(canonical, issued);
            CryptographicOperations.ZeroMemory(canonical);
            return exactIssued && _consumed.Add(key);
        }
    }
}
