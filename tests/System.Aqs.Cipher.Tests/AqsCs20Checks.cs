// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-20 checks. Reference vectors for the three combiner modes, then the three gaps this profile closes:
/// Gap A the X448 agreement replacing P-256, Gap B the KMAC-256 and SHA3-512 key schedule replacing HMAC-SHA-2,
/// and Gap C the HQC-256 second KEM, so a single Module-LWE advance no longer takes the whole handshake.
/// </summary>
internal static class AqsCs20Checks
{
    /// <summary>The FIPS 205 context CS-20 signs under; mirrored here so the engine check can use it.</summary>
    internal static class AqsCs20SlhDsaBclProbe { internal static ReadOnlySpan<byte> Context => "AQS-CS-20 SLH-DSA-SHAKE-256f v1"u8; }

    /// <summary>
    /// CS-20's normative engine is System.Security.Cryptography.SlhDsa. Where the platform provides a backend
    /// the suite drives the handshake with that engine, so the shipped path is what gets covered; where it does
    /// not, it falls back to the BouncyCastle adapter so the protocol logic is still exercised rather than
    /// skipped. Which one ran is printed, so the evidence is never ambiguous.
    /// </summary>
    private static bool UsePlatformEngine => AqsCs20SlhDsaBcl.IsSupported;

    private static AqsCs20SlhDsaKey NewSlhDsaKey()
        => UsePlatformEngine ? AqsCs20SlhDsaBcl.GenerateKey() : AqsCs20SlhDsaBouncyCastle.GenerateKey();

    private static AqsCs20SlhDsaVerifier SlhDsaVerifier
        => UsePlatformEngine ? AqsCs20SlhDsaBcl.Verifier : AqsCs20SlhDsaBouncyCastle.Verifier;

    internal static string EngineName => UsePlatformEngine
        ? "System.Security.Cryptography.SlhDsa (platform backend)"
        : "BouncyCastle adapter (no platform SLH-DSA backend on this host)";

    private const ulong Epoch = 20;
    private const ulong ChainIndex = 7;
    private const string Context = "41515337010000000000000014000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string V_chain_id = "6016cabf03e29b999f0c1cf15c56f663";
    private const string V_m1_salt_keyed_term = "e1cf1e5effd350579532c4607338d1320d821bc88cc14c92df382efc699c7882b0f8e1a294ad88297d27b6ab04dc057244cbca47bf1ce06bd5ee216c09faa53a";
    private const string V_m1_secret_keyed_term = "00948dded1ddbeb7651065e86c6897a6a9ab24e2efca97b6fd97e97ae7e9cc4e52a602a7d537cf823e04a32dd07573e98cde286817ce796446fcbbfc9b0c9a5c";
    private const string V_m1_dual_extract_prk = "e15b93802e0eeee0f022a1881f504694a4293f2a630bdb2422afc7868e75b4cce25ee305419a47ab43231586d4a9769bc815e22fa8d2990f93129a9092f63f66";
    private const string V_bootstrap_transcript = "7a2b40cb2970fab1d7e002bff30663beabda545a2662b1e35cce82ab4ab8d519e45a4c558347dab33b3e796747c4d7e5c4facb46c20c36918b447825fd757475";
    private const string V_bootstrap_client_to_server = "67f6a202df8d19a3f31666e4c6810ba6c2be4b173fd21c1e8108974517baaaab";
    private const string V_bootstrap_server_to_client = "c180842f8e8c71e8f95ee2e65ace8bf17ed4a517fb862115c7b0f37c83bf6cd4";
    private const string V_bootstrap_client_confirm = "4eb075643ba9413b192dd8450a815f5bf1c76e57cb55400bf3170449705731bb";
    private const string V_bootstrap_server_confirm = "f21ecea8717f453a5bd384b8821b4d3cc85a0e45e4774c0f4bdbd19ad3606855";
    private const string V_bootstrap_root = "a4fcac45e1ca7b78076fd1a54f697e2eb97383faf7de953694928fa6959dd703d5b6157de627bb503fcf3cd0ef928043f09468284830a11b835c2b3c1aea1be8";
    private const string V_bootstrap_exporter = "88968ce019a58fdfd0328ec59c4ac1cd4b6c92b60bcd77f53f6d39c6d821f6bf4a56d84f4399de0cf8033d7f14344399592bb051e48d58dcabb328f1f0cfaff1";
    private const string V_bootstrap_continuity = "0fff19b9f0ad4c51e810f1fb803c8ad259863f45342c5fd0b1558a4f8e42ff2e";
    private const string V_bootstrap_client_confirmation = "1dffee5c7f8fe51c3de970c97da5b232e589ce3923fdb333225c23ed6c8c7731";
    private const string V_bootstrap_server_confirmation = "92bc677101592067b53f411aaf4fe29c600e1ad83b61bc068c3d43c6bbb3b111";
    private const string V_bootstrap_export_test_32 = "4227dd59173dd6e61cfb94b65d0db279dcd10e9f4ebeb537ea6edd216bd8e1c4";
    private const string V_chain_transcript = "01aec2ad85ea1e919e1f7e7908bc3dda2b5541e6718836c573ddec89a64147072b85b241a3fb0775d588bc992510a2c49a3896d43520b59ad12cc825e82837ff";
    private const string V_chain_client_to_server = "c44d8522583b7aedf0ec307db83d006ccd0b0ca9d6f9fdd22b4a55cda3da7bce";
    private const string V_chain_server_to_client = "4d59b9e3bf363d6e9f518f19c130284d2e68fe33cdd21fee1e5848e627053d7e";
    private const string V_chain_client_confirm = "349b880a83a7ecb494ad0229186d490cda7606cd9ed31ea15ef733be55e0e8cf";
    private const string V_chain_server_confirm = "204d3f0aa09b91961fc6d9250cc12808e735d7fff29410a1904d0dfedfa23f71";
    private const string V_chain_root = "05a4454bb201e5859e64732d0c095d4b4954cb75182850e12ab11200538f371e275af15d4d51bc39b176b5b4e22c25a5bc21e8f612c31c36980ccce2aa1eb8ce";
    private const string V_chain_exporter = "ab5b72a9dd4fa1f08f9fd87a8d0deefd754d3fdef819c092a49c67970f280a56e09da8f66a7cfe45e34da1a98beee31685e82653706b1f768958166d08f11953";
    private const string V_chain_continuity = "adb6620b67197c801a6e993b6de88cb88af5c205f37824b3948a15304de84df8";
    private const string V_chain_client_confirmation = "4fdb19842ce31acad3cdd6f2476d75c864a3151b773de9424d53f18fb77c4d2e";
    private const string V_chain_server_confirmation = "58cf82519310fd4bdea50c59d75c158f2a768a3260d29cea7e22e1e10674fd16";
    private const string V_chain_export_test_32 = "a6e793463d1e96fac10bc482f35660e8d6ef037868d3549977cc8e0f5b2f878f";
    private const string V_chain_chain_binder = "5a03827231139f1fac2d7d45ab10e68ca392ea29fec4db5d449f48692b7505ef";
    private const string V_chainpsk_transcript = "3014cbe57d90c85934b1dfb21731c4d14b12dfb7f7815dff00c8c067dc4cfc63279eb3563039707c8bbbd85499c5049730e873fb9289f183ee98b20b501cf3da";
    private const string V_chainpsk_client_to_server = "c2f59f1564678a379777e7d1c9115e1366c497f190132da0e99e6cd946ed83e0";
    private const string V_chainpsk_server_to_client = "dfa06bbe5708425ca330766f3faccb1aba2e7ee3d739d2fd2dffc108b916ee42";
    private const string V_chainpsk_client_confirm = "ec4e82aeca82dd8d2d742c38b751e8f200fe56884ac80ea24697f795bade505b";
    private const string V_chainpsk_server_confirm = "310363afbe717d82769312a8ca0502c49d8bd5ec8e2c495a177a0d964960cd82";
    private const string V_chainpsk_root = "f5956fa16230c9818cca5d3b50753e05f97acaa7abc4ea0ca121b9484dce2fd6983e6f5d3c5f0f74d18472e5827019d76f3dd33ca0ad6181d92abce6abfa43c9";
    private const string V_chainpsk_exporter = "75d567a5ab4fd515eb75501dfa0eafd70b9fd71a48ef83d0a2067a3085e4d2f4c55c910426b7b9c98c03cb4e13a911bb28075c5ba5d4d846545081903f24b0d9";
    private const string V_chainpsk_continuity = "24dabfe9566072693201e7b78cc09f46c52c15a9f07a7e9c0b6ad8331271cea9";
    private const string V_chainpsk_client_confirmation = "3352ee3c9ba9ab445c0b51baa3841401227ebc195ac7be5169ce39c4abae51e8";
    private const string V_chainpsk_server_confirmation = "769b94104c765199fa5626e5c5383f0b9cf41f456ee46ece5f42bd025eba562c";
    private const string V_chainpsk_export_test_32 = "468593c5a98350027537e96f50763deb0de5a56115b75d84a678b58d83f88d57";
    private const string V_chainpsk_chain_binder = "283f8f855edafe21117998421ae34a9ffbeeef825d58e64d55dd2db61d9e6973";
    private const string V_chainpsk_phase1_root = "f3c9f9b77f13a609f02cbc1367431228f89e7bb9e9ffd330f5143507cc1b335c44135431fe7c7dfbaf20d8e7538b8aaf3f1a8aff6e211cf3833d96f7d92d3104";
    private const string V_chainpsk_phase1_client_to_server = "fac25f399973b8478e27c150cc0a757811d7baad1ce5efa34528270b84def0c1";

    private const string V_server_share_sha512 = "6870b8e734ca60fa6f3ac659c42b3fa8e7ca362e8479df43256fd5f894e28fd32d6253398dd3672b084abfc6d977bdf74bfd0a67553120006bd1aaf85b306970";
    private const string V_bootstrap_offer_sha512 = "a119365c74abbddc32c51259856c3fe02daa6dd158d32a281e42d84572729b4ed90caca8769a90614660df446f9093b8ef781b5e73f619a2727685dc1b63535d";
    private const string V_chain_offer_sha512 = "2ea6f6bafb16448bafde98a7621d656678356bcd9b07486a8b23fa437129d2584b52f39c7b059378e95f0f5f12c48a1424f404e3cbc300c01caba11a9aeaac69";
    private const string V_chainpsk_offer_sha512 = "6a8c26e7de3cb915a8aef3d18518d91d508f2e2f7793799b5a0ebb2a5dfcd71a15b0328752b3aba75f1a9d56bb92567ba006b91af6e4c19b14ae2291192d43a8";
    private static readonly Dictionary<string, string> Vectors = new()
    {
        ["server_share_sha512"] = V_server_share_sha512,
        ["bootstrap_offer_sha512"] = V_bootstrap_offer_sha512,
        ["chain_offer_sha512"] = V_chain_offer_sha512,
        ["chainpsk_offer_sha512"] = V_chainpsk_offer_sha512,
        ["chain_id"] = V_chain_id,
        ["m1_salt_keyed_term"] = V_m1_salt_keyed_term,
        ["m1_secret_keyed_term"] = V_m1_secret_keyed_term,
        ["m1_dual_extract_prk"] = V_m1_dual_extract_prk,
        ["bootstrap_transcript"] = V_bootstrap_transcript,
        ["bootstrap_client_to_server"] = V_bootstrap_client_to_server,
        ["bootstrap_server_to_client"] = V_bootstrap_server_to_client,
        ["bootstrap_client_confirm"] = V_bootstrap_client_confirm,
        ["bootstrap_server_confirm"] = V_bootstrap_server_confirm,
        ["bootstrap_root"] = V_bootstrap_root,
        ["bootstrap_exporter"] = V_bootstrap_exporter,
        ["bootstrap_continuity"] = V_bootstrap_continuity,
        ["bootstrap_client_confirmation"] = V_bootstrap_client_confirmation,
        ["bootstrap_server_confirmation"] = V_bootstrap_server_confirmation,
        ["bootstrap_export_test_32"] = V_bootstrap_export_test_32,
        ["chain_transcript"] = V_chain_transcript,
        ["chain_client_to_server"] = V_chain_client_to_server,
        ["chain_server_to_client"] = V_chain_server_to_client,
        ["chain_client_confirm"] = V_chain_client_confirm,
        ["chain_server_confirm"] = V_chain_server_confirm,
        ["chain_root"] = V_chain_root,
        ["chain_exporter"] = V_chain_exporter,
        ["chain_continuity"] = V_chain_continuity,
        ["chain_client_confirmation"] = V_chain_client_confirmation,
        ["chain_server_confirmation"] = V_chain_server_confirmation,
        ["chain_export_test_32"] = V_chain_export_test_32,
        ["chain_chain_binder"] = V_chain_chain_binder,
        ["chainpsk_transcript"] = V_chainpsk_transcript,
        ["chainpsk_client_to_server"] = V_chainpsk_client_to_server,
        ["chainpsk_server_to_client"] = V_chainpsk_server_to_client,
        ["chainpsk_client_confirm"] = V_chainpsk_client_confirm,
        ["chainpsk_server_confirm"] = V_chainpsk_server_confirm,
        ["chainpsk_root"] = V_chainpsk_root,
        ["chainpsk_exporter"] = V_chainpsk_exporter,
        ["chainpsk_continuity"] = V_chainpsk_continuity,
        ["chainpsk_client_confirmation"] = V_chainpsk_client_confirmation,
        ["chainpsk_server_confirmation"] = V_chainpsk_server_confirmation,
        ["chainpsk_export_test_32"] = V_chainpsk_export_test_32,
        ["chainpsk_chain_binder"] = V_chainpsk_chain_binder,
        ["chainpsk_phase1_root"] = V_chainpsk_phase1_root,
        ["chainpsk_phase1_client_to_server"] = V_chainpsk_phase1_client_to_server,
    };

    private static string Get(string name) => Vectors[name];

    /// <summary>
    /// The CS-20 key schedule against the independent Python reference. The reference implements Keccak-f[1600],
    /// cSHAKE256 and KMAC256 from FIPS 202 and SP 800-185 rather than calling .NET, and its KMAC agrees with
    /// .NET's Kmac256 on SP 800-185 Sample 4, so this is a genuine cross-implementation check and not a tautology.
    /// ss_hqc and ss_x448 are fixed inputs here exactly as ss_kem always was: these vectors pin the transcript
    /// and the schedule, not the KEMs.
    /// </summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] serverMldsa = AqsCs20Identity.Encode(Pattern(2614, 3, 2), Pattern(64, 7, 1));
        byte[] clientMldsa = AqsCs20Identity.Encode(Pattern(2614, 5, 4), Pattern(64, 9, 6));
        byte[] clientX448 = Pattern(56, 13, 5), serverX448 = Pattern(56, 11, 3);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] hqcPk = Pattern(7237, 37, 13), hqcCt = Pattern(14421, 41, 17);
        byte[] share = AqsCs20ServerShare.Build(serverX448, ct, hqcCt);
        Expect(SHA512.HashData(share), V_server_share_sha512, "server share encoding");
        byte[] ssKem = Sequence(0x40), ssHqc = Sequence(0xE0), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] ssX448 = Pattern(56, 7, 1);
        byte[] zero = new byte[32];

        byte[] chainId = AqsCs20ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);
        Expect(chainId, V_chain_id, "chain identifier");

        (string Mode, byte[] PskId, byte[] Psk, byte[] Chain, ulong Index)[] modes =
        [
            ("bootstrap", [], zero, zero, 0),
            ("chain", [], zero, chain, ChainIndex),
            ("chainpsk", "psk-1"u8.ToArray(), psk, chain, ChainIndex),
        ];
        foreach (var (mode, pskId, pskKey, chainKey, index) in modes)
        {
            byte[] binder = index == 0
                ? []
                : AqsCs20KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientX448, hqcPk, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs20Offer.Build(clientX448, ek, hqcPk, pskId, index, binder);
            Expect(SHA512.HashData(offer), Get($"{mode}_offer_sha512"), $"{mode} offer encoding");
            byte[] th = AqsCs20KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs20KeySchedule.Derive(ssKem, ssHqc, ssX448, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs20KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs20KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs20Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                AqsCs20KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase 1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase 1 client-to-server");
            }
        }

        // M1 term by term, so the XOR composition is checked and not only its output.
        byte[] ikm = [.. ssKem, .. ssHqc, .. ssX448, .. psk, .. chain];
        Require(ikm.Length == 184, "CS-20 IKM is 184 bytes: 32 ML-KEM + 32 HQC + 56 X448 + 32 PSK + 32 chain");
        byte[] thDemo = Convert.FromHexString(V_chainpsk_transcript);
        byte[] saltKeyed = Kmac256.HashData(thDemo, ikm, 64, "AQS-CS-20 extract v1"u8);
        byte[] secretKeyed = Kmac256.HashData(ikm, thDemo, 64, "AQS-CS-20 dual extract v1"u8);
        Expect(saltKeyed, V_m1_salt_keyed_term, "M1 salt-keyed term");
        Expect(secretKeyed, V_m1_secret_keyed_term, "M1 secret-keyed term");
        byte[] xor = new byte[64];
        for (int i = 0; i < 64; i++) xor[i] = (byte)(saltKeyed[i] ^ secretKeyed[i]);
        Expect(xor, V_m1_dual_extract_prk, "M1 XOR of the two terms");
        Expect(AqsCs20KeySchedule.Extract(ikm, thDemo), V_m1_dual_extract_prk, "M1 Extract matches the XOR");
    }

    /// <summary>
    /// Gap B: the schedule uses KMAC-256 and SHA3-512, with no SHA-2 anywhere above the record AEAD. Checked by
    /// recomputing each step with the platform primitive directly, so a silent reversion to HMAC-SHA-512 fails.
    /// </summary>
    internal static void Sha3KeySchedule()
    {
        Require(SHA3_512.IsSupported && Kmac256.IsSupported, "this platform provides SHA-3 and KMAC");
        byte[] context = Convert.FromHexString(Context);
        byte[] serverMldsa = AqsCs20Identity.Encode(Pattern(2614, 3, 2), Pattern(64, 7, 1));
        byte[] clientMldsa = AqsCs20Identity.Encode(Pattern(2614, 5, 4), Pattern(64, 9, 6));
        byte[] offer = AqsCs20Offer.Build(Pattern(56, 13, 5),
            Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3), Pattern(7237, 37, 13), [], 0, []);
        byte[] share = AqsCs20ServerShare.Build(Pattern(56, 11, 3),
            Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11), Pattern(14421, 41, 17));
        byte[] th = AqsCs20KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);

        // The transcript is SHA3-512 of the domain and the length-prefixed fields, not SHA-512.
        using (IncrementalHash sha3 = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            sha3.AppendData("AQS-CS-20 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 SLH-DSA-SHAKE-256f PSK continuity dual-extract KMAC v1"u8);
            foreach (byte[] part in new[] { context, serverMldsa, clientMldsa, offer, share })
            {
                byte[] length = new byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(length, (uint)part.Length);
                sha3.AppendData(length);
                sha3.AppendData(part);
            }
            Require(sha3.GetHashAndReset().AsSpan().SequenceEqual(th), "transcript is SHA3-512");
        }
        using (IncrementalHash sha2 = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
        {
            sha2.AppendData(th);
            Require(!sha2.GetHashAndReset().AsSpan().SequenceEqual(th), "transcript is not a SHA-512 of itself");
        }

        // Every expanded key is KMAC256(PRK, epoch, len, customization): no HKDF counter byte, no truncation.
        byte[] ikm = new byte[184];
        RandomNumberGenerator.Fill(ikm);
        byte[] prk = AqsCs20KeySchedule.Extract(ikm, th);
        var derived = AqsCs20KeySchedule.Derive(ikm.AsSpan(0, 32), ikm.AsSpan(32, 32), ikm.AsSpan(64, 56),
            ikm.AsSpan(120, 32), ikm.AsSpan(152, 32), th, Epoch, out byte[] root, out byte[] exporter, out _);
        byte[] epochBytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(epochBytes, Epoch);
        Require(Kmac256.HashData(prk, epochBytes, 32, "AQS-CS-20 client-to-server"u8).AsSpan().SequenceEqual(derived.C2S),
            "client-to-server key is KMAC256(PRK, epoch, 32, label)");
        Require(Kmac256.HashData(prk, epochBytes, 64, "AQS-CS-20 root"u8).AsSpan().SequenceEqual(root),
            "root key is KMAC256(PRK, epoch, 64, label)");
        Require(!HMACSHA512.HashData(th, ikm).AsSpan().SequenceEqual(prk), "PRK is not the CS-16 HMAC-SHA-512 extract");
        CryptographicOperations.ZeroMemory(exporter);
    }

    // The X448 and HQC-256 provider checks live in AqsCs17Checks: CS-20 reuses those exact adapters
    // rather than cloning them, so duplicating the known-answer tests here would add no coverage.

    /// <summary>
    /// End-to-end CS-20. The SLH-DSA engine here is the BouncyCastle adapter, because this host has no backend
    /// for System.Security.Cryptography.SlhDsa, which is the engine CS-20 uses in production. What the adapter
    /// lets the suite cover is the protocol: paired identities bound into the transcript, both signatures
    /// verified independently, the wire layout, and refusal of single-signature peers.
    /// </summary>
    internal static void Handshake()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverMldsaSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientMldsaSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using AqsCs20SlhDsaKey serverSlh = NewSlhDsaKey();
        using AqsCs20SlhDsaKey clientSlh = NewSlhDsaKey();
        AqsCs20SlhDsaVerifier verifier = SlhDsaVerifier;

        Require(serverSlh.PublicKey.Length == AqsCs20SlhDsaBcl.PublicKeySize,
            "the SLH-DSA public key is 64 bytes, as FIPS 205 Table 2 gives for SHAKE-256f");

        byte[] serverId = AqsCs20Identity.Encode(serverMldsaSpki, serverSlh.PublicKey);
        byte[] clientId = AqsCs20Identity.Encode(clientMldsaSpki, clientSlh.PublicKey);
        using var clientChain = new AqsCs20ContinuityChain(serverId, clientId);
        using var serverChain = new AqsCs20ContinuityChain(serverId, clientId);

        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 20);
        var store = new InMemoryAqsCs7ReplayStore();
        store.TryIssue(ctx);
        using var client = AqsCs20ClientHandshake.Start(serverId, clientId, ctx, clientChain);
        Require(client.Offer[6] == 20, "the offer carries profile marker 20");
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH20"u8), "the offer is an AQH20 message");

        using var server = AqsCs20ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, client.Offer, ctx, serverChain);
        // 13-byte header + X448 point + ML-KEM ciphertext + HQC ciphertext, then both fixed-length signatures.
        int expectedResponse = 13 + 56 + MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes + 14421
            + MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes + AqsCs20SlhDsaBcl.SignatureSize;
        Require(server.Response.Length == expectedResponse,
            $"the response is {expectedResponse} bytes: share plus an ML-DSA-87 and an SLH-DSA signature");
        using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth, clientSlh, verifier);
        Require(proof.SlhDsaSignature.Length == AqsCs20SlhDsaBcl.SignatureSize,
            "the client proof carries a 49856-byte SLH-DSA signature, as FIPS 205 Table 2 gives");
        using var accepted = server.Accept(proof, store);
        using var clientSession = client.Complete(accepted.ServerConfirmation);
        using var serverSession = accepted.Session;

        byte[] record = clientSession.Encrypt("kid-1", "cs20 hello"u8, "aad"u8);
        Require(System.Text.Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", record, "aad"u8)) == "cs20 hello",
            "a CS-20 record opens with the right key and AAD");
        Require(record.AsSpan(0, 4).SequenceEqual("AQFC"u8), "CS-20 frames carry the four-byte AQFC magic");
        Throws(() => serverSession.Decrypt("kid-1", record, "aad"u8), "a replayed CS-20 record is refused");

        byte[] back = serverSession.Encrypt("kid-1", "cs20 reply"u8, default);
        Require(System.Text.Encoding.ASCII.GetString(clientSession.Decrypt("kid-1", back, default)) == "cs20 reply",
            "the reverse direction works");
        Require(clientSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32).AsSpan()
            .SequenceEqual(serverSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32)), "exporters agree");
        Require(clientChain.Index == 1 && serverChain.Index == 1, "the chain advanced on both sides");
    }

    /// <summary>
    /// The property CS-20 exists for: authentication needs <b>both</b> forgeries. Checked by corrupting each
    /// signature independently and confirming the handshake fails either way, and by confirming a
    /// single-signature (CS-17-style) identity cannot be presented at all.
    /// </summary>
    internal static void BothSignaturesRequired()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverMldsaSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientMldsaSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using AqsCs20SlhDsaKey serverSlh = NewSlhDsaKey();
        using AqsCs20SlhDsaKey clientSlh = NewSlhDsaKey();
        AqsCs20SlhDsaVerifier verifier = SlhDsaVerifier;
        byte[] serverId = AqsCs20Identity.Encode(serverMldsaSpki, serverSlh.PublicKey);
        byte[] clientId = AqsCs20Identity.Encode(clientMldsaSpki, clientSlh.PublicKey);

        int mldsaSigSize = MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes;
        foreach (string target in new[] { "mldsa", "slhdsa" })
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 21);
            using var c = AqsCs20ClientHandshake.Start(serverId, clientId, ctx);
            using var srv = AqsCs20ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, c.Offer, ctx);
            byte[] tampered = (byte[])srv.Response.Clone();
            // Flip one bit in whichever half is under test. The other half stays valid, so only a server that
            // insists on both signatures rejects this.
            int index = target == "mldsa" ? tampered.Length - mldsaSigSize - AqsCs20SlhDsaBcl.SignatureSize
                                          : tampered.Length - 1;
            tampered[index] ^= 0x01;
            Throws(() => c.VerifyServerAndCreateClientProof(tampered, clientAuth, clientSlh, verifier),
                $"a CS-20 server response with a corrupted {target} signature is refused");
        }

        // The client's own keys must match the identity the transcript bound.
        using AqsCs20SlhDsaKey strangerSlh = NewSlhDsaKey();
        var ctx2 = AqsCs7HandshakeContext.Create("client.example", "server.example", 22);
        using var c2 = AqsCs20ClientHandshake.Start(serverId, clientId, ctx2);
        using var srv2 = AqsCs20ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, c2.Offer, ctx2);
        Throws(() => c2.VerifyServerAndCreateClientProof(srv2.Response, clientAuth, strangerSlh, verifier),
            "a client SLH-DSA key that does not match the bound identity is refused");

        // A bare ML-DSA-87 SPKI is not a CS-20 identity: there is no single-signature identity to present.
        Throws(() => AqsCs20Identity.Validate(serverMldsaSpki), "a bare ML-DSA-87 SPKI is not a valid CS-20 identity");
        Throws(() => AqsCs20Identity.Encode(serverMldsaSpki, new byte[32]), "a 32-byte SLH-DSA public key is refused");
        var (parsedMldsa, parsedSlh) = AqsCs20Identity.Parse(serverId);
        Require(parsedMldsa.AsSpan().SequenceEqual(serverMldsaSpki) && parsedSlh.AsSpan().SequenceEqual(serverSlh.PublicKey),
            "the identity encoding round-trips");

        // CS-17 and CS-20 are never negotiated in either direction.
        var ctx3 = AqsCs7HandshakeContext.Create("client.example", "server.example", 23);
        using var cs17 = AqsSessionBootstrap.StartClient(serverMldsaSpki, clientMldsaSpki, ctx3);
        Throws(() => AqsCs20ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, cs17.Offer, ctx3),
            "a CS-17 offer is rejected by a CS-20 server");
    }

    /// <summary>
    /// CS-20's shipped engine is System.Security.Cryptography.SlhDsa. Where the platform has no backend it must
    /// fail closed with a clear diagnostic and never fall back to anything weaker.
    /// </summary>
    internal static void BclEngineFailsClosedWithoutBackend()
    {
        if (AqsCs20SlhDsaBcl.IsSupported)
        {
            using AqsCs20SlhDsaKey key = AqsCs20SlhDsaBcl.GenerateKey();
            Require(key.PublicKey.Length == AqsCs20SlhDsaBcl.PublicKeySize, "the platform engine yields a 64-byte key");
            byte[] signature = key.SignData("m"u8, AqsCs20SlhDsaBclProbe.Context);
            Require(signature.Length == AqsCs20SlhDsaBcl.SignatureSize, "the platform engine yields a 49856-byte signature");
            Require(AqsCs20SlhDsaBcl.Verifier.VerifyData(key.PublicKey, "m"u8, signature, AqsCs20SlhDsaBclProbe.Context),
                "the platform engine verifies its own signature");
            Require(!AqsCs20SlhDsaBcl.Verifier.VerifyData(key.PublicKey, "n"u8, signature, AqsCs20SlhDsaBclProbe.Context),
                "the platform engine rejects a signature over a different message");
            Require(!AqsCs20SlhDsaBcl.Verifier.VerifyData(key.PublicKey, "m"u8, signature, "different context"u8),
                "the platform engine rejects a signature made under a different FIPS 205 context");

            // Both engines exist here, so the test adapter's FIPS 205 context framing can be checked against the
            // real thing rather than merely being self-consistent: a BouncyCastle-made signature must verify
            // under the platform verifier and vice versa. If this fails, the adapter only approximates FIPS 205
            // and the comment in AqsCs20SlhDsaBouncyCastle.cs is wrong.
            using AqsCs20SlhDsaKey bcKey = AqsCs20SlhDsaBouncyCastle.GenerateKey();
            byte[] bcSignature = bcKey.SignData("cross"u8, AqsCs20SlhDsaBclProbe.Context);
            Require(AqsCs20SlhDsaBcl.Verifier.VerifyData(bcKey.PublicKey, "cross"u8, bcSignature, AqsCs20SlhDsaBclProbe.Context),
                "a BouncyCastle-made SLH-DSA signature verifies under the platform engine: the context framing matches FIPS 205");
            Require(AqsCs20SlhDsaBouncyCastle.Verifier.VerifyData(key.PublicKey, "m"u8, signature, AqsCs20SlhDsaBclProbe.Context),
                "a platform-made SLH-DSA signature verifies under the BouncyCastle adapter");
            return;
        }

        bool threw = false;
        try { AqsCs20SlhDsaBcl.GenerateKey().Dispose(); }
        catch (PlatformNotSupportedException e)
        {
            threw = true;
            Require(e.Message.Contains("FIPS 205") && e.Message.Contains("OpenSSL 3.5"),
                "the diagnostic names the standard and what the platform is missing");
        }
        Require(threw, "AqsCs20SlhDsaBcl.GenerateKey fails closed where the platform has no SLH-DSA backend");
        Require(AqsCs20SlhDsaBcl.PublicKeySize == 64 && AqsCs20SlhDsaBcl.SignatureSize == 49856,
            "the declared SLH-DSA-SHAKE-256f sizes match FIPS 205 Table 2");
    }

    private static byte[] Pattern(int length, int step, int start)
    {
        byte[] value = new byte[length];
        for (int i = 0; i < length; i++) value[i] = (byte)((i * step + start) & 0xFF);
        return value;
    }

    private static byte[] Sequence(int start)
    {
        byte[] value = new byte[32];
        for (int i = 0; i < 32; i++) value[i] = (byte)((start + i) & 0xFF);
        return value;
    }

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string what)
    {
        string got = Convert.ToHexString(actual);
        if (!got.Equals(expectedHex, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException(
                $"AQS-CS-20 {what} does not match the reference vector.{Environment.NewLine}" +
                $"  expected {expectedHex.ToLowerInvariant()}{Environment.NewLine}" +
                $"  actual   {got.ToLowerInvariant()}");
    }

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS-CS-20 check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException($"AQS-CS-20 check failed: {what}.");
    }
}
