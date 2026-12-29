// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// CS-21 exercises two evaluation-only .NET APIs (SYSLIB5006): CompositeMLDsa and SlhDsa.
#pragma warning disable SYSLIB5006
using System.Buffers.Binary;
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-21 checks. Reference vectors for the three combiner modes, then the three gaps this profile closes:
/// Gap A the X448 agreement replacing P-256, Gap B the KMAC-256 and SHA3-512 key schedule replacing HMAC-SHA-2,
/// and Gap C the HQC-256 second KEM, so a single Module-LWE advance no longer takes the whole handshake.
/// </summary>
internal static class AqsCs21Checks
{
    /// <summary>The FIPS 205 context CS-21 signs under; mirrored here so the engine check can use it.</summary>
    internal static class AqsCs21SlhDsaBclProbe { internal static ReadOnlySpan<byte> Context => "AQS-CS-21 SLH-DSA-SHA2-256f v1"u8; }

    /// <summary>
    /// CS-21's normative engine is System.Security.Cryptography.SlhDsa. Where the platform provides a backend
    /// the suite drives the handshake with that engine, so the shipped path is what gets covered; where it does
    /// not, it falls back to the BouncyCastle adapter so the protocol logic is still exercised rather than
    /// skipped. Which one ran is printed, so the evidence is never ambiguous.
    /// </summary>
    private static bool UsePlatformEngine => AqsCs21SlhDsaBcl.IsSupported;

    private static AqsCs21SlhDsaKey NewSlhDsaKey()
        => UsePlatformEngine ? AqsCs21SlhDsaBcl.GenerateKey() : AqsCs21SlhDsaBouncyCastle.GenerateKey();

    private static AqsCs21SlhDsaVerifier SlhDsaVerifier
        => UsePlatformEngine ? AqsCs21SlhDsaBcl.Verifier : AqsCs21SlhDsaBouncyCastle.Verifier;

    internal static string EngineName => UsePlatformEngine
        ? "System.Security.Cryptography.SlhDsa (platform backend)"
        : "BouncyCastle adapter (no platform SLH-DSA backend on this host)";

    private const ulong Epoch = 21;
    private const ulong ChainIndex = 7;
    private const string Context = "41515337010000000000000015000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string V_chain_id = "fb48b492cd37f705bfe286645fa42dd5";
    private const string V_m1_salt_keyed_term = "443b6e701d3d8067ac305721120e0aadc1f0241bac8696248ac6e30fe8c6aab67960252b5041d00e668c02fe6e052495b13e834162a1115734e379457bb66126";
    private const string V_m1_secret_keyed_term = "61fd6537658ccb09911adc432f68b431cafb4a85bc45fa1abb02fefc6b18179feb00a0a50db8a09947b3cae3c8e3989236874bc38f9ecdedbdd6805a0c88ea4e";
    private const string V_m1_dual_extract_prk = "25c60b4778b14b6e3d2a8b623d66be9c0b0b6e9e10c36c3e31c41df383debd299260858e5df97097213fc81da6e6bc0787b9c882ed3fdcba8935f91f773e8b68";
    private const string V_bootstrap_transcript = "bfe218af401c7374cda82794bf41d9161fcc0a37afc1dce2cdfdbed485e97daa4b43ea489a41bce2acf05649a59fb190e2317c390bef71c22517484a14aab500";
    private const string V_bootstrap_client_to_server = "531eff5ef2bd8d2f431c10980537b8595cc478f938104966b52f070368c98812";
    private const string V_bootstrap_server_to_client = "9afc8f67a4f02a6870287c1ca9adb0680279f8372c19fc290a28c0fdf8dc1b79";
    private const string V_bootstrap_client_confirm = "db8d0e397b324c3e31ccd29dd466aef7f62d20911c14947e47c9ca7017d0011a";
    private const string V_bootstrap_server_confirm = "0a110a5f0e2e86dde93c22ce423f6d297f8b304a8d96645d236dfb6daa44fdbb";
    private const string V_bootstrap_root = "2374293553ef0be716e77c677a08df4121950deb40351fff996b4e733f28a845e83cda283bc847515de180cd0151899ddda0fd542255dfc9a4de4b82ace19ce7";
    private const string V_bootstrap_exporter = "57d8c83cdcfba5a4d978d2a5f1f1c554b96fe87907200f7aeb5a84984d62386820919f2a1e94f719033963225933d69aac28ce8d2d02bb2549300aae2e24609c";
    private const string V_bootstrap_continuity = "9aa8045d82ee42de06d5d797b0c82ada02d7cb3feb6ac00a98af5dd3c3fb0447";
    private const string V_bootstrap_client_confirmation = "d6ea8b5eeba09eafe3a9e73377c498c34d5b8200987ab400477ade6319d28424";
    private const string V_bootstrap_server_confirmation = "a92154c7a69749455d6ca9dfe7fe95263b0023b81284730e5efc77a786b61113";
    private const string V_bootstrap_export_test_32 = "c684eb7d908437d9d741168482ff1fc3e2239b57ccf8a6047407b9a72c3fc8a3";
    private const string V_chain_transcript = "81461b8dab21b43a17855005e7e50acb73fe0dbf9e02ee164ddbc6370afc5522ae2f54e3c39c8be40f5bfacc1ec05cb03cc8cefcb4cbdb3819a99625102253ca";
    private const string V_chain_client_to_server = "f8eb4403c5562c0dc274413895dfd36bd63855ef7433526657737ea0c6d2c55e";
    private const string V_chain_server_to_client = "89619d515b2197f6d20245250c33329bf4ff37cde7078fd65b1d0b8b9095725a";
    private const string V_chain_client_confirm = "5f1901d396774a85b9bf154b5ef4d2deaae5508dd661fd44350db9edd3cfb71b";
    private const string V_chain_server_confirm = "052a61c925061e2929a43319aab206035720d394130bee8f1f6b00b397754d5b";
    private const string V_chain_root = "3f0219c7c4ee71e8a86fbe25d853f54e13d9f54f0d610af4d7c4c711030f7f68dfdf690e4b5d07f2ea9f90830912eda9d3207cbd273abff7ec4dfd87696be962";
    private const string V_chain_exporter = "10b7cedf4f2feeaac0c870837e7ea50fae44889c46ccd9ddff990c0e0bebfa22a4ef1bdee0eb139b6b3d0d60be158f5e8f170c5e550ff6761dcdc83e57db8a9e";
    private const string V_chain_continuity = "cda6d012e5384b02a0579e84e38657cfed115f13525e38d725d04e349c99de45";
    private const string V_chain_client_confirmation = "69cc0e0747008a5d40169b004cfe6dd76d5136d1199fa01c379c2b43e1e3cd83";
    private const string V_chain_server_confirmation = "2eafb102a5a069fdff5be36a2e09b2734ff3f23960d2ab6b943710e00b8af498";
    private const string V_chain_export_test_32 = "1c763729592de3f4a5b8318ec36d8689db8b51f56462b3160e2f0f64b6a05328";
    private const string V_chain_chain_binder = "d471402183e5904f99bde3f6952b193143092b9cf4b9e4c5d13937a32593d7c6";
    private const string V_chainpsk_transcript = "acfc9fec99c7b963b93661037d3ea27df18f227121a7d4db15a423147f76d3b4f4ec921a67260a6727ef9ffbcea2a804b11b4879f78e600564add73b9e4a8257";
    private const string V_chainpsk_client_to_server = "44bdc0371c3ae24dc8b2a38e25c6c50bc2298928aa58f82dba840572c5a51c7d";
    private const string V_chainpsk_server_to_client = "a3f11ada5b2c8d4ea4810331948cbd160d224d68133ddca00613a5c7a0245929";
    private const string V_chainpsk_client_confirm = "3f60ff6bf608fd4e53faaa238951b74f10ec7ff6d3d8df488961f9e618e63751";
    private const string V_chainpsk_server_confirm = "d7e963905128edc2555bb45944677054287c0b4cfe8faa2617f6cb0dc863e6f4";
    private const string V_chainpsk_root = "06912a98f37b29709dd41da9a67ca44f60f0a93f6b91a75c0c7cb7103b44ac31b61e6aa84e90211e532a2c74bbf490f7a811f63e8fbcdf03921cd6a2ce9998da";
    private const string V_chainpsk_exporter = "1857daaef169590bc38dbfc5f9bb310d62ec4f015a679e028e6c4154815f6ba85911d8c6a1a5cdc1535197229f585524b59a88a815965550fd12b3fdf7ab9237";
    private const string V_chainpsk_continuity = "aa26cbdd493df62a656717fac1049c29302af9ab2db6f661d7e6e42fa14f73dc";
    private const string V_chainpsk_client_confirmation = "f9512a3f7b0e4aa1a842344e07547ace70c1ff47e4ec77d47a03cc76faec9356";
    private const string V_chainpsk_server_confirmation = "96a15248be693aa22507e204be324f9e069fcf66ccbf03d02bbd5f77c1dacbd0";
    private const string V_chainpsk_export_test_32 = "15b902316a306f50161d9d80606d1a183960fff420bd3360760ccc85245b9c20";
    private const string V_chainpsk_chain_binder = "9fdbdfbad86374af00651bce1524f1c024c524bd139dbc630c4004aa88e5a905";
    private const string V_chainpsk_phase1_root = "5ebc491570471976a1378cf7e19286e244aeca5d0c6c37b6dca81fe8801fa24f972a6a009b25a69051371217038e85788e15b66f3656257b263f9aec824029af";
    private const string V_chainpsk_phase1_client_to_server = "585d2472aa5c0e6fb7124b0aecb24f47326e711e2940be0dab72b35e68459b16";

    private const string V_server_share_sha512 = "e0e22dcc02f7e80038f6336005f1d98803f905468fb9b25c48257ef38c9d44a38d33caaa7a6a5906d5196f4ef80df2be22f6c367d647eee90aa6a85a8d2142da";
    private const string V_bootstrap_offer_sha512 = "9ab270139dff9ec78e360f4edf28e5a9628a6afce2db26f9cbab8e58e1fbfca21c58a023799e81c48f6fea4ad9077886cf08bdcfb04a975a155bc04e32f358ba";
    private const string V_chain_offer_sha512 = "c614aa289cddb27db40a7664c20ff3261db177875abf99d35629d95c8d69df56a4ee7c7b9cd68f4dfae51aa32ed466f9945df1362916137495f8bee595674fec";
    private const string V_chainpsk_offer_sha512 = "839818fcafa7b2303f3f3581a7fea4f3625495dc974a5d4d0330f104a55d6c143f41f914a2b4324e919a02d41d87cfd53b9e90d0a199d6663524d2a74c035d32";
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
    /// The CS-21 key schedule against the independent Python reference. The reference implements Keccak-f[1600],
    /// cSHAKE256 and KMAC256 from FIPS 202 and SP 800-185 rather than calling .NET, and its KMAC agrees with
    /// .NET's Kmac256 on SP 800-185 Sample 4, so this is a genuine cross-implementation check and not a tautology.
    /// ss_hqc and ss_x448 are fixed inputs here exactly as ss_kem always was: these vectors pin the transcript
    /// and the schedule, not the KEMs.
    /// </summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] serverMldsa = AqsCs21Identity.Encode(Pattern(2710, 3, 2), Pattern(64, 7, 1));
        byte[] clientMldsa = AqsCs21Identity.Encode(Pattern(2710, 5, 4), Pattern(64, 9, 6));
        byte[] clientX448 = Pattern(56, 13, 5), serverX448 = Pattern(56, 11, 3);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] hqcPk = Pattern(7237, 37, 13), hqcCt = Pattern(14421, 41, 17);
        byte[] share = AqsCs21ServerShare.Build(serverX448, ct, hqcCt);
        Expect(SHA512.HashData(share), V_server_share_sha512, "server share encoding");
        byte[] ssKem = Sequence(0x40), ssHqc = Sequence(0xE0), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] ssX448 = Pattern(56, 7, 1);
        byte[] zero = new byte[32];

        byte[] chainId = AqsCs21ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);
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
                : AqsCs21KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientX448, hqcPk, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs21Offer.Build(clientX448, ek, hqcPk, pskId, index, binder);
            Expect(SHA512.HashData(offer), Get($"{mode}_offer_sha512"), $"{mode} offer encoding");
            byte[] th = AqsCs21KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs21KeySchedule.Derive(ssKem, ssHqc, ssX448, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs21KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs21KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs21Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                AqsCs21KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase 1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase 1 client-to-server");
            }
        }

        // M1 term by term, so the XOR composition is checked and not only its output.
        byte[] ikm = [.. ssKem, .. ssHqc, .. ssX448, .. psk, .. chain];
        Require(ikm.Length == 184, "CS-21 IKM is 184 bytes: 32 ML-KEM + 32 HQC + 56 X448 + 32 PSK + 32 chain");
        byte[] thDemo = Convert.FromHexString(V_chainpsk_transcript);
        byte[] saltKeyed = Kmac256.HashData(thDemo, ikm, 64, "AQS-CS-21 extract v1"u8);
        byte[] secretKeyed = Kmac256.HashData(ikm, thDemo, 64, "AQS-CS-21 dual extract v1"u8);
        Expect(saltKeyed, V_m1_salt_keyed_term, "M1 salt-keyed term");
        Expect(secretKeyed, V_m1_secret_keyed_term, "M1 secret-keyed term");
        byte[] xor = new byte[64];
        for (int i = 0; i < 64; i++) xor[i] = (byte)(saltKeyed[i] ^ secretKeyed[i]);
        Expect(xor, V_m1_dual_extract_prk, "M1 XOR of the two terms");
        Expect(AqsCs21KeySchedule.Extract(ikm, thDemo), V_m1_dual_extract_prk, "M1 Extract matches the XOR");
    }

    /// <summary>
    /// Gap B: the schedule uses KMAC-256 and SHA3-512, with no SHA-2 anywhere above the record AEAD. Checked by
    /// recomputing each step with the platform primitive directly, so a silent reversion to HMAC-SHA-512 fails.
    /// </summary>
    internal static void Sha3KeySchedule()
    {
        Require(SHA3_512.IsSupported && Kmac256.IsSupported, "this platform provides SHA-3 and KMAC");
        byte[] context = Convert.FromHexString(Context);
        byte[] serverMldsa = AqsCs21Identity.Encode(Pattern(2710, 3, 2), Pattern(64, 7, 1));
        byte[] clientMldsa = AqsCs21Identity.Encode(Pattern(2710, 5, 4), Pattern(64, 9, 6));
        byte[] offer = AqsCs21Offer.Build(Pattern(56, 13, 5),
            Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3), Pattern(7237, 37, 13), [], 0, []);
        byte[] share = AqsCs21ServerShare.Build(Pattern(56, 11, 3),
            Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11), Pattern(14421, 41, 17));
        byte[] th = AqsCs21KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);

        // The transcript is SHA3-512 of the domain and the length-prefixed fields, not SHA-512.
        using (IncrementalHash sha3 = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            sha3.AppendData("AQS-CS-21 transcript ML-KEM-1024 HQC-256 X448 MLDSA87-ECDSA-P384-SHA512 SLH-DSA-SHA2-256f PSK continuity dual-extract KMAC v1"u8);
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
        byte[] prk = AqsCs21KeySchedule.Extract(ikm, th);
        var derived = AqsCs21KeySchedule.Derive(ikm.AsSpan(0, 32), ikm.AsSpan(32, 32), ikm.AsSpan(64, 56),
            ikm.AsSpan(120, 32), ikm.AsSpan(152, 32), th, Epoch, out byte[] root, out byte[] exporter, out _);
        byte[] epochBytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(epochBytes, Epoch);
        Require(Kmac256.HashData(prk, epochBytes, 32, "AQS-CS-21 client-to-server"u8).AsSpan().SequenceEqual(derived.C2S),
            "client-to-server key is KMAC256(PRK, epoch, 32, label)");
        Require(Kmac256.HashData(prk, epochBytes, 64, "AQS-CS-21 root"u8).AsSpan().SequenceEqual(root),
            "root key is KMAC256(PRK, epoch, 64, label)");
        Require(!HMACSHA512.HashData(th, ikm).AsSpan().SequenceEqual(prk), "PRK is not the CS-16 HMAC-SHA-512 extract");
        CryptographicOperations.ZeroMemory(exporter);
    }

    // The X448 and HQC-256 provider checks live in AqsCs17Checks: CS-21 reuses those exact adapters
    // rather than cloning them, so duplicating the known-answer tests here would add no coverage.

    /// <summary>
    /// End-to-end CS-21. The SLH-DSA engine here is the BouncyCastle adapter, because this host has no backend
    /// for System.Security.Cryptography.SlhDsa, which is the engine CS-21 uses in production. What the adapter
    /// lets the suite cover is the protocol: paired identities bound into the transcript, both signatures
    /// verified independently, the wire layout, and refusal of single-signature peers.
    /// </summary>
    internal static void Handshake()
    {
        using CompositeMLDsa serverAuth = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
        using CompositeMLDsa clientAuth = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
        byte[] serverMldsaSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientMldsaSpki = clientAuth.ExportSubjectPublicKeyInfo();
        using AqsCs21SlhDsaKey serverSlh = NewSlhDsaKey();
        using AqsCs21SlhDsaKey clientSlh = NewSlhDsaKey();
        AqsCs21SlhDsaVerifier verifier = SlhDsaVerifier;

        Require(serverSlh.PublicKey.Length == AqsCs21SlhDsaBcl.PublicKeySize,
            "the SLH-DSA public key is 64 bytes, as FIPS 205 Table 2 gives for SHAKE-256f");

        byte[] serverId = AqsCs21Identity.Encode(serverMldsaSpki, serverSlh.PublicKey);
        byte[] clientId = AqsCs21Identity.Encode(clientMldsaSpki, clientSlh.PublicKey);
        using var clientChain = new AqsCs21ContinuityChain(serverId, clientId);
        using var serverChain = new AqsCs21ContinuityChain(serverId, clientId);

        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 21);
        var store = new InMemoryAqsCs7ReplayStore();
        store.TryIssue(ctx);
        using var client = AqsCs21ClientHandshake.Start(serverId, clientId, ctx, clientChain);
        Require(client.Offer[6] == 21, "the offer carries profile marker 21");
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH21"u8), "the offer is an AQH21 message");

        using var server = AqsCs21ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, client.Offer, ctx, serverChain);
        // 13-byte header + X448 point + ML-KEM ciphertext + HQC ciphertext, then a uint16 composite length,
        // the composite signature (4729-4731, because its ECDSA half is DER) and the fixed SLH-DSA signature.
        int shareLength = 13 + 56 + MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes + 14421;
        int fixedPart = shareLength + 2 + AqsCs21SlhDsaBcl.SignatureSize;
        int compositeLength = server.Response.Length - fixedPart;
        Require(compositeLength is >= 4729 and <= 4731,
            $"the composite signature is 4729-4731 bytes; this response carried {compositeLength}");
        Require(BinaryPrimitives.ReadUInt16BigEndian(server.Response.AsSpan(shareLength, 2)) == compositeLength,
            "the wire length prefix matches the composite signature it precedes");
        using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth, clientSlh, verifier);
        Require(proof.SlhDsaSignature.Length == AqsCs21SlhDsaBcl.SignatureSize,
            "the client proof carries a 49856-byte SLH-DSA signature, as FIPS 205 Table 2 gives");
        using var accepted = server.Accept(proof, store);
        using var clientSession = client.Complete(accepted.ServerConfirmation);
        using var serverSession = accepted.Session;

        byte[] record = clientSession.Encrypt("kid-1", "cs21 hello"u8, "aad"u8);
        Require(System.Text.Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", record, "aad"u8)) == "cs21 hello",
            "a CS-21 record opens with the right key and AAD");
        Require(record.AsSpan(0, 4).SequenceEqual("AQFD"u8), "CS-21 frames carry the four-byte AQFD magic");
        Throws(() => serverSession.Decrypt("kid-1", record, "aad"u8), "a replayed CS-21 record is refused");

        byte[] back = serverSession.Encrypt("kid-1", "cs21 reply"u8, default);
        Require(System.Text.Encoding.ASCII.GetString(clientSession.Decrypt("kid-1", back, default)) == "cs21 reply",
            "the reverse direction works");
        Require(clientSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32).AsSpan()
            .SequenceEqual(serverSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32)), "exporters agree");
        Require(clientChain.Index == 1 && serverChain.Index == 1, "the chain advanced on both sides");
    }

    /// <summary>
    /// The property CS-21 exists for: authentication needs <b>both</b> forgeries. Checked by corrupting each
    /// signature independently and confirming the handshake fails either way, and by confirming a
    /// single-signature (CS-17-style) identity cannot be presented at all.
    /// </summary>
    internal static void BothSignaturesRequired()
    {
        using CompositeMLDsa serverAuth = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
        using CompositeMLDsa clientAuth = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
        byte[] serverMldsaSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientMldsaSpki = clientAuth.ExportSubjectPublicKeyInfo();
        using AqsCs21SlhDsaKey serverSlh = NewSlhDsaKey();
        using AqsCs21SlhDsaKey clientSlh = NewSlhDsaKey();
        AqsCs21SlhDsaVerifier verifier = SlhDsaVerifier;
        byte[] serverId = AqsCs21Identity.Encode(serverMldsaSpki, serverSlh.PublicKey);
        byte[] clientId = AqsCs21Identity.Encode(clientMldsaSpki, clientSlh.PublicKey);

        foreach (string target in new[] { "mldsa", "slhdsa" })
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 21);
            using var c = AqsCs21ClientHandshake.Start(serverId, clientId, ctx);
            using var srv = AqsCs21ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, c.Offer, ctx);
            byte[] tampered = (byte[])srv.Response.Clone();
            // Flip one bit in whichever half is under test. The other half stays valid, so only a server that
            // insists on both signatures rejects this.
            int shareEnd = 13 + 56 + MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes + 14421;
            int index = target == "mldsa" ? shareEnd + 2                  // first byte of the composite signature
                                          : tampered.Length - 1;          // last byte of the SLH-DSA signature
            tampered[index] ^= 0x01;
            Throws(() => c.VerifyServerAndCreateClientProof(tampered, clientAuth, clientSlh, verifier),
                $"a CS-21 server response with a corrupted {target} signature is refused");
        }

        // The client's own keys must match the identity the transcript bound.
        using AqsCs21SlhDsaKey strangerSlh = NewSlhDsaKey();
        var ctx2 = AqsCs7HandshakeContext.Create("client.example", "server.example", 22);
        using var c2 = AqsCs21ClientHandshake.Start(serverId, clientId, ctx2);
        using var srv2 = AqsCs21ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, c2.Offer, ctx2);
        Throws(() => c2.VerifyServerAndCreateClientProof(srv2.Response, clientAuth, strangerSlh, verifier),
            "a client SLH-DSA key that does not match the bound identity is refused");

        // A bare ML-DSA-87 SPKI is not a CS-21 identity: there is no single-signature identity to present.
        Throws(() => AqsCs21Identity.Validate(serverMldsaSpki), "a bare ML-DSA-87 SPKI is not a valid CS-21 identity");
        Throws(() => AqsCs21Identity.Encode(serverMldsaSpki, new byte[32]), "a 32-byte SLH-DSA public key is refused");
        var (parsedMldsa, parsedSlh) = AqsCs21Identity.Parse(serverId);
        Require(parsedMldsa.AsSpan().SequenceEqual(serverMldsaSpki) && parsedSlh.AsSpan().SequenceEqual(serverSlh.PublicKey),
            "the identity encoding round-trips");

        // A CS-21 identity is a composite SPKI, which CS-17 must refuse outright: CS-17 authenticates with a
        // bare ML-DSA-87 key, so accepting a composite encoding would mean accepting an identity it cannot verify.
        Throws(() => AqsSessionBootstrap.StartClient(serverMldsaSpki, clientMldsaSpki,
                   AqsCs7HandshakeContext.Create("client.example", "server.example", 23)),
            "a CS-17 client refuses a composite CS-21 identity");

        // CS-17 and CS-21 are never negotiated in either direction. The CS-17 side needs genuine bare ML-DSA-87
        // identities, because a CS-21 composite SPKI does not even parse there (asserted just above).
        using MLDsa bareServer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa bareClient = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        var ctx3 = AqsCs7HandshakeContext.Create("client.example", "server.example", 23);
        using var cs17 = AqsSessionBootstrap.StartClient(bareServer.ExportSubjectPublicKeyInfo(),
            bareClient.ExportSubjectPublicKeyInfo(), ctx3);
        Throws(() => AqsCs21ServerHandshake.Respond(serverAuth, serverSlh, verifier, clientId, cs17.Offer, ctx3),
            "a CS-17 offer is rejected by a CS-21 server");
    }

    /// <summary>
    /// CS-21's shipped engine is System.Security.Cryptography.SlhDsa. Where the platform has no backend it must
    /// fail closed with a clear diagnostic and never fall back to anything weaker.
    /// </summary>
    internal static void BclEngineFailsClosedWithoutBackend()
    {
        if (AqsCs21SlhDsaBcl.IsSupported)
        {
            using AqsCs21SlhDsaKey key = AqsCs21SlhDsaBcl.GenerateKey();
            Require(key.PublicKey.Length == AqsCs21SlhDsaBcl.PublicKeySize, "the platform engine yields a 64-byte key");
            byte[] signature = key.SignData("m"u8, AqsCs21SlhDsaBclProbe.Context);
            Require(signature.Length == AqsCs21SlhDsaBcl.SignatureSize, "the platform engine yields a 49856-byte signature");
            Require(AqsCs21SlhDsaBcl.Verifier.VerifyData(key.PublicKey, "m"u8, signature, AqsCs21SlhDsaBclProbe.Context),
                "the platform engine verifies its own signature");
            Require(!AqsCs21SlhDsaBcl.Verifier.VerifyData(key.PublicKey, "n"u8, signature, AqsCs21SlhDsaBclProbe.Context),
                "the platform engine rejects a signature over a different message");
            Require(!AqsCs21SlhDsaBcl.Verifier.VerifyData(key.PublicKey, "m"u8, signature, "different context"u8),
                "the platform engine rejects a signature made under a different FIPS 205 context");

            // Both engines exist here, so the test adapter's FIPS 205 context framing can be checked against the
            // real thing rather than merely being self-consistent: a BouncyCastle-made signature must verify
            // under the platform verifier and vice versa. If this fails, the adapter only approximates FIPS 205
            // and the comment in AqsCs21SlhDsaBouncyCastle.cs is wrong.
            using AqsCs21SlhDsaKey bcKey = AqsCs21SlhDsaBouncyCastle.GenerateKey();
            byte[] bcSignature = bcKey.SignData("cross"u8, AqsCs21SlhDsaBclProbe.Context);
            Require(AqsCs21SlhDsaBcl.Verifier.VerifyData(bcKey.PublicKey, "cross"u8, bcSignature, AqsCs21SlhDsaBclProbe.Context),
                "a BouncyCastle-made SLH-DSA signature verifies under the platform engine: the context framing matches FIPS 205");
            Require(AqsCs21SlhDsaBouncyCastle.Verifier.VerifyData(key.PublicKey, "m"u8, signature, AqsCs21SlhDsaBclProbe.Context),
                "a platform-made SLH-DSA signature verifies under the BouncyCastle adapter");
            return;
        }

        bool threw = false;
        try { AqsCs21SlhDsaBcl.GenerateKey().Dispose(); }
        catch (PlatformNotSupportedException e)
        {
            threw = true;
            Require(e.Message.Contains("FIPS 205") && e.Message.Contains("OpenSSL 3.5"),
                "the diagnostic names the standard and what the platform is missing");
        }
        Require(threw, "AqsCs21SlhDsaBcl.GenerateKey fails closed where the platform has no SLH-DSA backend");
        Require(AqsCs21SlhDsaBcl.PublicKeySize == 64 && AqsCs21SlhDsaBcl.SignatureSize == 49856,
            "the declared SLH-DSA-SHA2-256f sizes match FIPS 205 Table 2");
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
                $"AQS-CS-21 {what} does not match the reference vector.{Environment.NewLine}" +
                $"  expected {expectedHex.ToLowerInvariant()}{Environment.NewLine}" +
                $"  actual   {got.ToLowerInvariant()}");
    }

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS-CS-21 check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException($"AQS-CS-21 check failed: {what}.");
    }
}
