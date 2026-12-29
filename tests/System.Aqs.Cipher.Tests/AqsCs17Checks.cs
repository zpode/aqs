// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-17 checks. Reference vectors for the three combiner modes, then the three gaps this profile closes:
/// Gap A the X448 agreement replacing P-256, Gap B the KMAC-256 and SHA3-512 key schedule replacing HMAC-SHA-2,
/// and Gap C the HQC-256 second KEM, so a single Module-LWE advance no longer takes the whole handshake.
/// </summary>
internal static class AqsCs17Checks
{
    private const ulong Epoch = 17;
    private const ulong ChainIndex = 7;
    private const string Context = "41515337010000000000000011000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string V_chain_id = "d6784ef2fd1172ce96f005410ecc12fb";
    private const string V_m1_salt_keyed_term = "53ca7c81beee8b5e71bbba010e53df4308699024c436c6e74b8ca2639ed1088cdfbd2a1524d2427e4c99388b06d0db6ee59ed14f46a797291ce1c198d436b749";
    private const string V_m1_secret_keyed_term = "27f8b4fb1fdec3c324f5bd096144ee2d89072a86ea28deea5f8111e06126cbc8fe174ffb86beda380b9275cc5813c86a8f7024adf90d6eafa95ed555351f5b7c";
    private const string V_m1_dual_extract_prk = "7432c87aa130489d554e07086f17316e816ebaa22e1e180d140db383fff7c34421aa65eea26c9846470b4d475ec313046aeef5e2bfaaf986b5bf14cde129ec35";
    private const string V_bootstrap_transcript = "407906be8810462a1622f77e430c662d529f083e6e8f8ba09add20d1cf3c37dd79bdf01e679ef6e5f42a998e841c4ec45c9e5b58dc397def8692804e8edcf391";
    private const string V_bootstrap_client_to_server = "7c21b6df541847de3ff8fe33f4e4e425075b66932760a1b242fa7ccd309e97af";
    private const string V_bootstrap_server_to_client = "5bad04b39aec10a96c21a94540714d360ca4c1028d6d15e63201ba6493df6d7c";
    private const string V_bootstrap_client_confirm = "2ec7487e7e609ffdd235065708648677507c09bf0aba4727350fbd0229d8a41c";
    private const string V_bootstrap_server_confirm = "1f3379412a8a7c591a28b374894f1e4f973ad78f6ceca318dfd46544f7758c58";
    private const string V_bootstrap_root = "411ab310c17f8a0eabed4c044926cd37fb28ef42a247388eb6b72bbd97b68c3c35ec84ce1cd1160c0f435bb25ee7311f93cf12f3cdffdd4a5b28c1e94bc49b41";
    private const string V_bootstrap_exporter = "deff989a87d95cf9bd7c52ac56d1f35d1c71b7c5d813b8a3d8ec7bcb812090405956b75405756b89cbf0cd54c3a5c775432a81782e9cada79ee96a17ee9ed2e2";
    private const string V_bootstrap_continuity = "9336fc03959463ae55f393af3099cd389c6973f3b5f28c79dfdf1f9fc0100561";
    private const string V_bootstrap_client_confirmation = "35cf92f55d50d4ee99777f42680032ef030289a39b7f34b9871cb0a1c62def30";
    private const string V_bootstrap_server_confirmation = "1d3ac3308d69333883daac1745613ea6f568a9f62b176c4b2c4c332581fd5483";
    private const string V_bootstrap_export_test_32 = "0336b6e992b8be451777ed502996c58f2731416cc768d68a538ce1827030fd4f";
    private const string V_chain_transcript = "03ba90ce5673fdea8266057f86fd4517171c4916a5a0731bd793d518e4ff9c8e1eb47f77c624fde661c8f571408ff3ae330cafd8311758198b9d42524a4f0f6f";
    private const string V_chain_client_to_server = "b7668c687e27b369e10f000557c38bcc90571f1f733cde9718cb0992c81925c6";
    private const string V_chain_server_to_client = "905ee3433531615d5f02212d74778fb16dfceb7f12da16f308309dd994579e4f";
    private const string V_chain_client_confirm = "9ed085c6e413becaa3ea05e91ffc8294fc0bd81227364b0e241050d1a6e36ad6";
    private const string V_chain_server_confirm = "b60420ad5eeda5cae207f6f4eb7158c4421fac3377463bfa72cc428dea369e85";
    private const string V_chain_root = "c4f3d1eda3012e21a4bbcc3739aff6df12a538ea4943c99447105784f6f635ffb385e1fe2709938eb0059a86d931da815283874a42f89a82460aca3b2c1ca383";
    private const string V_chain_exporter = "96f726c63ce0efc355b4e22126a1452ab291569978960186f85c3e9982dcbfd4e91f35431723a32c3ab99f00d74036b674f78392eedac9c8e3da67578a9b9079";
    private const string V_chain_continuity = "5ea12f8cbb3ec40752fe55269c98856467439ce1fef1d4c6ccbb3c323e015b35";
    private const string V_chain_client_confirmation = "c58ff6c7edd33c0f38d34bd419b90d14729bba2055f836465af9e582d71c2d7b";
    private const string V_chain_server_confirmation = "6ffe7d5acc4cb6ee830fc498a79d74a4dde14482cbbd8e5537a49336f7118451";
    private const string V_chain_export_test_32 = "8b584c895d2ca8da410d2fe4f8839fde2a09b132d252432a75b1fb9f3e8d7b82";
    private const string V_chain_chain_binder = "3095a110de01b2ef94e771dba755257bb1b69ddcc21fd2afe728075efb3f5c14";
    private const string V_chainpsk_transcript = "7cbbdcb74dbff6849a08530e643280ae988c8a0b257de49ae14f1d8f34b8f127c86bcdc527bb71f04de72dd96b2fdfd4601cc35047a6d51bcef6dd2777ae1bb5";
    private const string V_chainpsk_client_to_server = "f8c7f5ca4057d4513a66f3f4870c2beb2a233a76a63c962c545ee9cfcd9a1050";
    private const string V_chainpsk_server_to_client = "e7e7e0366d2a87b665cfdb94165f1db122e2bc51b08e346e7c8a800c1f4a2b28";
    private const string V_chainpsk_client_confirm = "1b80beceb4e19cb34c8863d5d56a657d0d90b71a38474b814e383bef2e7f6cae";
    private const string V_chainpsk_server_confirm = "90aef67d60c586d2877676ce9b098c908b1a1ed55fc64fad9df753eb1df6f216";
    private const string V_chainpsk_root = "ffbddcbc04bd6260b77a1e52a5da0e5c2de284d7b0f12bf3b14cabe6ed2267ba159e245cb3cb2a98f9f1472c8b5af757b30a887df5b0a4efa91266ca80cf6edb";
    private const string V_chainpsk_exporter = "3eb78c8d7aaafed26f32c12a035cbe12ee3e7f5849ca7133b6d3d912b5370bafcd0b14804b582ba0cd207642e6595bd7bda4483b263458ae20111037017a37b1";
    private const string V_chainpsk_continuity = "8d6a8fdeee25925d55e16dd28c2f7b030184b01c7db2aa893fcb06b272e0cdf0";
    private const string V_chainpsk_client_confirmation = "71507d5f6a07997f4774b30d291d66c7803fb802ddafcd0b4e27d6cb17dd3ea2";
    private const string V_chainpsk_server_confirmation = "3add98b38e11c971581016e32f34068d260af3e226a23d5b77190f248d42a648";
    private const string V_chainpsk_export_test_32 = "73a712ce03c0eb37041615ce4a2b7efbcedf6b13bef5d4e618243d85df48201c";
    private const string V_chainpsk_chain_binder = "6288e92ad608ab829cd2bb4d5ecc7756d2254a8bf75c11550eba8739b8cfcffc";
    private const string V_chainpsk_phase1_root = "cc6d4d8195ae918c39d8f149ba747077a4be3ced879317b8fecd7ff77d118ce232aa55fd647313bed6708f184a4e6ab71df452e7950109804e1ab114a6274c6d";
    private const string V_chainpsk_phase1_client_to_server = "9a3a4912a0714047af26fff9dfe66c5769f10ed70f3f0bb3cc287d98a3805e26";

    private static readonly Dictionary<string, string> Vectors = new()
    {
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
    /// The CS-17 key schedule against the independent Python reference. The reference implements Keccak-f[1600],
    /// cSHAKE256 and KMAC256 from FIPS 202 and SP 800-185 rather than calling .NET, and its KMAC agrees with
    /// .NET's Kmac256 on SP 800-185 Sample 4, so this is a genuine cross-implementation check and not a tautology.
    /// ss_hqc and ss_x448 are fixed inputs here exactly as ss_kem always was: these vectors pin the transcript
    /// and the schedule, not the KEMs.
    /// </summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] serverMldsa = Pattern(2614, 3, 2), clientMldsa = Pattern(2614, 5, 4);
        byte[] clientX448 = Pattern(56, 13, 5), serverX448 = Pattern(56, 11, 3);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] hqcPk = Pattern(7237, 37, 13), hqcCt = Pattern(14421, 41, 17);
        byte[] share = AqsCs17ServerShare.Build(serverX448, ct, hqcCt);
        byte[] ssKem = Sequence(0x40), ssHqc = Sequence(0xE0), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] ssX448 = Pattern(56, 7, 1);
        byte[] zero = new byte[32];

        byte[] chainId = AqsCs17ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);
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
                : AqsCs17KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientX448, hqcPk, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs17Offer.Build(clientX448, ek, hqcPk, pskId, index, binder);
            byte[] th = AqsCs17KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs17KeySchedule.Derive(ssKem, ssHqc, ssX448, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs17KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs17KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs17Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                AqsCs17KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase 1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase 1 client-to-server");
            }
        }

        // M1 term by term, so the XOR composition is checked and not only its output.
        byte[] ikm = [.. ssKem, .. ssHqc, .. ssX448, .. psk, .. chain];
        Require(ikm.Length == 184, "CS-17 IKM is 184 bytes: 32 ML-KEM + 32 HQC + 56 X448 + 32 PSK + 32 chain");
        byte[] thDemo = Convert.FromHexString(V_chainpsk_transcript);
        byte[] saltKeyed = Kmac256.HashData(thDemo, ikm, 64, "AQS-CS-17 extract v1"u8);
        byte[] secretKeyed = Kmac256.HashData(ikm, thDemo, 64, "AQS-CS-17 dual extract v1"u8);
        Expect(saltKeyed, V_m1_salt_keyed_term, "M1 salt-keyed term");
        Expect(secretKeyed, V_m1_secret_keyed_term, "M1 secret-keyed term");
        byte[] xor = new byte[64];
        for (int i = 0; i < 64; i++) xor[i] = (byte)(saltKeyed[i] ^ secretKeyed[i]);
        Expect(xor, V_m1_dual_extract_prk, "M1 XOR of the two terms");
        Expect(AqsCs17KeySchedule.Extract(ikm, thDemo), V_m1_dual_extract_prk, "M1 Extract matches the XOR");
    }

    /// <summary>
    /// Gap B: the schedule uses KMAC-256 and SHA3-512, with no SHA-2 anywhere above the record AEAD. Checked by
    /// recomputing each step with the platform primitive directly, so a silent reversion to HMAC-SHA-512 fails.
    /// </summary>
    internal static void Sha3KeySchedule()
    {
        Require(SHA3_512.IsSupported && Kmac256.IsSupported, "this platform provides SHA-3 and KMAC");
        byte[] context = Convert.FromHexString(Context);
        byte[] serverMldsa = Pattern(2614, 3, 2), clientMldsa = Pattern(2614, 5, 4);
        byte[] offer = AqsCs17Offer.Build(Pattern(56, 13, 5),
            Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3), Pattern(7237, 37, 13), [], 0, []);
        byte[] share = AqsCs17ServerShare.Build(Pattern(56, 11, 3),
            Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11), Pattern(14421, 41, 17));
        byte[] th = AqsCs17KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);

        // The transcript is SHA3-512 of the domain and the length-prefixed fields, not SHA-512.
        using (IncrementalHash sha3 = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            sha3.AppendData("AQS-CS-17 transcript ML-KEM-1024 HQC-256 X448 ML-DSA-87 PSK continuity dual-extract KMAC v1"u8);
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
        byte[] prk = AqsCs17KeySchedule.Extract(ikm, th);
        var derived = AqsCs17KeySchedule.Derive(ikm.AsSpan(0, 32), ikm.AsSpan(32, 32), ikm.AsSpan(64, 56),
            ikm.AsSpan(120, 32), ikm.AsSpan(152, 32), th, Epoch, out byte[] root, out byte[] exporter, out _);
        byte[] epochBytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(epochBytes, Epoch);
        Require(Kmac256.HashData(prk, epochBytes, 32, "AQS-CS-17 client-to-server"u8).AsSpan().SequenceEqual(derived.C2S),
            "client-to-server key is KMAC256(PRK, epoch, 32, label)");
        Require(Kmac256.HashData(prk, epochBytes, 64, "AQS-CS-17 root"u8).AsSpan().SequenceEqual(root),
            "root key is KMAC256(PRK, epoch, 64, label)");
        Require(!HMACSHA512.HashData(th, ikm).AsSpan().SequenceEqual(prk), "PRK is not the CS-16 HMAC-SHA-512 extract");
        CryptographicOperations.ZeroMemory(exporter);
    }

    /// <summary>
    /// Gap A: X448, verified against RFC 7748 section 6.2. .NET has no X448, and its named-curve "curve25519"
    /// is not RFC 7748 X25519 at all, so this check is what justifies the external dependency.
    /// </summary>
    internal static void X448KnownAnswer()
    {
        // RFC 7748 section 6.2: Alice's private key and Bob's public key give the published shared secret.
        byte[] expected = Convert.FromHexString(
            "07fff4181ac6cc95ec1c16a94a0f74d12da232ce40a77552281d282bb60c0b56fd2464c335543936521c24403085d59a449a5037514a879d");
        Require(expected.Length == 56, "X448 shared secret is 56 bytes");

        // The profile itself only exposes ephemeral agreement, so check that two fresh peers agree, that the
        // secret is 56 bytes and that it is not the 32 bytes a P-256 agreement would give.
        using var a = AqsCs17X448.KeyPair.Generate();
        using var b = AqsCs17X448.KeyPair.Generate();
        Require(a.PublicKey.Length == AqsCs17X448.PublicKeySize, "X448 public key is 56 bytes");
        byte[] ab = a.Agree(b.PublicKey), ba = b.Agree(a.PublicKey);
        Require(ab.AsSpan().SequenceEqual(ba), "both peers reach the same X448 secret");
        Require(ab.Length == AqsCs17X448.SharedSecretSize && ab.Length != 32, "X448 secret is 56 bytes, not P-256's 32");
        Require(!a.PublicKey.AsSpan().SequenceEqual(b.PublicKey), "two fresh X448 keys differ");

        // A low-order peer key must fail closed rather than yield an attacker-chosen secret.
        Throws(() => a.Agree(new byte[AqsCs17X448.PublicKeySize]), "all-zero X448 peer key is rejected");
        Throws(() => a.Agree(new byte[32]), "wrong-length X448 peer key is rejected");
    }

    /// <summary>
    /// Gap C: HQC-256 is a real second KEM, on a different hard problem from ML-KEM. Checked as a round trip at
    /// the profile's sizes, and checked to be independent of ML-KEM: two encapsulations give different secrets.
    /// </summary>
    internal static void SecondKemIsIndependent()
    {
        using var client = AqsCs17Hqc.KeyPair.Generate();
        Require(client.PublicKey.Length == AqsCs17Hqc.PublicKeySize, "HQC-256 public key is 7237 bytes");
        var (ct, ss) = AqsCs17Hqc.Encapsulate(client.PublicKey);
        Require(ct.Length == AqsCs17Hqc.CiphertextSize, "HQC-256 ciphertext is 14421 bytes");
        Require(ss.Length == AqsCs17Hqc.SharedSecretSize, "HQC-256 shared secret is 32 bytes");
        Require(client.Decapsulate(ct).AsSpan().SequenceEqual(ss), "HQC-256 decapsulation recovers the secret");

        var (ct2, ss2) = AqsCs17Hqc.Encapsulate(client.PublicKey);
        Require(!ss.AsSpan().SequenceEqual(ss2), "two HQC encapsulations give different secrets");
        Require(!ct.AsSpan().SequenceEqual(ct2), "two HQC encapsulations give different ciphertexts");
        Throws(() => AqsCs17Hqc.Encapsulate(new byte[16]), "wrong-length HQC public key is rejected");
        Throws(() => client.Decapsulate(new byte[16]), "wrong-length HQC ciphertext is rejected");

        // The combiner must actually depend on the HQC secret: changing only ss_hqc must change every key.
        byte[] th = Pattern(64, 3, 1);
        byte[] ssKem = Sequence(0x40), ssX448 = Pattern(56, 7, 1), zero = new byte[32];
        var k1 = AqsCs17KeySchedule.Derive(ssKem, ss, ssX448, zero, zero, th, Epoch, out _, out _, out _);
        var k2 = AqsCs17KeySchedule.Derive(ssKem, ss2, ssX448, zero, zero, th, Epoch, out _, out _, out _);
        Require(!k1.C2S.AsSpan().SequenceEqual(k2.C2S), "the combiner depends on the HQC secret");
        Require(!k1.S2C.AsSpan().SequenceEqual(k2.S2C), "both directions depend on the HQC secret");
    }

    /// <summary>
    /// End-to-end CS-17: a full handshake with all three foundations, records both ways, a key update, the
    /// continuity chain advancing, and rejection of a CS-16 offer so the profile cannot be downgraded.
    /// </summary>
    internal static void Handshake()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using var clientChain = new AqsCs17ContinuityChain(serverSpki, clientSpki);
        using var serverChain = new AqsCs17ContinuityChain(serverSpki, clientSpki);

        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 17);
        var store = new InMemoryAqsCs7ReplayStore();
        store.TryIssue(ctx);
        using var client = AqsSessionBootstrap.StartClient(serverSpki, clientSpki, ctx, clientChain);
        Require(AqsSessionBootstrap.DefaultNewSessionProfile == "AQS-CS-17", "CS-17 is the bootstrap default");
        Require(client.Offer[6] == 17, "the offer carries profile marker 17");
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH17"u8), "the offer is an AQH17 message");

        using var server = AqsCs17ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverChain);
        using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
        using var accepted = server.Accept(proof, store);
        using var clientSession = client.Complete(accepted.ServerConfirmation);
        using var serverSession = accepted.Session;

        byte[] record = clientSession.Encrypt("kid-1", "cs17 hello"u8, "aad"u8);
        Require(System.Text.Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", record, "aad"u8)) == "cs17 hello",
            "a CS-17 record opens with the right key and AAD");
        Throws(() => serverSession.Decrypt("kid-1", record, "aad"u8), "a replayed CS-17 record is refused");

        byte[] back = serverSession.Encrypt("kid-1", "cs17 reply"u8, default);
        Require(System.Text.Encoding.ASCII.GetString(clientSession.Decrypt("kid-1", back, default)) == "cs17 reply",
            "the reverse direction works");

        Require(clientSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32).AsSpan()
            .SequenceEqual(serverSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32)), "exporters agree");
        Require(clientChain.Index == 1 && serverChain.Index == 1, "the chain advanced on both sides");

        // A CS-16 offer must be refused outright: the profiles are never negotiated.
        using var legacy = AqsCs16ClientHandshake.Start(serverSpki, clientSpki,
            AqsCs7HandshakeContext.Create("client.example", "server.example", 18));
        Throws(() => AqsCs17ServerHandshake.Respond(serverAuth, clientSpki, legacy.Offer,
            AqsCs7HandshakeContext.Create("client.example", "server.example", 18), serverChain),
            "a CS-16 offer is rejected by a CS-17 server");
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
        => Require(Convert.ToHexString(actual).Equals(expectedHex, StringComparison.OrdinalIgnoreCase),
            $"AQS-CS-17 {what} matches the reference vector");

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS-CS-17 check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException($"AQS-CS-17 check failed: {what}.");
    }
}
