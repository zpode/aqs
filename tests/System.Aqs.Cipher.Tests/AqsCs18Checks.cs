// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-18 checks. CS-16's wire format and components with the key schedule moved to KMAC256 and SHA3-512
/// (Gap B), and nothing else: no second KEM and no Montgomery curve, because the .NET base class library has
/// neither. This is the profile for deployments that will not take a third-party cryptographic dependency.
/// </summary>
internal static class AqsCs18Checks
{
    private const ulong Epoch = 18;
    private const ulong ChainIndex = 7;
    private const string Context = "41515337010000000000000012000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string V_chain_id = "440b28687d716d1b6c083a569cfedc09";
    private const string V_m1_salt_keyed_term = "93bc2d50ec4f20eddb6113bfca0fcc535f6fafcec8bf2ca9f23660758371b11d361ada727c34b97b9a5bc540c26c7b70b39320dff57f058793b6b99d6491a04c";
    private const string V_m1_secret_keyed_term = "96f77f599f6e4dc859f22b95c4c1230273f3e7a9877ae1647477b5ea76cad0f38394e72e1cb1b11a52732058e6a5fe6c1d38ee9a410db6ff71efbe4ea4f023b8";
    private const string V_m1_dual_extract_prk = "054b520973216d258293382a0eceef512c9c48674fc5cdcd8641d59ff5bb61eeb58e3d5c60850861c828e51824c9851caeabce45b472b378e25907d3c06183f4";
    private const string V_bootstrap_transcript = "ebca76d110cd83579247c267cd0817ae5adc16d944f39b415c7525272846df84fd7587a2a69d30ef1a213160c718f9947ab84c9b0d39d6ae3c7dcf67697f4ddd";
    private const string V_bootstrap_client_to_server = "89e1c34abda38abae9a79376696be897e7218aa7e661de9699bc2ecf88b8b1eb";
    private const string V_bootstrap_server_to_client = "65f2427f9cf94b1e618061151b73bf80e8b680fccb12430ed5250a9506081a9b";
    private const string V_bootstrap_client_confirm = "29d30ee075299e61bfb2ab7d1d655231957dec2b4230757ea62fc5aff3d21d24";
    private const string V_bootstrap_server_confirm = "6a31904f583d24cfb40a3b6e7810d42b5fbb942e88af08ffc385fb2a6246d2f5";
    private const string V_bootstrap_root = "57fba8661e96ffc2818cb26694f2c073680c9f1aaae470e7e6a0ccfd069661c93c7499411d9eb6cca045433d70129ddc0c0fd9e1213e55bafb9617e7951e35fc";
    private const string V_bootstrap_exporter = "d552b7badf8c7fba357e03ffe009971db0f6e7e3cc9203e0c3b8c3cda507b548491b6a2ceedc51c770572d93561136762863ae8679134a39e608a1a2b4c4bf94";
    private const string V_bootstrap_continuity = "e330dd19f6e3c98c34de44dcdc13956f1fbbc944cd8635e9b962983119ae30dc";
    private const string V_bootstrap_client_confirmation = "eca1734dca27294f093ae727140fc507613558b07e9132117394c378ad90ebe1";
    private const string V_bootstrap_server_confirmation = "9a7c3aef6b8c68e843b3d89f6428e37fa558193a3f3f269d51257302240eaac9";
    private const string V_bootstrap_export_test_32 = "7f38378bc31e7df7b3e4021b811823a9d73e5403e4f1c5b6a6929c95ae34d465";
    private const string V_chain_transcript = "56cd5c5c753ef11533301d45e807b540183af921caf98b4adc0ecf77e94856bc6493439c4f214398cf9fea43b8a19bdb56f079ee21fa15bf401f3a2253047693";
    private const string V_chain_client_to_server = "66ade7a5b07aabcd5a46041076c3d1fbe8425c23c0e2c8af668fd819b3c29dff";
    private const string V_chain_server_to_client = "2aaee9cb5e2de2861b07eeecca4512f57e0bdf6a97ee968361bf80714deba2a8";
    private const string V_chain_client_confirm = "da153844c11174cf80c2d74ffadd0d5a8e854fe1f7c9888aa14ad2517611ae7d";
    private const string V_chain_server_confirm = "058d64cfc36fea487347f874f169d185688d489bfc6e609510a90881c91e4282";
    private const string V_chain_root = "2139f38f123b26390ff225e4b97d34931908ad64755a139fb0769144753fd2e044e52fce2311f1a47e3436b5c7bbe0c3723be3d79f2d227f0c1cc4d50546474c";
    private const string V_chain_exporter = "b4fa042dd70e212b331602e7d58163e9f7f4116e8a651171b79c635f7fbeaa72a38a2c69b06e6901737467602580ef43674caf1fb5c334e28bf301dd90cc8d9d";
    private const string V_chain_continuity = "0b45f2a557133d18d0d2c4755f8c2b4d347b8c92b7a5b83de36ec3b474aba159";
    private const string V_chain_client_confirmation = "e88de5964eef804dff5be2077b4c38e312be56f6e11105bb9a970f793f0d4f47";
    private const string V_chain_server_confirmation = "be7468040547217327e5f0672a5b40fb3875604a1da3d8ebd0b5014ca6cd419b";
    private const string V_chain_export_test_32 = "0cb71b847841ff66ab888c680111eebd6cc120fcf71a96432f4636c237ad968b";
    private const string V_chain_chain_binder = "a550cc5438cf0c9ec4257696ab1328fe0e9051c40451a33230281478fad3a97b";
    private const string V_chainpsk_transcript = "4bb141afe08ebddd8a67c68928307444df0d6c69a24be0277b9ce66198b24af6030837ece789a2f2108b1f2d291461310a2a93a30b50489e431b8a1b61c19afa";
    private const string V_chainpsk_client_to_server = "25869d9b7fce747472b0879a9765220a325d56b81acffeb99f09fa803f49faab";
    private const string V_chainpsk_server_to_client = "d04345d3c29b2f659358b4855153d4dcff934079bd00421e04aa63ffc8dd89c1";
    private const string V_chainpsk_client_confirm = "c312bb3460a29320d6c1b2ae44f3d8a4f5105ff9274ef095e176125d970ef849";
    private const string V_chainpsk_server_confirm = "252c60a5591bea1036450cf6a9756b8e73f590302bcd39c391dd4447c732313a";
    private const string V_chainpsk_root = "dfce1e57fa09fd3977f491f79a7d54402fe787ee15f57be018cad4e63108c3eea75af00d3ca55e6ad052e3d43c3e9a03603a1e600d02ba380cae415682278fd6";
    private const string V_chainpsk_exporter = "d8cf806828e46c49f8aba4f4b497a253f9c1d541ebd4cbf634c7f51ce749e5b652d6e34bd8d563e79a7d90ad14ed50d65c0ecd7914051ff343762112a8e65267";
    private const string V_chainpsk_continuity = "e2e4fcc2a5222332b401e7c3f065acaef672514b4dec3c49547ade96e0404264";
    private const string V_chainpsk_client_confirmation = "906656f3db44b851594ed11fbf4592d994cab5144a481dac0003c641ab34080f";
    private const string V_chainpsk_server_confirmation = "3727c2ce9a0ae640f55237dc8b22d8f605d07b11f3ce6104580bc76d5dcd955a";
    private const string V_chainpsk_export_test_32 = "d513e644a374361a655a534e595a85956fd7c0dd5f7e934163fafa8cfa385d1b";
    private const string V_chainpsk_chain_binder = "d05d484ae2330fc27732f160a51e4c6e0c7bd6768113b957b8301a656b0a2eb7";
    private const string V_chainpsk_phase1_root = "c1b2831cf678aca37bfda17df9419ff050a0c130acc1ebe5913297adec7eb0139a14cd7c1dac9135f0f8b629273d0430c3972a1d5076b90faddedba2d8b5b6d5";
    private const string V_chainpsk_phase1_client_to_server = "233c08e3b35fe8d678954d80310015d7e9c6ca82ea5c24b687f5a672089568b3";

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

    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] serverMldsa = Pattern(2614, 3, 2), clientMldsa = Pattern(2614, 5, 4);
        byte[] clientP256 = Pattern(91, 13, 5);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] share = AqsCs18ServerShare.Build(Pattern(91, 11, 3), ct);
        byte[] ssKem = Sequence(0x40), ssEcdh = Sequence(0x80), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] zero = new byte[32];

        Expect(AqsCs18ContinuityChain.ComputeChainId(serverMldsa, clientMldsa), V_chain_id, "chain identifier");
        byte[] chainId = AqsCs18ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);

        (string Mode, byte[] PskId, byte[] Psk, byte[] Chain, ulong Index)[] modes =
        [
            ("bootstrap", [], zero, zero, 0),
            ("chain", [], zero, chain, ChainIndex),
            ("chainpsk", "psk-1"u8.ToArray(), psk, chain, ChainIndex),
        ];
        foreach (var (mode, pskId, pskKey, chainKey, index) in modes)
        {
            byte[] binder = index == 0 ? [] : AqsCs18KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientP256, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs18Offer.Build(clientP256, ek, pskId, index, binder);
            byte[] th = AqsCs18KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs18KeySchedule.Derive(ssKem, ssEcdh, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs18KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs18KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs18Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                AqsCs18KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase 1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase 1 client-to-server");
            }
        }

        byte[] ikm = [.. ssKem, .. ssEcdh, .. psk, .. chain];
        byte[] thDemo = Convert.FromHexString(V_chainpsk_transcript);
        byte[] saltKeyed = Kmac256.HashData(thDemo, ikm, 64, "AQS-CS-18 extract v1"u8);
        byte[] secretKeyed = Kmac256.HashData(ikm, thDemo, 64, "AQS-CS-18 dual extract v1"u8);
        Expect(saltKeyed, V_m1_salt_keyed_term, "M1 salt-keyed term");
        Expect(secretKeyed, V_m1_secret_keyed_term, "M1 secret-keyed term");
        byte[] xor = new byte[64];
        for (int i = 0; i < 64; i++) xor[i] = (byte)(saltKeyed[i] ^ secretKeyed[i]);
        Expect(xor, V_m1_dual_extract_prk, "M1 XOR of the two terms");
        Expect(AqsCs18KeySchedule.Extract(ikm, thDemo), V_m1_dual_extract_prk, "M1 Extract matches the XOR");
    }

    /// <summary>
    /// The whole point of CS-18: it is CS-16 with a Keccak schedule and <b>no third-party dependency</b>. Checked
    /// by recomputing each step with the platform primitive, and by confirming the CS-16 HMAC schedule is gone.
    /// </summary>
    internal static void Sha3KeyScheduleWithoutDependency()
    {
        Require(SHA3_512.IsSupported && Kmac256.IsSupported, "the platform provides SHA-3 and KMAC");

        // CS-18 carries no second KEM and no Montgomery curve, which is what keeps it base-class-library only.
        // Assert that structurally: its offer and share are byte-for-byte the same shape as CS-16's, so there is
        // no room in the wire format for an HQC public key or an X448 point. CS-17's are far larger.
        byte[] probeEk = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] probeCt = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] probeP256 = Pattern(91, 13, 5);
        byte[] cs18Offer = AqsCs18Offer.Build(probeP256, probeEk, [], 0, []);
#pragma warning disable AQSLEGACY
        byte[] cs16Offer = AqsCs16Offer.Build(probeP256, probeEk, [], 0, []);
#pragma warning restore AQSLEGACY
        Require(cs18Offer.Length == cs16Offer.Length,
            "the CS-18 offer is the same size as CS-16's, so it carries no extra KEM key");
        Require(AqsCs18ServerShare.Build(probeP256, probeCt).Length == AqsCs16ServerShare.Build(probeP256, probeCt).Length,
            "the CS-18 share is the same size as CS-16's, so it carries no extra ciphertext");
        Require(!cs18Offer.AsSpan().SequenceEqual(cs16Offer), "CS-18 and CS-16 offers are still distinguishable");
        Require(cs18Offer[6] == 18 && cs16Offer[6] == 16, "the profile markers differ");

        byte[] context = Convert.FromHexString(Context);
        byte[] serverMldsa = Pattern(2614, 3, 2), clientMldsa = Pattern(2614, 5, 4);
        byte[] offer = AqsCs18Offer.Build(Pattern(91, 13, 5), Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3), [], 0, []);
        byte[] share = AqsCs18ServerShare.Build(Pattern(91, 11, 3), Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11));
        byte[] th = AqsCs18KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);

        using (IncrementalHash sha3 = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            sha3.AppendData("AQS-CS-18 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract KMAC v1"u8);
            foreach (byte[] part in new[] { context, serverMldsa, clientMldsa, offer, share })
            {
                byte[] length = new byte[4];
                System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(length, (uint)part.Length);
                sha3.AppendData(length);
                sha3.AppendData(part);
            }
            Require(sha3.GetHashAndReset().AsSpan().SequenceEqual(th), "transcript is SHA3-512");
        }

        byte[] ikm = new byte[128];
        RandomNumberGenerator.Fill(ikm);
        byte[] prk = AqsCs18KeySchedule.Extract(ikm, th);
        var derived = AqsCs18KeySchedule.Derive(ikm.AsSpan(0, 32), ikm.AsSpan(32, 32), ikm.AsSpan(64, 32),
            ikm.AsSpan(96, 32), th, Epoch, out byte[] root, out byte[] exporter, out _);
        byte[] epochBytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(epochBytes, Epoch);
        Require(Kmac256.HashData(prk, epochBytes, 32, "AQS-CS-18 client-to-server"u8).AsSpan().SequenceEqual(derived.C2S),
            "client-to-server key is KMAC256(PRK, epoch, 32, label)");
        Require(Kmac256.HashData(prk, epochBytes, 64, "AQS-CS-18 root"u8).AsSpan().SequenceEqual(root),
            "root key is KMAC256(PRK, epoch, 64, label)");
        Require(!HMACSHA512.HashData(th, ikm).AsSpan().SequenceEqual(prk), "PRK is not the CS-16 HMAC-SHA-512 extract");
        CryptographicOperations.ZeroMemory(exporter);
    }

    /// <summary>
    /// End-to-end CS-18, and the two downgrade directions that matter: a CS-16 offer and a CS-17 offer are both
    /// refused, because profiles are never negotiated in either direction along the lineage.
    /// </summary>
    internal static void Handshake()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using var clientChain = new AqsCs18ContinuityChain(serverSpki, clientSpki);
        using var serverChain = new AqsCs18ContinuityChain(serverSpki, clientSpki);

        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 18);
        var store = new InMemoryAqsCs7ReplayStore();
        store.TryIssue(ctx);
        using var client = AqsCs18ClientHandshake.Start(serverSpki, clientSpki, ctx, clientChain);
        Require(client.Offer[6] == 18, "the offer carries profile marker 18");
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH18"u8), "the offer is an AQH18 message");

        using var server = AqsCs18ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverChain);
        using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
        using var accepted = server.Accept(proof, store);
        using var clientSession = client.Complete(accepted.ServerConfirmation);
        using var serverSession = accepted.Session;

        byte[] record = clientSession.Encrypt("kid-1", "cs18 hello"u8, "aad"u8);
        Require(System.Text.Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", record, "aad"u8)) == "cs18 hello",
            "a CS-18 record opens with the right key and AAD");
        Require(record.AsSpan(0, 4).SequenceEqual("AQFA"u8), "CS-18 frames carry the four-byte AQFA magic");
        Throws(() => serverSession.Decrypt("kid-1", record, "aad"u8), "a replayed CS-18 record is refused");

        byte[] back = serverSession.Encrypt("kid-1", "cs18 reply"u8, default);
        Require(System.Text.Encoding.ASCII.GetString(clientSession.Decrypt("kid-1", back, default)) == "cs18 reply",
            "the reverse direction works");
        Require(clientSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32).AsSpan()
            .SequenceEqual(serverSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32)), "exporters agree");
        Require(clientChain.Index == 1 && serverChain.Index == 1, "the chain advanced on both sides");

        var otherCtx = AqsCs7HandshakeContext.Create("client.example", "server.example", 19);
#pragma warning disable AQSLEGACY
        using var cs16 = AqsCs16ClientHandshake.Start(serverSpki, clientSpki, otherCtx);
#pragma warning restore AQSLEGACY
        Throws(() => AqsCs18ServerHandshake.Respond(serverAuth, clientSpki, cs16.Offer, otherCtx, serverChain),
            "a CS-16 offer is rejected by a CS-18 server");
        using var cs17 = AqsSessionBootstrap.StartClient(serverSpki, clientSpki, otherCtx);
        Throws(() => AqsCs18ServerHandshake.Respond(serverAuth, clientSpki, cs17.Offer, otherCtx, serverChain),
            "a CS-17 offer is rejected by a CS-18 server");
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
            $"AQS-CS-18 {what} matches the reference vector");

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS-CS-18 check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException($"AQS-CS-18 check failed: {what}.");
    }
}
