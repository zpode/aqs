// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-19 checks. CS-16's wire format and components with the key schedule moved to KMAC256 and SHA3-512
/// (Gap B), and nothing else: no second KEM and no Montgomery curve, because the .NET base class library has
/// neither. This is the profile for deployments that will not take a third-party cryptographic dependency.
/// </summary>
internal static class AqsCs19Checks
{
    private const ulong Epoch = 19;
    private const ulong ChainIndex = 7;
    private const string Context = "41515337010000000000000013000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string V_chain_id = "3f0ca8b47066dab19b1e8b1cd07045f6";
    private const string V_m1_salt_keyed_term = "bf5ce1f4c54c9eccb38156e141372c822faa9126daa8935106adb937821b55e1ce2a1100743d95311ad9a0086a28e9942a3fa6453ee0b85ec5c8cc8953298640";
    private const string V_m1_secret_keyed_term = "0a2f852994c81e1b20566fc57a1a61254b28f2ee3e5115a7cf459bf61993484de2110163654572f9a1f3b2e245ab5af7abc9613707ee2ebd73a3db4550e1f329";
    private const string V_m1_dual_extract_prk = "b57364dd518480d793d739243b2d4da7648263c8e4f986f6c9e822c19b881dac2c3b10631178e7c8bb2a12ea2f83b36381f6c772390e96e3b66b17cc03c87569";
    private const string V_bootstrap_transcript = "b56daf40e9e9ab6685c47adc84a2f0aea2cac9d33003d2cf0df86ea9af1968ab7673b0a16c3d9ae932308bec6a8f5d00e055dcc3932e5cbdb75183a1795fb150";
    private const string V_bootstrap_client_to_server = "f6866889b13d0785269c89e9b8bc4e873b1ef0bef88bb1d8d72881959cf87c82";
    private const string V_bootstrap_server_to_client = "200f35e5c470b9b675dcfa49b2bc0f203f46ec0e2aa80f6af363ff535c49c5e5";
    private const string V_bootstrap_client_confirm = "6635faaaaaa5b9081b13a8b3ebebdb55b67a8c3406b575be3a598e3a4e0b9924";
    private const string V_bootstrap_server_confirm = "d210eedc26017e0a972117f8ac9043bd2ab57aef98814d125ab2ac5c027081a8";
    private const string V_bootstrap_root = "c2d86baa206e20a37373dab40a872b0ec3fea4dc79de79f6d13b5afbc2982242f2429c8d236fe6488bcd4ee860895f3c761b46890259ffd601b2ff7c6ee7a261";
    private const string V_bootstrap_exporter = "826a566652c2e626f8003476b365a89578b97aa883be9d64e321523f2fcd59f6bab875a96aa0e1970a744e84136deae634e42f735aea998d7342cb9e4ed436c0";
    private const string V_bootstrap_continuity = "12c0b9f1f62001ab50f1fe7c38a2c444bc3fe92751cb437862768129bdc82f9d";
    private const string V_bootstrap_client_confirmation = "fb40e2b70631c131da3ebaed998ad7f8a95fa84b43c4429386216f1c2194b4d1";
    private const string V_bootstrap_server_confirmation = "9432f809407e2f1b31729a8a4d8121b6eead5756c01c932b3d4d04c202ed89f1";
    private const string V_bootstrap_export_test_32 = "f669e3894ada4ebe364ffaf65c9bf05c0953c732b8033a7b2127c24fa08c01fa";
    private const string V_chain_transcript = "34e86caded84a36042524f0aaa697a080fe9a772a43978150418fa552cc7628c229dccf4b20a6d2c2153816f61224528ba0e5cf5f3f859ad30259eaef8370ae9";
    private const string V_chain_client_to_server = "b8478bbf762a8acec01e4ea950ea01e31b1f59b9a62eb600152207d3cae62fa2";
    private const string V_chain_server_to_client = "1c77da2d5d9a335700ca848693127799daf64b45ec842f0f25979aca9c3db64d";
    private const string V_chain_client_confirm = "8563f3f577d6ff40c9001f80955c7b7a97676ceb54ab27af1a7d7468f50973a0";
    private const string V_chain_server_confirm = "ffa7ece5bf7d9ca7b56eae575a1688872b73c9557222722e75a0fb83280976d4";
    private const string V_chain_root = "0b16bc21941fc74577082584352ed00cd17d7c110ce980d996cb493c4efadfc0b4dfbeead81db7c552ec51eebd46f904c8e4ca742c31365a2be4d99fb2791e3d";
    private const string V_chain_exporter = "d490e00538df0362e22f6b94d0a64671db641efd9bfd1af4985c90b3a28d65e3644061953121323b1d32306b7014b721210f1289db0098e12d1a23951c4d9d18";
    private const string V_chain_continuity = "b45dae3847c4bd06802322d77059ec522d754c532601db37fb550ce1191fe7d9";
    private const string V_chain_client_confirmation = "679901818f706f8a43c1e969833398d00ebb9ec6a39c8c4a4763a9d8a74103c3";
    private const string V_chain_server_confirmation = "a909d502fdb11a8c7f799b0d2406bb7fced67f86bd1dd514e2948e1b571316b8";
    private const string V_chain_export_test_32 = "5f7bb923290d1708062d2c62ed1c839c8078d1af9958149f4163fc4c3bedc136";
    private const string V_chain_chain_binder = "7762b66634d18a074434d4039856a82a6574d4ec0b03cd7ae4e42d221171fc25";
    private const string V_chainpsk_transcript = "7ea6e16600f47bd1061a8737f03ceb9caeb17c317d87f2b363c2b95919adc53116653a4d00bb49dccd5fc2a512e4c45513b1a81dc5befe9e70e4ab4bd9aee2a8";
    private const string V_chainpsk_client_to_server = "5a7bff44f3cde0f2caf1d5e60b232fdcfbdc79f351b58a067c9e1388c3bb09f8";
    private const string V_chainpsk_server_to_client = "674bc40862229590de480f1002e191383309c3f23b8cb5e517aa38a8a2cf3e0b";
    private const string V_chainpsk_client_confirm = "dfd6ae0fcff7961ae09298454f744a84103ad58b39f807a4fe4ef89c6d235bb1";
    private const string V_chainpsk_server_confirm = "31a44ad3899919b7b864f38e2a5ce48215749df24280be77b024803e28fb88f6";
    private const string V_chainpsk_root = "9a0f138f1e9e6ae4231f046fe629c2844f12f0aa5ad1fcecdae987547ae2a4901f33cc828fac3b00b1baee091deec296bc997cd90454b52c0894343c84ee5846";
    private const string V_chainpsk_exporter = "5d590dc9eb9a93c7d8c32c57cacd3c720c7e45124f20ecfa04fad297beb7c8244311ce6b2e885858250367b38d3f30af2d332f60d4454a90d3845c7e579d1d0a";
    private const string V_chainpsk_continuity = "e103d9659786d7a86bc221dea9f0793b8a2647560c28330517a6c9ccd737db87";
    private const string V_chainpsk_client_confirmation = "9e517068481165afbb6e5f06e33d7babdf23da51fb1c683a634e13df1354ca60";
    private const string V_chainpsk_server_confirmation = "a9ab099c478088e5acf2383b8b54fa736084865706a4e11bf3f7effc9e7422bc";
    private const string V_chainpsk_export_test_32 = "bc654732c3aff4b2c30918d2c6364dbbc763883b27a3e2118700589612bca03e";
    private const string V_chainpsk_chain_binder = "618e4bae55ddc39a362e3f722a72dbefbe8ebc727bca6565f3e9f8a420ecafe9";
    private const string V_chainpsk_phase1_root = "165eb878d008e36288fd93d23643b1ccf73ae266addde4ca7ace7a597937fa622fda9e1832ef79bc76e18b7e1ac0d41fb08c79e34d6556316970bb82c2e036e4";
    private const string V_chainpsk_phase1_client_to_server = "95afede5fb08b55cdabbc676fe5c641b0b84924ed9791653b14dcfd081601d36";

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
        byte[] serverMldsa = Pattern(2710, 3, 2), clientMldsa = Pattern(2710, 5, 4);
        byte[] clientP256 = Pattern(91, 13, 5);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] share = AqsCs19ServerShare.Build(Pattern(91, 11, 3), ct);
        byte[] ssKem = Sequence(0x40), ssEcdh = Sequence(0x80), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] zero = new byte[32];

        Expect(AqsCs19ContinuityChain.ComputeChainId(serverMldsa, clientMldsa), V_chain_id, "chain identifier");
        byte[] chainId = AqsCs19ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);

        (string Mode, byte[] PskId, byte[] Psk, byte[] Chain, ulong Index)[] modes =
        [
            ("bootstrap", [], zero, zero, 0),
            ("chain", [], zero, chain, ChainIndex),
            ("chainpsk", "psk-1"u8.ToArray(), psk, chain, ChainIndex),
        ];
        foreach (var (mode, pskId, pskKey, chainKey, index) in modes)
        {
            byte[] binder = index == 0 ? [] : AqsCs19KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientP256, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs19Offer.Build(clientP256, ek, pskId, index, binder);
            byte[] th = AqsCs19KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs19KeySchedule.Derive(ssKem, ssEcdh, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs19KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs19KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs19Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                AqsCs19KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase 1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase 1 client-to-server");
            }
        }

        byte[] ikm = [.. ssKem, .. ssEcdh, .. psk, .. chain];
        byte[] thDemo = Convert.FromHexString(V_chainpsk_transcript);
        byte[] saltKeyed = Kmac256.HashData(thDemo, ikm, 64, "AQS-CS-19 extract v1"u8);
        byte[] secretKeyed = Kmac256.HashData(ikm, thDemo, 64, "AQS-CS-19 dual extract v1"u8);
        Expect(saltKeyed, V_m1_salt_keyed_term, "M1 salt-keyed term");
        Expect(secretKeyed, V_m1_secret_keyed_term, "M1 secret-keyed term");
        byte[] xor = new byte[64];
        for (int i = 0; i < 64; i++) xor[i] = (byte)(saltKeyed[i] ^ secretKeyed[i]);
        Expect(xor, V_m1_dual_extract_prk, "M1 XOR of the two terms");
        Expect(AqsCs19KeySchedule.Extract(ikm, thDemo), V_m1_dual_extract_prk, "M1 Extract matches the XOR");
    }

    /// <summary>
    /// The whole point of CS-19: it is CS-16 with a Keccak schedule and <b>no third-party dependency</b>. Checked
    /// by recomputing each step with the platform primitive, and by confirming the CS-16 HMAC schedule is gone.
    /// </summary>
    internal static void Sha3KeyScheduleWithoutDependency()
    {
        Require(SHA3_512.IsSupported && Kmac256.IsSupported, "the platform provides SHA-3 and KMAC");

        // CS-19 carries no second KEM and no Montgomery curve, which is what keeps it base-class-library only.
        // Assert that structurally: its offer and share are byte-for-byte the same shape as CS-16's, so there is
        // no room in the wire format for an HQC public key or an X448 point. CS-17's are far larger.
        byte[] probeEk = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] probeCt = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] probeP256 = Pattern(91, 13, 5);
        byte[] cs19Offer = AqsCs19Offer.Build(probeP256, probeEk, [], 0, []);
#pragma warning disable AQSLEGACY
        byte[] cs16Offer = AqsCs16Offer.Build(probeP256, probeEk, [], 0, []);
#pragma warning restore AQSLEGACY
        Require(cs19Offer.Length == cs16Offer.Length,
            "the CS-19 offer is the same size as CS-16's, so it carries no extra KEM key");
        Require(AqsCs19ServerShare.Build(probeP256, probeCt).Length == AqsCs16ServerShare.Build(probeP256, probeCt).Length,
            "the CS-19 share is the same size as CS-16's, so it carries no extra ciphertext");
        Require(!cs19Offer.AsSpan().SequenceEqual(cs16Offer), "CS-19 and CS-16 offers are still distinguishable");
        Require(cs19Offer[6] == 19 && cs16Offer[6] == 16, "the profile markers differ");

        byte[] context = Convert.FromHexString(Context);
        byte[] serverMldsa = Pattern(2710, 3, 2), clientMldsa = Pattern(2710, 5, 4);
        byte[] offer = AqsCs19Offer.Build(Pattern(91, 13, 5), Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3), [], 0, []);
        byte[] share = AqsCs19ServerShare.Build(Pattern(91, 11, 3), Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11));
        byte[] th = AqsCs19KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);

        using (IncrementalHash sha3 = IncrementalHash.CreateHash(HashAlgorithmName.SHA3_512))
        {
            sha3.AppendData("AQS-CS-19 transcript ML-KEM-1024 P-256 ML-DSA-87 PSK continuity dual-extract KMAC v1"u8);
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
        byte[] prk = AqsCs19KeySchedule.Extract(ikm, th);
        var derived = AqsCs19KeySchedule.Derive(ikm.AsSpan(0, 32), ikm.AsSpan(32, 32), ikm.AsSpan(64, 32),
            ikm.AsSpan(96, 32), th, Epoch, out byte[] root, out byte[] exporter, out _);
        byte[] epochBytes = new byte[8];
        System.Buffers.Binary.BinaryPrimitives.WriteUInt64BigEndian(epochBytes, Epoch);
        Require(Kmac256.HashData(prk, epochBytes, 32, "AQS-CS-19 client-to-server"u8).AsSpan().SequenceEqual(derived.C2S),
            "client-to-server key is KMAC256(PRK, epoch, 32, label)");
        Require(Kmac256.HashData(prk, epochBytes, 64, "AQS-CS-19 root"u8).AsSpan().SequenceEqual(root),
            "root key is KMAC256(PRK, epoch, 64, label)");
        Require(!HMACSHA512.HashData(th, ikm).AsSpan().SequenceEqual(prk), "PRK is not the CS-16 HMAC-SHA-512 extract");
        CryptographicOperations.ZeroMemory(exporter);
    }

    /// <summary>
    /// End-to-end CS-19, and the two downgrade directions that matter: a CS-16 offer and a CS-17 offer are both
    /// refused, because profiles are never negotiated in either direction along the lineage.
    /// </summary>
    internal static void Handshake()
    {
#pragma warning disable SYSLIB5006
        using CompositeMLDsa serverAuth = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
        using CompositeMLDsa clientAuth = CompositeMLDsa.GenerateKey(CompositeMLDsaAlgorithm.MLDsa87WithECDsaP384);
        byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        Require(serverSpki.Length == 2710, "a composite identity SPKI is 2710 bytes, not ML-DSA-87's 2614");
        using var clientChain = new AqsCs19ContinuityChain(serverSpki, clientSpki);
        using var serverChain = new AqsCs19ContinuityChain(serverSpki, clientSpki);

        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", 19);
        var store = new InMemoryAqsCs7ReplayStore();
        store.TryIssue(ctx);
        using var client = AqsCs19ClientHandshake.Start(serverSpki, clientSpki, ctx, clientChain);
        Require(client.Offer[6] == 19, "the offer carries profile marker 19");
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH19"u8), "the offer is an AQH19 message");

        using var server = AqsCs19ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverChain);
        using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
        using var accepted = server.Accept(proof, store);
        using var clientSession = client.Complete(accepted.ServerConfirmation);
        using var serverSession = accepted.Session;

        byte[] record = clientSession.Encrypt("kid-1", "cs19 hello"u8, "aad"u8);
        Require(System.Text.Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", record, "aad"u8)) == "cs19 hello",
            "a CS-19 record opens with the right key and AAD");
        Require(record.AsSpan(0, 4).SequenceEqual("AQFB"u8), "CS-19 frames carry the four-byte AQFB magic");
        Throws(() => serverSession.Decrypt("kid-1", record, "aad"u8), "a replayed CS-19 record is refused");

        byte[] back = serverSession.Encrypt("kid-1", "cs19 reply"u8, default);
        Require(System.Text.Encoding.ASCII.GetString(clientSession.Decrypt("kid-1", back, default)) == "cs19 reply",
            "the reverse direction works");
        Require(clientSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32).AsSpan()
            .SequenceEqual(serverSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32)), "exporters agree");
        Require(clientChain.Index == 1 && serverChain.Index == 1, "the chain advanced on both sides");

        // A CS-18 peer cannot be served by CS-19, and -- the point of this profile -- a bare ML-DSA-87 identity
        // is refused outright, so a CS-19 deployment can never fall back to lattice-only authentication.
        var otherCtx = AqsCs7HandshakeContext.Create("client.example", "server.example", 20);
        using MLDsa bareServer = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa bareClient = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] bareServerSpki = bareServer.ExportSubjectPublicKeyInfo();
        byte[] bareClientSpki = bareClient.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using var cs18 = AqsCs18ClientHandshake.Start(bareServerSpki, bareClientSpki, otherCtx);
        Throws(() => AqsCs19ServerHandshake.Respond(serverAuth, clientSpki, cs18.Offer, otherCtx, serverChain),
            "a CS-18 offer is rejected by a CS-19 server");
        Throws(() => AqsCs19ClientHandshake.Start(bareServerSpki, clientSpki, otherCtx, clientChain),
            "a bare ML-DSA-87 server identity is rejected: no lattice-only authentication fallback");
        Throws(() => AqsCs19ClientHandshake.Start(serverSpki, bareClientSpki, otherCtx, clientChain),
            "a bare ML-DSA-87 client identity is rejected");

        // Composite signatures are variable length, so the response carries the length explicitly. Check that the
        // parser honours it rather than assuming a fixed size, and that a truncated signature is refused.
        byte[] response = server.Response;
        Require(response.Length > 4700, "the CS-19 response carries a composite signature");
        byte[] truncated = response[..^1];
        Throws(() => AqsCs19ServerShare.Split(truncated), "a truncated CS-19 response is refused");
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
            $"AQS-CS-19 {what} matches the reference vector");

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS-CS-19 check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException($"AQS-CS-19 check failed: {what}.");
    }
}
