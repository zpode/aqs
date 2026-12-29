// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>AQS-CS-14 checks: reference vectors (PSK and no-PSK), ephemeral handshake, PSK binding, exporter, downgrade.</summary>
internal static class AqsCs14Checks
{
    private const ulong Epoch = 14;
    private const string Context = "4151533701000000000000000e000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string V_nopsk_transcript = "370e053540353cd40f9717db8c9c43acb5f3a78caabc6cad71d460360a370cba91636fb0c09ca1660c69bb94723ff1c5e7e74e25ba726e10e6177858a363fa64";
    private const string V_nopsk_client_to_server = "0f9a5a92f0d6236b215c4d80aff104ccc7ff37b9f79e130055d892fb01f56b8d";
    private const string V_nopsk_server_to_client = "dd523a8957b153d9275bcdc634008d4204d7b7567f26b058706cf4eeeed60075";
    private const string V_nopsk_client_confirm = "ac1c73da006176b117447f5ced3a09ff8490ebc18ae81483c0f30c22f0510a24";
    private const string V_nopsk_server_confirm = "048ef90ef66711312c859d4ff81819006bf83e42e97db8f1e0cabbcce97ad717";
    private const string V_nopsk_root = "30d2e9da52b41fadba7cca9bf1f86319ba208323fcc0c2043dd18b5aaa87edb05d3490d8e48bb0340f9a571afe9774a3fc3915cd00d2cb5bc8b577041adafde8";
    private const string V_nopsk_exporter = "f658b61d96254981871a19b23e7d9c29d2fba655283901930a0f2760fea7e816166d3218b5e0625ec18ef703172de5e47c48031251197f995e93c6df8b139fc4";
    private const string V_nopsk_client_confirmation = "ed3b0d7d3cbd0c5f90a5c072bd022710cd64c0474fc866cd718078159a95a084";
    private const string V_nopsk_server_confirmation = "6713df58fe8aee89685ef9957c8f4e5299ef2b71ef1317433e3e78e480fdf69d";
    private const string V_nopsk_export_test_32 = "5c3c5b15fefea53b9ccc6522bfdb0a53f793da91b2471824fef565f9b612e561";
    private const string V_psk_transcript = "bea9f0caa3d67adac61698a062b03fc79a0760989142a13fa2345568d63eed393c769ef22211b5c3351f371fee243b49c91b26a0804f07f200deae6f52146288";
    private const string V_psk_client_to_server = "1ac06e8f47afe143d55910b225ee694d01848f91204068eccf3cef517dc49bb9";
    private const string V_psk_server_to_client = "6ed76ad6afbb13d674bbea2c19afa212b9d29049d62cc6d530a2898451dd7d2a";
    private const string V_psk_client_confirm = "7d893804853905a0c4b7b3f05b4ee3150351b23facbf86d272e90e7475217ce5";
    private const string V_psk_server_confirm = "54fdc3483b93120b13e81111a7a710aeabb2ac422353478c9e34f2084476b8ea";
    private const string V_psk_root = "774adee87ecf493e56fcaf39886c87bcdca5000aa3f4136e8da4b3688674693590d2fa1c961570d02236a3073e921c4ef5697fba45fa8df7220ee1aed7488a48";
    private const string V_psk_exporter = "5344be3d407d3b06ea7dbc7e87dc2593bd342c0e12aca5d72e6c9298665af06b80e0127be3039a0e7cec814181ad89b83a91b0184d5122de8aa34907d6a3b45f";
    private const string V_psk_client_confirmation = "588e000a0d0273847ae798c64003a3403b568b42a56a35e2ec852115232f27ff";
    private const string V_psk_server_confirmation = "20f0b20cfe43590514a74ed250a186fb1ba957145c1f65540cdeaff034985fb5";
    private const string V_psk_export_test_32 = "81e818bc3e45f0c457069a92eac9b1461688fe18d954215e2b6f7667c2b3709e";
    private const string V_psk_frame_phase0_seq0 = "41514636000000000000000000000000004151534301000e000000000000000e00056b69642d31606162636465666768696a6bbea9f0caa3d67adac61698a062b03fc79a0760989142a13fa2345568d63eed393c769ef22211b5c3351f371fee243b49c91b26a0804f07f200deae6f521462885fbaa0ed25427e7f93f3be915acdd238555475611caa85a5792d65c62004b212aa9fd2974a00b277a0112b44852f555150c8e54a88a4be64d8eef9e5";
    private const string V_psk_phase1_root = "d92f878a0cefa42596bb073498fa8cc5aefa64c0931f45c866d78fc4fb20ca40413aaec5ca8034112368b41bd7c3ae02120a8911f20c4cee4ac15a45deca635d";
    private const string V_psk_phase1_client_to_server = "fd5320c6ca965877276348a817bcaa4b3d0d559eda4478c227e55ece4cdbc1a4";

    /// <summary>Deterministic checks against tools/aqs_cs11_reference.py --cs14 (no ML-KEM/ML-DSA provider needed).</summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] share = AqsCs14ServerShare.Build(Pattern(91, 11, 3), ct);
        byte[] ssKem = Enumerable.Range(0x40, 32).Select(static i => (byte)i).ToArray();
        byte[] ssEcdh = Enumerable.Range(0x80, 32).Select(static i => (byte)i).ToArray();
        byte[] psk = Enumerable.Range(0xA0, 32).Select(static i => (byte)i).ToArray();
        foreach (bool withPsk in new[] { false, true })
        {
            string m = withPsk ? "psk" : "nopsk";
            byte[] offer = AqsCs14Offer.Build(Pattern(91, 13, 5), ek, withPsk ? "psk-1"u8 : []);
            byte[] th = AqsCs14KeySchedule.Transcript(context, Pattern(2614, 3, 2), Pattern(2614, 5, 4), offer, share);
            Expect(th, Get($"{m}_transcript"), $"{m} transcript");
            var keys = AqsCs14KeySchedule.Derive(ssKem, ssEcdh, withPsk ? psk : new byte[32], th, Epoch, out byte[] root, out byte[] exporter);
            Expect(keys.C2S, Get($"{m}_client_to_server"), $"{m} client-to-server");
            Expect(keys.S2C, Get($"{m}_server_to_client"), $"{m} server-to-client");
            Expect(root, Get($"{m}_root"), $"{m} root");
            Expect(exporter, Get($"{m}_exporter"), $"{m} exporter secret");
            Expect(AqsCs14KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{m}_client_confirmation"), $"{m} client confirmation");
            Expect(AqsCs14KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{m}_server_confirmation"), $"{m} server confirmation");
            using var server = new AqsCs14Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{m}_export_test_32"), $"{m} exporter output");
            if (withPsk)
            {
                Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(V_psk_frame_phase0_seq0), "aad"u8)) == "cs14 phase 0", "phase-0 frame");
                AqsCs14KeySchedule.KeyUpdate(root, Enumerable.Range(0xC0, 32).Select(static i => (byte)i).ToArray(), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7), Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_psk_phase1_root, "phase-1 root");
                Expect(c2s1, V_psk_phase1_client_to_server, "phase-1 client-to-server");
            }
            keys.Clear();
        }
        Require(V_psk_client_to_server != V_nopsk_client_to_server, "PSK changes the keys");
    }

    /// <summary>End-to-end CS-14: ephemeral key agreement, mutual authentication, PSK binding, exporter, tampering, downgrade.</summary>
    internal static void HandshakeAndKeyAgreement()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] pskKey = RandomNumberGenerator.GetBytes(32);
        using var psk = new AqsCs14Psk("tenant-a/psk-2026"u8, pskKey);
        ulong n = 100;

        // Happy path, without and with a PSK. The server holds no long-term KEM or ECDH key.
        foreach (AqsCs14Psk? p in new[] { null, psk })
        {
            var (c, s) = Handshake(serverAuth, clientAuth, serverSpki, clientSpki, p, p, n++);
            using (c)
            using (s)
            {
                byte[] up = c.Encrypt("dek-1", "hello"u8, "aad"u8);
                Require(up[23] == 14 && up.AsSpan(0, 4).SequenceEqual("AQF6"u8), "CS-14 frame and marker");
                Require(s.Session.Decrypt("dek-1", up, "aad"u8).AsSpan().SequenceEqual("hello"u8), "c2s record");
                Require(c.Decrypt("dek-1", s.Session.Encrypt("dek-1", "ack"u8)).AsSpan().SequenceEqual("ack"u8), "s2c record");
                byte[] k1 = c.ExportKeyingMaterial("app-key", "v1"u8, 32);
                Require(k1.AsSpan().SequenceEqual(s.Session.ExportKeyingMaterial("app-key", "v1"u8, 32)), "exporter agrees");
                Require(!k1.AsSpan().SequenceEqual(c.ExportKeyingMaterial("app-key", "v2"u8, 32)), "exporter context separation");
                Require(!k1.AsSpan().SequenceEqual(c.ExportKeyingMaterial("app-key2", "v1"u8, 32)), "exporter label separation");
                AqsCs14Inbound atServer = s.Session.Open("dek-1", c.CreateKeyUpdateRequest());
                c.Open("dek-1", atServer.Reply!);
                Require(s.Session.Decrypt("dek-1", c.Encrypt("dek-1", [7]))[0] == 7, "record after key update");
                Throws(() => c.ExportKeyingMaterial("bad label", [], 32), "exporter label with space");
            }
        }

        // PSK mismatch in key: signatures verify, but key confirmation fails and the challenge survives.
        {
            using var wrong = new AqsCs14Psk("tenant-a/psk-2026"u8, RandomNumberGenerator.GetBytes(32));
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            var store = new InMemoryAqsCs7ReplayStore();
            Require(store.TryIssue(ctx), "issue");
            using var client = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx, psk);
            using var server = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, wrong);
            using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
            Throws(() => server.Accept(proof, store), "wrong PSK accepted");
            Require(store.TryConsume(ctx), "challenge survived the failed PSK attempt");
        }
        // PSK identity or mode mismatch is rejected before any key work.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var other = new AqsCs14Psk("tenant-b"u8, pskKey);
            using var withPsk = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx, psk);
            using var noPsk = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Require(AqsCs14Offer.ReadPskIdentity(withPsk.Offer).AsSpan().SequenceEqual("tenant-a/psk-2026"u8), "PSK identity readable");
            Throws(() => AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, withPsk.Offer, ctx, other), "PSK identity mismatch");
            Throws(() => AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, withPsk.Offer, ctx), "PSK offer without server PSK");
            Throws(() => AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, noPsk.Offer, ctx, psk), "server PSK without PSK offer");
        }
        // Tampering: a changed ciphertext in the response, or a changed key in the offer, breaks authentication.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var client = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx);
            using var server = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx);
            byte[] response = (byte[])server.Response.Clone();
            response[200] ^= 1;
            Throws(() => client.VerifyServerAndCreateClientProof(response, clientAuth), "tampered server share accepted");
            // The transcript binds the offer, so a response the server computed for a different (well-formed)
            // offer does not verify here. Flipping a bit inside the encapsulation key would instead be rejected
            // by the FIPS 203 modulus check some of the time, which would test the wrong thing.
            using var otherClient = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx);
            using var server2 = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, otherClient.Offer, ctx);
            Throws(() => client.VerifyServerAndCreateClientProof(server2.Response, clientAuth), "server answer to another offer accepted");
            // Fresh server randomness: two responses to one offer differ (ephemeral ECDH and encapsulation).
            using var server3 = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx);
            Require(!server.Response.AsSpan().SequenceEqual(server3.Response), "server share is ephemeral");
        }
        // Replay: a spent server handshake and a consumed challenge are both refused.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            var store = new InMemoryAqsCs7ReplayStore();
            Require(store.TryIssue(ctx), "issue");
            using var client = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx);
            var server = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx);
            using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
            using var accepted = server.Accept(proof, store);
            Throws(() => server.Accept(proof, store), "spent server handshake reused");
            using var again = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx);
            Throws(() => again.Accept(proof, store), "consumed challenge reused");
        }
        // Downgrade: CS-13 and CS-14 offers are not interchangeable, and CS-13 records do not open in CS-14 sessions.
        {
            using MLKem kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
            using ECDiffieHellman p256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
#pragma warning disable SYSLIB5006
            byte[] kemSpki = kem.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
            byte[] p256Spki = p256.ExportSubjectPublicKeyInfo();
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var cs13 = AqsCs13ClientHandshake.Start(serverSpki, clientSpki, kemSpki, p256Spki, ctx);
            Throws(() => AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, cs13.Offer, ctx), "CS-13 offer accepted by CS-14");
            using var cs14 = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs13ServerHandshake.CreateServerSignature(serverAuth, clientSpki, kemSpki, p256Spki, cs14.Offer, ctx), "CS-14 offer accepted by CS-13");
            byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
            byte[] th = RandomNumberGenerator.GetBytes(64), rk = RandomNumberGenerator.GetBytes(64), ex = RandomNumberGenerator.GetBytes(64);
            using var s13 = new AqsCs13Session(k1, k2, rk, th, 5, isClient: true);
            using var s14 = new AqsCs14Session(k1, k2, rk, ex, th, 5, isClient: false);
            byte[] frame = s13.Encrypt("k", [1]);
            Require(!s14.TryOpen("k", frame, new byte[frame.Length], out _), "CS-13 record accepted by CS-14 session");
        }
    }

    private static (AqsCs14Session Client, AqsCs14ServerAcceptance Server) Handshake(MLDsa serverAuth, MLDsa clientAuth,
        byte[] serverSpki, byte[] clientSpki, AqsCs14Psk? clientPsk, AqsCs14Psk? serverPsk, ulong epoch)
    {
        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", epoch);
        var store = new InMemoryAqsCs7ReplayStore();
        Require(store.TryIssue(ctx), "issue");
        using AqsCs14ClientHandshake client = AqsCs14ClientHandshake.Start(serverSpki, clientSpki,
            AqsCs7HandshakeContext.Parse(ctx.Export()), clientPsk);
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH14"u8) && client.Offer[6] == 14, "CS-14 offer marker");
        using AqsCs14ServerHandshake server = AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverPsk);
        using AqsCs14ClientProof proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
        AqsCs14ServerAcceptance accepted = server.Accept(proof, store);
        return (client.Complete(accepted.ServerConfirmation), accepted);
    }

    private static string Get(string key) =>
        (string)typeof(AqsCs14Checks).GetField("V_" + key, Reflection.BindingFlags.NonPublic | Reflection.BindingFlags.Static)!.GetValue(null)!;

    private static byte[] Pattern(int length, int multiplier, int offset) =>
        Enumerable.Range(0, length).Select(i => (byte)((i * multiplier + offset) & 0xFF)).ToArray();

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string label)
    {
        if (!actual.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new Exception($"AQS-CS-14 vector mismatch for {label}: {Convert.ToHexString(actual)}");
    }

    private static void Require(bool condition, string label)
    {
        if (!condition) throw new Exception($"AQS-CS-14 check failed: {label}");
    }

    private static void Throws(Action action, string label)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new Exception($"AQS-CS-14 check failed (no rejection): {label}");
    }
}
