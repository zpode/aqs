// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-15 checks: reference vectors for the three combiner modes (bootstrap, continued chain, chain with PSK),
/// the continuity chain end to end, its fail-closed rules, and one-step desynchronization recovery.
/// </summary>
internal static class AqsCs15Checks
{
    private const ulong Epoch = 15;
    private const string Context = "4151533701000000000000000f000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const ulong ChainIndex = 7;
    private const string V_chain_id = "0a0b6421e0f415225df65878bdf6456f";
    private const string V_bootstrap_transcript = "9e9ec42eb07a53e3df185904c304f1c647f1e9fe070d1a08fdb85a5e68cdc5823b156eb8e216f6da88e5566f1f9807662b453f6ee41220f901df58462571ebd1";
    private const string V_bootstrap_client_to_server = "921f7e43c0a1667989be6edc4062666459d92c0967f8b481dab16064ca10d116";
    private const string V_bootstrap_server_to_client = "c89f0e0a856dad9329a1bcf269fc0f1ba734b319c63d15e08899e0f5986f717c";
    private const string V_bootstrap_root = "2b8f28afccf560c8f5e58371e61fc6cbe9d073334ff0fcd4aa912f06ec2d9624dbc82231567772081f7ebf99d45e969761ca9d8cc82500c5cb1f4fe13e2150ad";
    private const string V_bootstrap_exporter = "1307789713dbd89a7a4064ba822e764c9bea23632c0b8d699c3e63c2b05c1b77d9b723068d6bd877b19331d5d4bd35b9b499b875ead56c0383a7eaf16671a357";
    private const string V_bootstrap_continuity = "d6528dc309719189ff07be3733dcc271015114018f1ed8e1b99843a723615046";
    private const string V_bootstrap_client_confirmation = "4f10725fe77238918ba03dbed4b80a73ff100adb4c950a3e62c008c134d5ed7c";
    private const string V_bootstrap_server_confirmation = "8f9db66a1f2573e6e6a79d969e840576802f05fb17b97db16c3c11232e4f2b96";
    private const string V_bootstrap_export_test_32 = "7a8387e883569a6a79d55fdf248899bec61a04f67f9eb8b3f019bddc3035f42e";
    private const string V_chain_transcript = "9f17882779ba799ca32e584cc7d9001aa7ec15543e53200b4717a412ef0f2a7665b0add253171d953e9a69492a282416a44f9318d237e934b63ed0eb0217774e";
    private const string V_chain_client_to_server = "6cadc881d16c9e73fef67896dc431e3932a1f7a8c30bc40d0c362ef0d867fce5";
    private const string V_chain_server_to_client = "679ab35c416c0389aba49a4ffbc11289a88fc35aa461d3ab6750b5f97154e642";
    private const string V_chain_root = "f0078d8bb18d6e0b7f366bf4810bfbc7ccc9eff02c80719de520a33caf51d0bde4c06e348d39fa0cbf1662bd19f90ef37a3b8ec812ff0c601488290d95f63b5d";
    private const string V_chain_exporter = "37ca5a8c271c9810fdd4d5b0b64bf54a23d14ed59edd652ff57ca1c01944bc576a3e90153c138e5c5d7508d9f3551c184dc8456eb2f4fe9b1ffeb39dc5be2bde";
    private const string V_chain_continuity = "8c9f9ab57e74874868e6b0c20de270fa95fa4730da171303092937577d9c8925";
    private const string V_chain_client_confirmation = "d6b055489f12433d731438475cb22d444f49ae6f00acb5c3cb10483f09a14c64";
    private const string V_chain_server_confirmation = "8fe05441e80afd3901076738bfdcae0c08f6c9a4ec53d6f0859a62a05bfab137";
    private const string V_chain_export_test_32 = "979fb9f6e480d6e9e7baaeae3fa2aa7e344ed43f37d7bb226301096c2f4a845e";
    private const string V_chain_chain_binder = "015e693a6fde838ec72466b549fb391d8cbdb007836b02bf15c60ad639be9ace";
    private const string V_chainpsk_transcript = "04fff5aaccaab476ea27b0f8acd5d81afa1851c0f3deb3170d77685dc73a662491ed84de2488974a9d473e71306a587751e6894335fdc7c081a1b86da882a39f";
    private const string V_chainpsk_client_to_server = "a7424ef643392c813672b6762cd7b4435177c75d301a51b128b1125842895012";
    private const string V_chainpsk_server_to_client = "807e88a085b0b27ea4ea567a299a44c3293afcba8edc5f466bc0472467ad1ed4";
    private const string V_chainpsk_root = "063b7043696b60291874ae3876474dee21576f06100358589c7025592042507172f06e0cd61a1b03d792d3af76b70fefe718f3a67043c92773fee5b8271e455c";
    private const string V_chainpsk_exporter = "bf2d79be9af2965148036724079a94b5a9cb8ce874c7b42f2d2454033acc49efde68c51862b98fcc3648840e6457c181404d490a73d19623b31a13d7fe00580d";
    private const string V_chainpsk_continuity = "97caad8e8063174b0014f9fbd06278fa7cc9a9090013bdfac037c16c44062a4e";
    private const string V_chainpsk_client_confirmation = "a806c13a6979ddc4d813231bc8719f544640990e6e320bfc11aa53e57ef1e4a5";
    private const string V_chainpsk_server_confirmation = "34f90de547061df6b3b772a0f4d65ae3871378754b7b234d10c0bd13e1741a1d";
    private const string V_chainpsk_export_test_32 = "7bc4d8357ccd4840c402aacb84ad2e573aaf86317e810a737229abfae2eef460";
    private const string V_chainpsk_chain_binder = "ffc84974b491cbb756f890cbdc9b8588e16088f4b0798ddad88cbca09c7bdb8c";
    private const string V_chainpsk_frame_phase0_seq0 = "41514637000000000000000000000000004151534301000f000000000000000f00056b69642d31606162636465666768696a6b04fff5aaccaab476ea27b0f8acd5d81afa1851c0f3deb3170d77685dc73a662491ed84de2488974a9d473e71306a587751e6894335fdc7c081a1b86da882a39f50a425b8d017e04bc815e6132e782ab6697a2153feab3954910d0a0a16efc0a13f8bb9225e58426bf3527068db39c38f38c96584571fdf0f7dd2e706";
    private const string V_chainpsk_phase1_root = "776cb5de2844602e13fd02ef4ee5bdedcb911940ea236764044520686c2b7804aa60363fa6816b89810528be190c63c7f1fcc1e04d2c7074ec89d54584088f6a";
    private const string V_chainpsk_phase1_client_to_server = "242753664080983b20de06a8557f842fdec04f08e9ed98f0432e8c217388a65c";

    /// <summary>Deterministic checks against tools/aqs_cs11_reference.py --cs15 (no ML-KEM/ML-DSA provider needed).</summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] serverMldsa = Pattern(2614, 3, 2), clientMldsa = Pattern(2614, 5, 4);
        byte[] clientP256 = Pattern(91, 13, 5);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] share = AqsCs15ServerShare.Build(Pattern(91, 11, 3), ct);
        byte[] ssKem = Sequence(0x40), ssEcdh = Sequence(0x80), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] zero = new byte[32];

        byte[] chainId = AqsCs15ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);
        Expect(chainId, V_chain_id, "chain identifier");

        // (mode, PSK identity, PSK, chain, chain index)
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
                : AqsCs15KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientP256, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs15Offer.Build(clientP256, ek, pskId, index, binder);
            Require(AqsCs15Offer.ReadChainIndex(offer) == index, $"{mode} chain index readable");
            byte[] th = AqsCs15KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs15KeySchedule.Derive(ssKem, ssEcdh, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs15KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs15KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs15Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(V_chainpsk_frame_phase0_seq0), "aad"u8)) == "cs15 phase 0", "phase-0 frame");
                AqsCs15KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase-1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase-1 client-to-server");
            }
            keys.Clear();
        }
        // The chain is a real combiner input: with everything else fixed, it changes every derived key.
        Require(V_chain_client_to_server != V_bootstrap_client_to_server, "the chain changes the keys");
        Require(V_chainpsk_client_to_server != V_chain_client_to_server, "the PSK changes the keys");
    }

    /// <summary>
    /// End-to-end CS-15: the chain bootstraps, advances, survives a one-step desynchronization, and cannot be
    /// stripped, forged or replayed across identity pairs.
    /// </summary>
    internal static void ContinuityChain()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] pskKey = RandomNumberGenerator.GetBytes(32);
        using var psk = new AqsCs15Psk("tenant-a/psk-2026"u8, pskKey);
        ulong n = 100;

        using var clientChain = new AqsCs15ContinuityChain(serverSpki, clientSpki);
        using var serverChain = new AqsCs15ContinuityChain(serverSpki, clientSpki);
        Require(!clientChain.HasChain && clientChain.Index == 0, "a fresh chain holds nothing");
        Require(clientChain.ChainId.AsSpan().SequenceEqual(serverChain.ChainId), "both sides derive one chain identifier");

        // First contact bootstraps the chain; later handshakes carry it, and both sides stay in step.
        for (ulong round = 1; round <= 3; round++)
        {
            var (c, s) = Handshake(serverAuth, clientAuth, serverSpki, clientSpki, clientChain, serverChain,
                round == 3 ? psk : null, round == 3 ? psk : null, n++);
            using (c)
            using (s)
            {
                byte[] up = c.Encrypt("dek-1", "hello"u8, "aad"u8);
                Require(up[23] == 15 && up.AsSpan(0, 4).SequenceEqual("AQF7"u8), "CS-15 frame and marker");
                Require(s.Session.Decrypt("dek-1", up, "aad"u8).AsSpan().SequenceEqual("hello"u8), "c2s record");
                Require(c.Decrypt("dek-1", s.Session.Encrypt("dek-1", "ack"u8)).AsSpan().SequenceEqual("ack"u8), "s2c record");
                byte[] k1 = c.ExportKeyingMaterial("app-key", "v1"u8, 32);
                Require(k1.AsSpan().SequenceEqual(s.Session.ExportKeyingMaterial("app-key", "v1"u8, 32)), "exporter agrees");
                AqsCs15Inbound atServer = s.Session.Open("dek-1", c.CreateKeyUpdateRequest());
                c.Open("dek-1", atServer.Reply!);
                Require(s.Session.Decrypt("dek-1", c.Encrypt("dek-1", [7]))[0] == 7, "record after key update");
            }
            Require(clientChain.Index == round && serverChain.Index == round, $"both chains advanced to {round}");
            Require(clientChain.HasChain && serverChain.HasChain, "the chain is in use after first contact");
        }

        // Persistence: a chain round-trips, and one exported for a different pair is refused.
        {
            byte[] exported = clientChain.Export();
            using var restored = AqsCs15ContinuityChain.Import(exported, serverSpki, clientSpki);
            Require(restored.Index == clientChain.Index && restored.ChainId.AsSpan().SequenceEqual(clientChain.ChainId),
                "chain state round trip");
            using MLDsa stranger = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
            byte[] strangerSpki = stranger.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
            Throws(() => AqsCs15ContinuityChain.Import(exported, strangerSpki, clientSpki), "chain imported for another pair");
            byte[] corrupt = (byte[])exported.Clone();
            corrupt[8] = 9;
            Throws(() => AqsCs15ContinuityChain.Import(corrupt, serverSpki, clientSpki), "malformed chain state imported");
            // A chain from another identity pair cannot be presented for this one.
            using var foreignChain = new AqsCs15ContinuityChain(strangerSpki, clientSpki);
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            Throws(() => AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx, foreignChain), "foreign chain used");
        }

        // Fail-closed: continuity cannot be stripped, and it cannot be claimed where none is held.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var stripped = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, stripped.Offer, ctx, serverChain),
                "chain-less offer accepted by a server holding a chain");
            using var fresh = new AqsCs15ContinuityChain(serverSpki, clientSpki);
            using var claiming = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx, clientChain);
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, claiming.Offer, ctx, fresh),
                "chain claimed against a server holding none");
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, claiming.Offer, ctx),
                "chain claimed with no server chain at all");
        }

        // A wrong chain secret at the right index fails the binder, and a tampered binder is rejected.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var client = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx, clientChain);
            byte[] tampered = (byte[])client.Offer.Clone();
            tampered[^1] ^= 1;
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, tampered, ctx, serverChain), "tampered binder accepted");
            // A binder is bound to its offer: moving a valid one onto a different offer fails.
            var ctx2 = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var other = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx2, clientChain);
            byte[] swapped = (byte[])other.Offer.Clone();
            client.Offer.AsSpan(^32..).CopyTo(swapped.AsSpan(^32..));
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, swapped, ctx2, serverChain), "binder replayed onto another offer");
        }

        // Desynchronization: the server accepts but the client never completes, so the server is one ahead.
        // The next handshake recovers through the server's previous value and leaves both at the same index.
        {
            ulong before = serverChain.Index;
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            var store = new InMemoryAqsCs7ReplayStore();
            Require(store.TryIssue(ctx), "issue");
            using (var client = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx, clientChain))
            using (var server = AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverChain))
            {
                using var proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
                using var accepted = server.Accept(proof, store);
                // The client is cut off here: it never calls Complete, so its chain does not advance.
            }
            Require(serverChain.Index == before + 1 && clientChain.Index == before, "server is one ahead after the cut");
            var (c, s) = Handshake(serverAuth, clientAuth, serverSpki, clientSpki, clientChain, serverChain, null, null, n++);
            c.Dispose();
            s.Dispose();
            Require(clientChain.Index == serverChain.Index, "one recovery resynchronizes the pair");
            Require(clientChain.Index == before + 1, "recovery lands on the client's own next index");
            // And the pair keeps working from there.
            var (c2, s2) = Handshake(serverAuth, clientAuth, serverSpki, clientSpki, clientChain, serverChain, null, null, n++);
            c2.Dispose();
            s2.Dispose();
            Require(clientChain.Index == serverChain.Index && clientChain.Index == before + 2, "the chain continues after recovery");
        }

        // Downgrade: CS-14 and CS-15 offers and records are not interchangeable.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var cs14 = AqsCs14ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, cs14.Offer, ctx), "CS-14 offer accepted by CS-15");
            using var cs15 = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs14ServerHandshake.Respond(serverAuth, clientSpki, cs15.Offer, ctx), "CS-15 offer accepted by CS-14");
            byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
            byte[] th = RandomNumberGenerator.GetBytes(64), rk = RandomNumberGenerator.GetBytes(64), ex = RandomNumberGenerator.GetBytes(64);
            using var s14 = new AqsCs14Session(k1, k2, rk, ex, th, 5, isClient: true);
            using var s15 = new AqsCs15Session(k1, k2, rk, ex, th, 5, isClient: false);
            byte[] frame = s14.Encrypt("k", [1]);
            Require(!s15.TryOpen("k", frame, new byte[frame.Length], out _), "CS-14 record accepted by CS-15 session");
        }
    }

    private static (AqsCs15Session Client, AqsCs15ServerAcceptance Server) Handshake(MLDsa serverAuth, MLDsa clientAuth,
        byte[] serverSpki, byte[] clientSpki, AqsCs15ContinuityChain? clientChain, AqsCs15ContinuityChain? serverChain,
        AqsCs15Psk? clientPsk, AqsCs15Psk? serverPsk, ulong epoch)
    {
        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", epoch);
        var store = new InMemoryAqsCs7ReplayStore();
        Require(store.TryIssue(ctx), "issue");
        using AqsCs15ClientHandshake client = AqsCs15ClientHandshake.Start(serverSpki, clientSpki,
            AqsCs7HandshakeContext.Parse(ctx.Export()), clientChain, clientPsk);
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH15"u8) && client.Offer[6] == 15, "CS-15 offer marker");
        using AqsCs15ServerHandshake server = AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverChain, serverPsk);
        using AqsCs15ClientProof proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
        AqsCs15ServerAcceptance accepted = server.Accept(proof, store);
        return (client.Complete(accepted.ServerConfirmation), accepted);
    }

    private static string Get(string key) =>
        (string)typeof(AqsCs15Checks).GetField("V_" + key, Reflection.BindingFlags.NonPublic | Reflection.BindingFlags.Static)!.GetValue(null)!;

    private static byte[] Pattern(int length, int multiplier, int offset) =>
        Enumerable.Range(0, length).Select(i => (byte)((i * multiplier + offset) & 0xFF)).ToArray();

    private static byte[] Sequence(int start) =>
        Enumerable.Range(start, 32).Select(static i => (byte)i).ToArray();

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string label)
    {
        if (!actual.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new Exception($"AQS-CS-15 vector mismatch for {label}: {Convert.ToHexString(actual)}");
    }

    private static void Require(bool condition, string label)
    {
        if (!condition) throw new Exception($"AQS-CS-15 check failed: {label}");
    }

    private static void Throws(Action action, string label)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new Exception($"AQS-CS-15 check failed (no rejection): {label}");
    }
}
