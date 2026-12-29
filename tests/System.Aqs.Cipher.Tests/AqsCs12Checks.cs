// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>AQS-CS-12 checks: independent reference vectors, ratchet boundary, handshake, binding, downgrade.</summary>
internal static class AqsCs12Checks
{
    private const ulong Epoch = 9;
    private const string Context = "41515337010000000000000009000000006b2b4d80000000006b2b4df8202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string Transcript = "c59a61d5a5780461d792489fc3d18003b94398b78495536b6b801f0f23ad6eba48a3cd4ae3ed69732ddbaac7acd4aec4901d26c1b794f701057be0f9fad74e67";
    private const string ClientToServer = "f8a7c0336651900983f6a69be219418c8ea34729b1b041ff2f92d30b21cf9761";
    private const string ServerToClient = "6bb75f3c205cca603a94258674ceb087cee38bd5b4a3d0d787824189f80aaed9";
    private const string ClientConfirmation = "2c3d6f948b590862aa70cac01aade8928418d159c1ca139b181ed27077401d79";
    private const string ServerConfirmation = "2429b02f1e72542b9781d31a4666751c4f1d26670fe3fe6099e69613e644d160";
    private const string Generation1TrafficKey = "89ce6ebcb0b58067637b1f104fc15e4b76c75d830351b5d9eaedc7bec915a87c";
    private const string FrameSeq65535 = "41514634000000000000ffff4151534301000c000000000000000900056b69642d31202122232425262728292a2bc59a61d5a5780461d792489fc3d18003b94398b78495536b6b801f0f23ad6eba48a3cd4ae3ed69732ddbaac7acd4aec4901d26c1b794f701057be0f9fad74e67f55195d2e68cef2210947bdf86631232fbbdee85cc657d0dab536f07d60d7999262c2cadc2d2e2e55a0cfbf04aa8e0bb748c52ccc0d9508d1fe78e9d";
    private const string FrameSeq65536 = "4151463400000000000100004151534301000c000000000000000900056b69642d31303132333435363738393a3bc59a61d5a5780461d792489fc3d18003b94398b78495536b6b801f0f23ad6eba48a3cd4ae3ed69732ddbaac7acd4aec4901d26c1b794f701057be0f9fad74e6777c4b8188f6190d0b400746062c2e5c79b462d2e229ccc68e68e191c8473bd496eaa3b49b381326fd3c317473b70f749e6dea0699a03248d5d0ca817";

    /// <summary>Deterministic checks against tools/aqs_cs11_reference.py --cs12 (no ML-KEM/ML-DSA provider needed).</summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] offer = new AqsCs12Offer(Pattern(91, 13, 5), Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 17, 9)).Export();
        byte[] transcript = AqsCs12KeySchedule.Transcript(context, Pattern(2614, 3, 2), Pattern(2614, 5, 4),
            Pattern(1590, 7, 1), Pattern(91, 11, 3), offer);
        Expect(transcript, Transcript, "transcript");
        byte[] ssKem = Enumerable.Range(0x40, 32).Select(static i => (byte)i).ToArray();
        byte[] ssEcdh = Enumerable.Range(0x80, 32).Select(static i => (byte)i).ToArray();
        var keys = AqsCs12KeySchedule.Derive(ssKem, ssEcdh, transcript, Epoch);
        Expect(keys.C2S, ClientToServer, "client-to-server");
        Expect(keys.S2C, ServerToClient, "server-to-client");
        Expect(AqsCs12KeySchedule.Confirmation(keys.ClientConfirm, "client", transcript), ClientConfirmation, "client confirmation");
        Expect(AqsCs12KeySchedule.Confirmation(keys.ServerConfirm, "server", transcript), ServerConfirmation, "server confirmation");
        Expect(AqsCs12KeySchedule.Ratchet(keys.C2S, Epoch, 1), Generation1TrafficKey, "ratchet generation 1");

        // A real receiving session at seq 65535 opens the last generation-0 frame, ratchets on the
        // authenticated sequence boundary, then opens the first generation-1 frame.
        using (var server = new AqsCs12Session(keys.C2S, keys.S2C, transcript, Epoch, isClient: false,
                   startSequence: AqsCs12Session.RatchetIntervalRecords - 1))
        {
            Require(server.Generations.Receive == 0, "start generation");
            Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(FrameSeq65535), "aad"u8)) == "generation 0", "gen-0 frame");
            Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(FrameSeq65536), "aad"u8)) == "generation 1", "gen-1 frame");
            Require(server.Generations.Receive == 1, "ratcheted generation");
        }
        // The generation-1 frame must not open under generation-0 keys (forced via a session that
        // expects seq 65536 but was never ratcheted is impossible by construction; instead mutate the
        // sequence so the frame is presented at gen 0 and must fail closed).
        using (var server = new AqsCs12Session(keys.C2S, keys.S2C, transcript, Epoch, isClient: false,
                   startSequence: AqsCs12Session.RatchetIntervalRecords - 1))
        {
            byte[] relabeled = Convert.FromHexString(FrameSeq65536);
            relabeled[10] = 0xff; relabeled[11] = 0xff; relabeled[9] = 0x00; // seq 65535
            Require(!server.TryOpen("kid-1", relabeled, new byte[relabeled.Length], out _, "aad"u8), "cross-generation frame accepted");
        }
        keys.Clear();
    }

    /// <summary>End-to-end handshake plus binding, freshness, downgrade, and ratchet behavior.</summary>
    internal static void HandshakeAndSession()
    {
        using MLKem serverKem = MLKem.GenerateKey(MLKemAlgorithm.MLKem1024);
        using ECDiffieHellman serverP256 = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa otherClient = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] kemSpki = serverKem.ExportSubjectPublicKeyInfo();
        byte[] serverAuthSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientAuthSpki = clientAuth.ExportSubjectPublicKeyInfo();
        byte[] otherClientSpki = otherClient.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        byte[] p256Spki = serverP256.ExportSubjectPublicKeyInfo();

        

        // Happy path through the explicit CS-12 entry point.
        var context = AqsCs7HandshakeContext.Create("client.example", "server.example", 42);
        var store = new InMemoryAqsCs7ReplayStore();
        Require(store.TryIssue(context), "issue");
        using (AqsCs12ClientHandshake client = AqsCs12ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, context))
        {
            Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH12"u8) && client.Offer[6] == 12, "CS-12 offer marker");
            byte[] signature = AqsCs12ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, client.Offer, context);
            using AqsCs12ClientProof proof = client.VerifyServerAndCreateClientProof(signature, clientAuth);
            using AqsCs12ServerAcceptance server = AqsCs12ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki,
                kemSpki, p256Spki, client.Offer, context, clientAuthSpki, proof, store);
            using AqsCs12Session session = client.Complete(server.ServerConfirmation);

            byte[] aad = "tenant=a"u8.ToArray();
            for (int i = 0; i < 3; i++)
            {
                byte[] up = session.Encrypt("dek-1", Encoding.UTF8.GetBytes($"c2s {i}"), aad);
                Require(up[18] == 12, "record profile marker 12");
                Require(Encoding.UTF8.GetString(server.Session.Decrypt("dek-1", up, aad)) == $"c2s {i}", "c2s record");
                Require(!server.Session.TryOpen("dek-1", up, new byte[up.Length], out _, aad), "replayed record accepted");
                byte[] down = server.Session.Encrypt("dek-1", Encoding.UTF8.GetBytes($"s2c {i}"), aad);
                Require(Encoding.UTF8.GetString(session.Decrypt("dek-1", down, aad)) == $"s2c {i}", "s2c record");
            }

            // A second acceptance of the same challenge must fail (atomic one-use).
            Throws(() => AqsCs12ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki, kemSpki, p256Spki,
                client.Offer, context, clientAuthSpki, proof, store), "challenge reuse");
        }

        // Authentication-key binding: the server signed for clientAuthSpki, so a client that declared
        // a different key in its transcript cannot verify the server signature (key substitution).
        var ctx2 = AqsCs7HandshakeContext.Create("client.example", "server.example", 43);
        using (var client = AqsCs12ClientHandshake.Start(serverAuthSpki, otherClientSpki, kemSpki, p256Spki, ctx2))
        {
            byte[] signature = AqsCs12ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, client.Offer, ctx2);
            Throws(() => client.VerifyServerAndCreateClientProof(signature, otherClient), "server signature over a different client key accepted");
        }
        // The client must hold the private key for the SPKI it bound into the transcript.
        var ctx3 = AqsCs7HandshakeContext.Create("client.example", "server.example", 44);
        using (var client = AqsCs12ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, ctx3))
        {
            byte[] signature = AqsCs12ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, client.Offer, ctx3);
            Throws(() => client.VerifyServerAndCreateClientProof(signature, otherClient), "mismatched client private key accepted");
        }
        // Server must reject a proof verified against a different trusted client key, and must not consume the challenge.
        var ctx4 = AqsCs7HandshakeContext.Create("client.example", "server.example", 45);
        var store4 = new InMemoryAqsCs7ReplayStore();
        Require(store4.TryIssue(ctx4), "issue 4");
        using (var client = AqsCs12ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, ctx4))
        {
            byte[] signature = AqsCs12ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, client.Offer, ctx4);
            using var proof = client.VerifyServerAndCreateClientProof(signature, clientAuth);
            Throws(() => AqsCs12ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki, kemSpki, p256Spki,
                client.Offer, ctx4, otherClientSpki, proof, store4), "proof under wrong trusted client key accepted");
            using var accepted = AqsCs12ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki, kemSpki, p256Spki,
                client.Offer, ctx4, clientAuthSpki, proof, store4);
            Require(accepted.ServerConfirmation.Length == 32, "challenge survived the failed attempt");
        }

        // Downgrade: a CS-11 offer is rejected by CS-12, and CS-11 records are rejected by CS-12 sessions.
        var ctx5 = AqsCs7HandshakeContext.Create("client.example", "server.example", 46);
        using (var cs11 = AqsSessionBootstrap.StartClient(serverAuthSpki, kemSpki, p256Spki, ctx5))
            Throws(() => AqsCs12ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, cs11.Offer, ctx5), "CS-11 offer accepted by CS-12");

        // Ratchet erases the old generation: use a test-only start just below the boundary.
        byte[] c2s = RandomNumberGenerator.GetBytes(32), s2c = RandomNumberGenerator.GetBytes(32), th = RandomNumberGenerator.GetBytes(64);
        ulong start = AqsCs12Session.RatchetIntervalRecords - 2;
        using var a = new AqsCs12Session(c2s, s2c, th, 5, isClient: true, startSequence: start);
        using var b = new AqsCs12Session(c2s, s2c, th, 5, isClient: false, startSequence: start);
        for (int i = 0; i < 4; i++)
        {
            byte[] f = a.Encrypt("k", [(byte)i]);
            Require(b.Decrypt("k", f)[0] == i, "record across ratchet boundary");
        }
        Require(a.Generations.Send == 1 && b.Generations.Receive == 1, "both sides ratcheted in lockstep");
        var cs11Session = new AqsCs4Session(new AqsCs3Session(c2s, s2c, th, 5, isClient: true, profileMarker: 11));
        using (cs11Session)
        using (var fresh = new AqsCs12Session(c2s, s2c, th, 5, isClient: false))
        {
            byte[] cs11Frame = cs11Session.Encrypt("k", [1]);
            Require(!fresh.TryOpen("k", cs11Frame, new byte[cs11Frame.Length], out _), "CS-11 record accepted by CS-12 session");
        }
    }

    private static byte[] Pattern(int length, int multiplier, int offset) =>
        Enumerable.Range(0, length).Select(i => (byte)((i * multiplier + offset) & 0xFF)).ToArray();

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string label)
    {
        if (!actual.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new Exception($"AQS-CS-12 vector mismatch for {label}: {Convert.ToHexString(actual)}");
    }

    private static void Require(bool condition, string label)
    {
        if (!condition) throw new Exception($"AQS-CS-12 check failed: {label}");
    }

    private static void Throws(Action action, string label)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        throw new Exception($"AQS-CS-12 check failed (no rejection): {label}");
    }
}
