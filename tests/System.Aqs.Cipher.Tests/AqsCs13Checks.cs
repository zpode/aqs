// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>AQS-CS-13 checks: reference vectors, key-update healing, phase switching, downgrade.</summary>
internal static class AqsCs13Checks
{
    private const ulong Epoch = 13;
    private const string Context = "4151533701000000000000000d000000006b2b4d80000000006b2b4df8404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string Transcript = "4e00e9a27ce97783897ba0d8f25bbfde3d1f5823dd96d4cf8a353ca5669354793a1f07c690f2715e1d5924f716946eb8f142b267b877f0edbb0394797fdf31ee";
    private const string ClientToServer = "5b25a09d4b06234a104d9b2c1df6179026df854ea540ad8da12169f59c2c093c";
    private const string ServerToClient = "28994d4248e308d20ef32b9dd159ed16c4ee54dd25ad370e7b75bb40b28772a3";
    private const string Root = "d975269ed902ca0e229cf215cdf8c1079b2db5ccef775c84da280156e44069f505887ee9eae0926d55b721777e7bd5b575af45045f2fda7a5d2e84b0dbcd3875";
    private const string ClientConfirmation = "1bea02e30d2c356c537424a23b20d21f020a0755b72850f26d7bba5ab7bee2a3";
    private const string ServerConfirmation = "b53d43a0f569e25cb2cd07bd593063aad185c04e7f15f8432017db4a9d024e8e";
    private const string Phase1Root = "4199300e52af0f9fdafe8ed56b7000942e47f5a1732a138f3361f3bba599764adf42d94515e9a78d12fead6d73f044cca2002378b7fcc4885f9083e14ee9663c";
    private const string Phase1ClientToServer = "a6eb960ac67b8f8510d088e0b4129dcecddd42df8376806d95d96ccb751e3b00";
    private const string Phase1ServerToClient = "c11bc3e202cf554b0a544270ef8b5bff428cc8fbb9cd7f19b35a958803e66e1f";
    private const string Phase0RatchetG1 = "9a6c6e1d401a7fc72b14105dd3aac0614e98936ad49e9151eb54edab87cb81b2";
    private const string FramePhase0Seq0 = "41514635000000000000000000000000004151534301000d000000000000000d00056b69642d31404142434445464748494a4b4e00e9a27ce97783897ba0d8f25bbfde3d1f5823dd96d4cf8a353ca5669354793a1f07c690f2715e1d5924f716946eb8f142b267b877f0edbb0394797fdf31eefaa88e7532488073a7901eb580360955ccf860e159c0a530f0fb42576e170b992d621b1ca224cd02de8fbd8747ebb4b114cbe0d1692ac7";
    private const string FramePhase1Seq5 = "41514635000000000000000500000001004151534301000d000000000000000d00056b69642d31505152535455565758595a5b4e00e9a27ce97783897ba0d8f25bbfde3d1f5823dd96d4cf8a353ca5669354793a1f07c690f2715e1d5924f716946eb8f142b267b877f0edbb0394797fdf31ee79aacbe82fa4f0d80b87c5d195b811edaedaecc9c0d536582c58f41d92d57bffe9e524ff654a2adfbcdb7946878713e1b53623ac942b9d";

    /// <summary>Deterministic checks against tools/aqs_cs11_reference.py --cs13 (no ML-KEM/ML-DSA provider needed).</summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] offer = new AqsCs13Offer(Pattern(91, 13, 5), Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 17, 9)).Export();
        byte[] transcript = AqsCs13KeySchedule.Transcript(context, Pattern(2614, 3, 2), Pattern(2614, 5, 4),
            Pattern(1590, 7, 1), Pattern(91, 11, 3), offer);
        Expect(transcript, Transcript, "transcript");
        byte[] ssKem = Enumerable.Range(0x40, 32).Select(static i => (byte)i).ToArray();
        byte[] ssEcdh = Enumerable.Range(0x80, 32).Select(static i => (byte)i).ToArray();
        var keys = AqsCs13KeySchedule.Derive(ssKem, ssEcdh, transcript, Epoch, out byte[] root);
        Expect(keys.C2S, ClientToServer, "client-to-server");
        Expect(keys.S2C, ServerToClient, "server-to-client");
        Expect(root, Root, "root RK_0");
        Expect(AqsCs13KeySchedule.Confirmation(keys.ClientConfirm, "client", transcript), ClientConfirmation, "client confirmation");
        Expect(AqsCs13KeySchedule.Confirmation(keys.ServerConfirm, "server", transcript), ServerConfirmation, "server confirmation");
        Expect(AqsCs13KeySchedule.Ratchet(keys.C2S, Epoch, 0, 1), Phase0RatchetG1, "phase-0 ratchet generation 1");

        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1);
        byte[] ss = Enumerable.Range(0xC0, 32).Select(static i => (byte)i).ToArray();
        AqsCs13KeySchedule.KeyUpdate(root, ss, transcript, Epoch, 1, ek, ct, out byte[] root1, out byte[] c2s1, out byte[] s2c1);
        Expect(root1, Phase1Root, "root RK_1");
        Expect(c2s1, Phase1ClientToServer, "phase-1 client-to-server");
        Expect(s2c1, Phase1ServerToClient, "phase-1 server-to-client");

        // A real receiving session opens the phase-0 frame at seq 0.
        using (var server = new AqsCs13Session(keys.C2S, keys.S2C, root, transcript, Epoch, isClient: false))
            Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(FramePhase0Seq0), "aad"u8)) == "phase 0", "phase-0 frame");

        // A session at seq 5 that applied update 1 opens the phase-1 frame and switches receive phase.
        using (var server = new AqsCs13Session(keys.C2S, keys.S2C, root, transcript, Epoch, isClient: false, startSequence: 5))
        {
            server.ApplyKeyUpdate(ek, ct, ss, 1);
            Require(server.State.SendPhase == 1 && server.State.ReceivePhase == 0, "send switched, receive pending");
            Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(FramePhase1Seq5), "aad"u8)) == "phase 1", "phase-1 frame");
            Require(server.State.ReceivePhase == 1, "receive switched on first phase-1 frame");
        }
        // Without the update the phase-1 frame is rejected, also when relabeled as phase 0 (old keys cannot open it).
        using (var server = new AqsCs13Session(keys.C2S, keys.S2C, root, transcript, Epoch, isClient: false, startSequence: 5))
        {
            byte[] frame = Convert.FromHexString(FramePhase1Seq5);
            Require(!server.TryOpen("kid-1", frame, new byte[frame.Length], out _, "aad"u8), "phase-1 frame without update");
            frame[15] = 0;
            Require(!server.TryOpen("kid-1", frame, new byte[frame.Length], out _, "aad"u8), "phase-1 frame relabeled to phase 0");
        }
        // A different update secret gives different phase keys (the fresh KEM secret is mixed in).
        using (var server = new AqsCs13Session(keys.C2S, keys.S2C, root, transcript, Epoch, isClient: false, startSequence: 5))
        {
            byte[] otherSs = (byte[])ss.Clone();
            otherSs[0] ^= 1;
            server.ApplyKeyUpdate(ek, ct, otherSs, 1);
            byte[] frame = Convert.FromHexString(FramePhase1Seq5);
            Require(!server.TryOpen("kid-1", frame, new byte[frame.Length], out _, "aad"u8), "phase-1 frame under a different update secret");
        }
        keys.Clear();
    }

    /// <summary>End-to-end handshake, repeated healing key updates in both directions, and downgrade rejection.</summary>
    internal static void HandshakeAndKeyUpdate()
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

        var context = AqsCs7HandshakeContext.Create("client.example", "server.example", 42);
        var store = new InMemoryAqsCs7ReplayStore();
        Require(store.TryIssue(context), "issue");
        using AqsCs13ClientHandshake client = AqsCs13ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, context);
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH13"u8) && client.Offer[6] == 13, "CS-13 offer marker");
        byte[] signature = AqsCs13ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, client.Offer, context);
        using AqsCs13ClientProof proof = client.VerifyServerAndCreateClientProof(signature, clientAuth);
        using AqsCs13ServerAcceptance server = AqsCs13ServerHandshake.Accept(serverKem, serverP256, serverAuthSpki,
            kemSpki, p256Spki, client.Offer, context, clientAuthSpki, proof, store);
        using AqsCs13Session c = client.Complete(server.ServerConfirmation);
        AqsCs13Session s = server.Session;
        byte[] aad = "tenant=a"u8.ToArray();

        Exchange(c, s, aad, 0);
        Throws(() => s.CreateKeyUpdateRequest(), "server-initiated key update");
        byte[] stale = c.Encrypt("dek-1", "phase-0 record"u8, aad);
        Require(s.Decrypt("dek-1", stale, aad).AsSpan().SequenceEqual("phase-0 record"u8), "phase-0 record");
        for (uint p = 1; p <= 3; p++)
        {
            byte[] request = c.CreateKeyUpdateRequest();
            Require(c.KeyUpdatePending, "update pending");
            Throws(() => c.CreateKeyUpdateRequest(), "second outstanding update");
            Require(request[16] == 1, "request record type");
            // An application record sent after the request but before the response still travels in the old phase.
            byte[] inFlight = c.Encrypt("dek-1", Encoding.UTF8.GetBytes($"in flight {p}"), aad);
            // Decrypt refuses control records without consuming them.
            Throws(() => s.Decrypt("dek-1", request, aad), "control record through Decrypt");
            AqsCs13Inbound onServer = s.Open("dek-1", request, aad);
            Require(onServer.Kind == AqsCs13RecordKind.KeyUpdateRequest && onServer.Reply is not null, "server answered");
            Require(s.State.SendPhase == p && s.State.ReceivePhase == p - 1, "server send switched first");
            Require(Encoding.UTF8.GetString(s.Decrypt("dek-1", inFlight, aad)) == $"in flight {p}", "old-phase record after request");
            byte[] serverNew = s.Encrypt("dek-1", Encoding.UTF8.GetBytes($"server phase {p}"), aad);
            AqsCs13Inbound onClient = c.Open("dek-1", onServer.Reply!, aad);
            Require(onClient.Kind == AqsCs13RecordKind.KeyUpdateResponse && !c.KeyUpdatePending, "client completed update");
            Require(c.State.SendPhase == p && c.State.ReceivePhase == p - 1, "client send switched");
            Require(Encoding.UTF8.GetString(c.Decrypt("dek-1", serverNew, aad)) == $"server phase {p}", "new-phase server record");
            Require(c.State.ReceivePhase == p, "client receive switched");
            Exchange(c, s, aad, p);
            Require(s.State.ReceivePhase == p, "server receive switched");
        }
        // A replayed phase-0 record (old sequence, old keys) is rejected after three updates.
        Require(!s.TryOpen("dek-1", stale, new byte[stale.Length], out _, aad), "stale phase-0 record accepted");

        // Downgrade: a CS-12 offer is rejected by CS-13, and CS-12 records are rejected by CS-13 sessions.
        var ctx5 = AqsCs7HandshakeContext.Create("client.example", "server.example", 46);
        using (var cs12 = AqsCs12ClientHandshake.Start(serverAuthSpki, clientAuthSpki, kemSpki, p256Spki, ctx5))
            Throws(() => AqsCs13ServerHandshake.CreateServerSignature(serverAuth, clientAuthSpki, kemSpki, p256Spki, cs12.Offer, ctx5), "CS-12 offer accepted by CS-13");
        byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
        byte[] th = RandomNumberGenerator.GetBytes(64), rk = RandomNumberGenerator.GetBytes(64);
        using (var cs12Session = new AqsCs12Session(k1, k2, th, 5, isClient: true))
        using (var fresh = new AqsCs13Session(k1, k2, rk, th, 5, isClient: false))
        {
            byte[] frame = cs12Session.Encrypt("k", [1]);
            Require(!fresh.TryOpen("k", frame, new byte[frame.Length], out _), "CS-12 record accepted by CS-13 session");
        }
        // Ratchet inside a phase starts counting at the phase's first record and runs in lockstep.
        ulong start = AqsCs13Session.RatchetIntervalRecords - 2;
        using var a = new AqsCs13Session(k1, k2, rk, th, 5, isClient: true, startSequence: start);
        using var b = new AqsCs13Session(k1, k2, rk, th, 5, isClient: false, startSequence: start);
        for (int i = 0; i < 4; i++)
            Require(b.Decrypt("k", a.Encrypt("k", [(byte)i]))[0] == i, "record across ratchet boundary");
        Require(a.State.SendGeneration == 1 && b.State.ReceiveGeneration == 1, "both sides ratcheted in lockstep");
        Throws(() => a.Encrypt(AqsCs13Session.ControlKeyId, [1]), "reserved control key ID");

        // A key-update request that authenticates but carries a malformed ML-KEM key closes the receiving session.
        using var x = new AqsCs13Session(k1, k2, rk, th, 5, isClient: true);
        using var y = new AqsCs13Session(k1, k2, rk, th, 5, isClient: false);
        byte[] bogus = x.SealFrameForTest(AqsCs13RecordKind.KeyUpdateRequest, new byte[100]);
        Throws(() => y.Open("k", bogus), "malformed authenticated key-update request");
        Require(Closed(() => y.Encrypt("k", [1])), "session closed after a failed key update");
    }

    private static void Exchange(AqsCs13Session c, AqsCs13Session s, byte[] aad, uint phase)
    {
        for (int i = 0; i < 2; i++)
        {
            byte[] up = c.Encrypt("dek-1", Encoding.UTF8.GetBytes($"c2s {phase}.{i}"), aad);
            Require(up[16] == 0 && BitConverter.ToUInt32([up[15], up[14], up[13], up[12]]) == phase, "frame phase/type");
            Require(Encoding.UTF8.GetString(s.Decrypt("dek-1", up, aad)) == $"c2s {phase}.{i}", "c2s record");
            Require(!s.TryOpen("dek-1", up, new byte[up.Length], out _, aad), "replayed record accepted");
            byte[] down = s.Encrypt("dek-1", Encoding.UTF8.GetBytes($"s2c {phase}.{i}"), aad);
            Require(Encoding.UTF8.GetString(c.Decrypt("dek-1", down, aad)) == $"s2c {phase}.{i}", "s2c record");
        }
    }

    private static bool Closed(Action action)
    {
        try { action(); return false; }
        catch (ObjectDisposedException) { return true; }
    }

    private static byte[] Pattern(int length, int multiplier, int offset) =>
        Enumerable.Range(0, length).Select(i => (byte)((i * multiplier + offset) & 0xFF)).ToArray();

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string label)
    {
        if (!actual.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new Exception($"AQS-CS-13 vector mismatch for {label}: {Convert.ToHexString(actual)}");
    }

    private static void Require(bool condition, string label)
    {
        if (!condition) throw new Exception($"AQS-CS-13 check failed: {label}");
    }

    private static void Throws(Action action, string label)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new Exception($"AQS-CS-13 check failed (no rejection): {label}");
    }
}
