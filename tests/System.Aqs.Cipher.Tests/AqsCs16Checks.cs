// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-16 checks. Reference vectors for the three combiner modes, then the three mechanisms this profile adds:
/// M1 the dual-PRF extract, M2 the key-committing record layer, M3 enforced per-phase usage limits.
/// </summary>
internal static class AqsCs16Checks
{
    private const ulong Epoch = 16;
    private const string Context = "4151533701000000000000001000000000" +
        "6b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e" +
        "636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const ulong ChainIndex = 7;
    private const string V_chain_id = "215b17127a349573ed6073a1b4a87236";
    private const string V_m1_salt_keyed_term = "f211c390ba015b064ead0366ebb014a4e58dac049e47767e0cc3c1ee6a8b476bdd8fcd58e8c32d5c8598f2b8117a349c900bbf0641aff0a73003f68dd02decb6";
    private const string V_m1_secret_keyed_term = "cc40999f16529a90cb6772e6bf306c8294a20b36ebd3fffefb212ceb810db33c7c50cdba09fe0c51b6224df6f2a5b0d71def6bbfbef83eec082f35488da9cc07";
    private const string V_m1_dual_extract_prk = "3e515a0fac53c19685ca718054807826712fa73275948980f7e2ed05eb86f457a1df00e2e13d210d33babf4ee3df844b8de4d4b9ff57ce4b382cc3c55d8420b1";
    private const string V_bootstrap_transcript = "5f4396aacef2157a045f4af660c81d671e99e7922d64863c65f64dd6d7e1f932f1278ac96434018b640ace001dc45b89af84a5002c2e411e0532838f5f6605d4";
    private const string V_bootstrap_client_to_server = "5023915a56623790d143dea1e01b24fd5af1c307ac57ce763c562c6300fb0650";
    private const string V_bootstrap_server_to_client = "55b72e5b03f2a489af4db07faa6ba65f9e556ec7f3335369c6d7d7d564f25620";
    private const string V_bootstrap_client_confirm = "19301bfc3432f1d3ae1228a01e3a99790583f1d48e42127d957488d0c9771c9e";
    private const string V_bootstrap_server_confirm = "afdd0fb5c36c431acb296547e3a3275dacb21d0ffb9a15fd635e378a2dff4002";
    private const string V_bootstrap_root = "2c16423171a852d1da932ef21ef881644c499bfdaa98538999a25ec1b8475d82fdd6e4a6a1630ac946273ca147631c3bdb70bbbb6d20a6831a68afc12fc944a9";
    private const string V_bootstrap_exporter = "d1d0dbabfe2c027f39dde66602f2f03558c23eee8dea717a4db2a8540d2630001274dab6748ecbfef34ccb59239ed80c4d6236581e05ac571655937af818f6eb";
    private const string V_bootstrap_continuity = "e9b3deda0865ede993e5b06d6f303663ee22cd45044c71d2b1f10394f902c00e";
    private const string V_bootstrap_client_confirmation = "a86080346a1c29941be6187309e625f8bafdf08d8e1ba01982ea4d5611aa1844";
    private const string V_bootstrap_server_confirmation = "2effa022d6b1306b2d1a63528bf96fbd9e033db07dc0c8ed1105bb5898553de7";
    private const string V_bootstrap_export_test_32 = "48e0b8891a221ef75ca347e5ad12e8bc876e1d401e65da2575544866baa545a6";
    private const string V_chain_transcript = "f8e127e86c27e009d84b712ea296a121b502a6736ffae8852170e5511c97db1c32606ee9cb136910c3353165bc1617ca4b0dcb029b8da39a8fdf4b904682efc8";
    private const string V_chain_client_to_server = "2c3a26966b1bd677236faaf94b9e359f58698cc1ef893729e7a700378cd431b7";
    private const string V_chain_server_to_client = "b03972c30f513b9504a6ce52eedceaa672af30a6952c770d863a27a97f6aa603";
    private const string V_chain_client_confirm = "71a9f00f4a32a404b1c7ada8995777a9ffac4c89e00853f3417d050ef80645d2";
    private const string V_chain_server_confirm = "6080296be155c717b5111352a80dc749e8f3d5ac99c0290ef9db70efc1aa21c8";
    private const string V_chain_root = "1a64d1268badfd491926e618b7945f2415b77dd8670302cc28c0c198739b1a23ab2bd67775bde8aa58c0825e4b02dea0a3a90086bef092b2ece42ae963c81698";
    private const string V_chain_exporter = "6226676e435341bcfe332d0bd33fbda8ed9bcfc17fb0e5d68ef8e86e171b0c725d129f28ecbcfb0dae470f52196bc7fc0478b9128a02157f384a4020837506e4";
    private const string V_chain_continuity = "20c2f7ff334ed801acd196b0a33d8bb79801da58cb260e9a847956fe3c8441cc";
    private const string V_chain_client_confirmation = "4751a022298629549afe3ca4fd7eba72267d6e7eca65418444f494d7a29f10c4";
    private const string V_chain_server_confirmation = "46de1e1b86b4368a05557f15a6bbaf6c97dd85ee32dae87413a4d929790dd9bf";
    private const string V_chain_export_test_32 = "220ed7946aa05175c39e0cfd7945de78b9eed656ece265ccd0d5fc35500d53a2";
    private const string V_chain_chain_binder = "419c35b337e330024c1d6845292057c94fa2f8725ae924b542a137583a51478d";
    private const string V_chainpsk_transcript = "50f8926e0c26e3708a885c3e59047b9f98070341ba1fbfcecda8f6465b854d8972a1d1ea0731aa3ba3dab0265f7a3849bc6d12a401c7f9dcdb6bd5328c4d6c6e";
    private const string V_chainpsk_client_to_server = "62a337ce9afee6fd0e39f3dd8407721977dfc924330a3193d3461eb40179afce";
    private const string V_chainpsk_server_to_client = "ee3ba4afb57d29fb67df8180d7e6ea27f90e1bf4256d591b02d3a3f0ee4bacb2";
    private const string V_chainpsk_client_confirm = "427b159421deebd91679751c8dc6a63ed2cc3ea76bfdfc34f5bce47c554e2bf1";
    private const string V_chainpsk_server_confirm = "9c9788a3ae1f00d55eaea4117f02dd1bd88927af9f5a06ae3716af6d6ebcfbf6";
    private const string V_chainpsk_root = "3752853ea91060015cca761499f17e13271be98822330c2794fc7fc65ebb74c464cd09eefb1a0370b1caadb004ddc6f1e14d1992a21bdde16ec842342dce1d3d";
    private const string V_chainpsk_exporter = "9d633caf28a1aeba4cc7c4585b3f09f129eb5fa766e6014d5dd602eb816c569d7220b224b86cc871abb7a8aa5fa2488758ffbdc2f6545ab6df7fa299cd308194";
    private const string V_chainpsk_continuity = "88fdc50ee15af79f8edac7e68d969742498ebc092636b39fa61ad185de4e8280";
    private const string V_chainpsk_client_confirmation = "6113629e43f3e2938ee21e5b43f5b35c58b32abd67c579edf312082c6d569964";
    private const string V_chainpsk_server_confirmation = "64e969f48e440f436cca3ce21a076d4b5a5337ec33ee398f4d4831d48e695f7c";
    private const string V_chainpsk_export_test_32 = "2a0a654adfd916ce9a83db180cbd3d8cae7c06c19e1227d4c244fafd7f1fb2dc";
    private const string V_chainpsk_chain_binder = "375b34299c2a856716db9a61e471b97e5d972c89a1ffa0d9bea8523aee1a3cc6";
    private const string V_chainpsk_frame_phase0_seq0 = "415146380000000000000000000000000041515343010010000000000000001000056b69642d31606162636465666768696a6b50f8926e0c26e3708a885c3e59047b9f98070341ba1fbfcecda8f6465b854d8972a1d1ea0731aa3ba3dab0265f7a3849bc6d12a401c7f9dcdb6bd5328c4d6c6edb969e0c43e77618ce673e09fb5a61d400f876138ef6bb53f5f56fadc0dfbcca0a6c1f6fb7859bc72632d3082abba184f7ba2f4f25c223641b332439";
    private const string V_chainpsk_phase1_root = "e60a624b209d21ca899919836a39267eb450deb557edfea721e1775fda8eaf60356fb5199abea79886867422ee4c91993725b1e7005d0895bf33168669a66c97";
    private const string V_chainpsk_phase1_client_to_server = "3a0d437dcfe881130349b16be85384056f4e4d201b6e43f90106762a90c63eec";

    /// <summary>Deterministic checks against tools/aqs_cs11_reference.py --cs16 (no ML-KEM/ML-DSA provider needed).</summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        byte[] serverMldsa = Pattern(2614, 3, 2), clientMldsa = Pattern(2614, 5, 4);
        byte[] clientP256 = Pattern(91, 13, 5);
        byte[] ek = Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 29, 3);
        byte[] ct = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 31, 11);
        byte[] share = AqsCs16ServerShare.Build(Pattern(91, 11, 3), ct);
        byte[] ssKem = Sequence(0x40), ssEcdh = Sequence(0x80), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] zero = new byte[32];

        byte[] chainId = AqsCs16ContinuityChain.ComputeChainId(serverMldsa, clientMldsa);
        Expect(chainId, V_chain_id, "chain identifier");

        (string Mode, byte[] PskId, byte[] Psk, byte[] Chain, ulong Index)[] modes =
        [
            ("bootstrap", [], zero, zero, 0),
            ("chain", [], zero, chain, ChainIndex),
            ("chainpsk", "psk-1"u8.ToArray(), psk, chain, ChainIndex),
        ];
        foreach (var (mode, pskId, pskKey, chainKey, index) in modes)
        {
            byte[] binder = index == 0 ? [] : AqsCs16KeySchedule.ChainBinder(chainKey, chainId, index, ek, clientP256, pskId);
            if (index != 0) Expect(binder, Get($"{mode}_chain_binder"), $"{mode} chain binder");
            byte[] offer = AqsCs16Offer.Build(clientP256, ek, pskId, index, binder);
            byte[] th = AqsCs16KeySchedule.Transcript(context, serverMldsa, clientMldsa, offer, share);
            Expect(th, Get($"{mode}_transcript"), $"{mode} transcript");
            var keys = AqsCs16KeySchedule.Derive(ssKem, ssEcdh, pskKey, chainKey, th, Epoch,
                out byte[] root, out byte[] exporter, out byte[] chainNext);
            Expect(keys.C2S, Get($"{mode}_client_to_server"), $"{mode} client-to-server");
            Expect(keys.S2C, Get($"{mode}_server_to_client"), $"{mode} server-to-client");
            Expect(root, Get($"{mode}_root"), $"{mode} root");
            Expect(exporter, Get($"{mode}_exporter"), $"{mode} exporter secret");
            Expect(chainNext, Get($"{mode}_continuity"), $"{mode} next chain value");
            Expect(AqsCs16KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{mode}_client_confirmation"), $"{mode} client confirmation");
            Expect(AqsCs16KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{mode}_server_confirmation"), $"{mode} server confirmation");
            using var server = new AqsCs16Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{mode}_export_test_32"), $"{mode} exporter output");
            if (mode == "chainpsk")
            {
                Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", Convert.FromHexString(V_chainpsk_frame_phase0_seq0), "aad"u8)) == "cs16 phase 0", "phase-0 frame");
                AqsCs16KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1,
                    Pattern(MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, 19, 7),
                    Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, V_chainpsk_phase1_root, "phase-1 root");
                Expect(c2s1, V_chainpsk_phase1_client_to_server, "phase-1 client-to-server");
            }
            keys.Clear();
        }
        Require(V_chain_client_to_server != V_bootstrap_client_to_server, "the chain changes the keys");
        Require(V_chainpsk_client_to_server != V_chain_client_to_server, "the PSK changes the keys");
    }

    /// <summary>
    /// M1. The extract is the XOR of a salt-keyed and a secret-keyed HMAC, so it does not rest on HMAC being a
    /// dual-PRF. Checked term by term against the independent implementation, and shown to differ from the
    /// single-term RFC 5869 extract that CS-14 and CS-15 use.
    /// </summary>
    internal static void DualPrfExtract()
    {
        byte[] ikm = [.. Sequence(0x40), .. Sequence(0x80), .. Sequence(0xA0), .. Sequence(0x10)];
        byte[] th = Convert.FromHexString(V_chainpsk_transcript);
        Require(ikm.Length == 128, "IKM is four 32-byte inputs");

        byte[] saltKeyed = HMACSHA512.HashData(th, ikm);
        byte[] dualMessage = [.. "AQS-CS-16 dual extract v1"u8, .. th];
        byte[] secretKeyed = HMACSHA512.HashData(ikm, dualMessage);
        Expect(saltKeyed, V_m1_salt_keyed_term, "salt-keyed term");
        Expect(secretKeyed, V_m1_secret_keyed_term, "secret-keyed term");

        byte[] prk = AqsCs16KeySchedule.Extract(ikm, th);
        Expect(prk, V_m1_dual_extract_prk, "dual extract PRK");

        byte[] xor = new byte[64];
        for (int i = 0; i < 64; i++) xor[i] = (byte)(saltKeyed[i] ^ secretKeyed[i]);
        Require(prk.AsSpan().SequenceEqual(xor), "PRK is the XOR of both terms");
        Require(!prk.AsSpan().SequenceEqual(saltKeyed), "PRK differs from the single-term RFC 5869 extract");
        Require(!prk.AsSpan().SequenceEqual(secretKeyed), "PRK differs from the secret-keyed term alone");
        // CS-15 used the salt-keyed term alone, so an identical handshake derives different keys under CS-16.
        Require(!HMACSHA512.HashData(th, ikm).AsSpan().SequenceEqual(prk), "CS-16 extract is not CS-15's");
        // Both inputs are covered: changing either changes the PRK.
        byte[] ikm2 = (byte[])ikm.Clone(); ikm2[0] ^= 1;
        byte[] th2 = (byte[])th.Clone(); th2[0] ^= 1;
        Require(!AqsCs16KeySchedule.Extract(ikm2, th).AsSpan().SequenceEqual(prk), "extract depends on IKM");
        Require(!AqsCs16KeySchedule.Extract(ikm, th2).AsSpan().SequenceEqual(prk), "extract depends on the transcript");
    }

    /// <summary>
    /// M2. The record layer is key-committing: the commitment tag is an HMAC under a key derived from the record
    /// key, over the length-framed nonce, AAD and ciphertext, and it is verified before any AEAD decryption. A
    /// record therefore binds to one key. AES-256-GCM-SIV and ChaCha20-Poly1305 give no such binding.
    /// <para>
    /// This checks the binding, not a full invisible-salamanders exploit: producing one envelope that opens under
    /// two chosen keys would need an HMAC-SHA-256 collision across two derived commitment keys.
    /// </para>
    /// </summary>
    internal static void KeyCommitment()
    {
        var aqs = new AdvancedQuantumCipherStandard();
        byte[] keyA = RandomNumberGenerator.GetBytes(32), keyB = RandomNumberGenerator.GetBytes(32);
        byte[] th = RandomNumberGenerator.GetBytes(64);
        byte[] nonce = RandomNumberGenerator.GetBytes(12);
        byte[] plaintext = "committed record"u8.ToArray();

        byte[] envelope = aqs.Seal(keyA, th, 1, nonce, plaintext, "aad"u8);
        byte[] output = new byte[envelope.Length];

        Require(aqs.TryOpen(keyA, th, 1, nonce, envelope, output, out int n, "aad"u8), "opens under its own key");
        Require(output.AsSpan(0, n).SequenceEqual(plaintext), "plaintext round trip");

        // One envelope, a second key: refused. The commitment binds the derived key material.
        Require(!aqs.TryOpen(keyB, th, 1, nonce, envelope, output, out _, "aad"u8), "a second key is refused");
        // The commitment also binds the context the key was derived for.
        byte[] otherTh = (byte[])th.Clone(); otherTh[0] ^= 1;
        Require(!aqs.TryOpen(keyA, otherTh, 1, nonce, envelope, output, out _, "aad"u8), "a changed transcript is refused");
        Require(!aqs.TryOpen(keyA, th, 2, nonce, envelope, output, out _, "aad"u8), "a changed epoch is refused");
        Require(!aqs.TryOpen(keyA, th, 1, nonce, envelope, output, out _, "other"u8), "changed AAD is refused");

        // Truncating or mutating the commitment tag is rejected, and so is mutating the ciphertext body.
        byte[] mutatedTag = (byte[])envelope.Clone();
        mutatedTag[^1] ^= 1;
        Require(!aqs.TryOpen(keyA, th, 1, nonce, mutatedTag, output, out _, "aad"u8), "a mutated commitment tag is refused");
        byte[] mutatedBody = (byte[])envelope.Clone();
        mutatedBody[0] ^= 1;
        Require(!aqs.TryOpen(keyA, th, 1, nonce, mutatedBody, output, out _, "aad"u8), "a mutated body is refused");
        Require(output.All(static b => b == 0), "no plaintext is released on failure");

        // The tag is a function of the key, so two keys give different tags over identical nonce/AAD/ciphertext.
        byte[] envelopeB = aqs.Seal(keyB, th, 1, nonce, plaintext, "aad"u8);
        Require(!envelope.AsSpan(^32..).SequenceEqual(envelopeB.AsSpan(^32..)), "the commitment tag is key-dependent");

        // The same holds inside a CS-16 session, which is where records actually live.
        byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
        byte[] root = RandomNumberGenerator.GetBytes(64), ex = RandomNumberGenerator.GetBytes(64);
        using var a = new AqsCs16Session(k1, k2, root, ex, th, 5, isClient: true);
        using var b = new AqsCs16Session(k1, k2, root, ex, th, 5, isClient: false);
        using var wrong = new AqsCs16Session(RandomNumberGenerator.GetBytes(32), k2, root, ex, th, 5, isClient: false);
        byte[] frame = a.Encrypt("kid", plaintext);
        Require(b.Decrypt("kid", frame).AsSpan().SequenceEqual(plaintext), "session record round trip");
        Require(!wrong.TryOpen("kid", frame, new byte[frame.Length], out _), "a session with another key is refused");
    }

    /// <summary>
    /// M3. A key phase has a record budget and a byte budget. Reaching either fails closed without consuming a
    /// sequence number, and a key update starts a new phase with a fresh budget.
    /// </summary>
    internal static void UsageLimits()
    {
        byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
        byte[] root = RandomNumberGenerator.GetBytes(64), ex = RandomNumberGenerator.GetBytes(64);
        byte[] th = RandomNumberGenerator.GetBytes(64);

        Require(AqsCs16Session.DefaultMaximumRecordsPerPhase == 1UL << 32, "documented record cap");
        Require(AqsCs16Session.DefaultMaximumBytesPerPhase == 1UL << 40, "documented byte cap");

        // Record cap: three records allowed, the fourth refused.
        using (var client = new AqsCs16Session(k1, k2, root, ex, th, 7, isClient: true, startSequence: 0,
                   maximumRecordsPerPhase: 3, maximumBytesPerPhase: 1UL << 20))
        using (var server = new AqsCs16Session(k1, k2, root, ex, th, 7, isClient: false))
        {
            for (int i = 0; i < 3; i++)
                Require(server.Decrypt("kid", client.Encrypt("kid", [(byte)i])).AsSpan().SequenceEqual([(byte)i]), $"record {i}");
            Throws(() => client.Encrypt("kid", [9]), "record cap not enforced");
            // Failing closed must not have consumed the sequence: the session is still usable for its own peer.
            Throws(() => client.Encrypt("kid", [9]), "record cap is sticky until a key update");
        }

        // Byte cap: a record that would cross the budget is refused, and a smaller one that fits is not.
        using (var client = new AqsCs16Session(k1, k2, root, ex, th, 7, isClient: true, startSequence: 0,
                   maximumRecordsPerPhase: 1000, maximumBytesPerPhase: 10))
        using (var server = new AqsCs16Session(k1, k2, root, ex, th, 7, isClient: false))
        {
            Require(server.Decrypt("kid", client.Encrypt("kid", new byte[6])).Length == 6, "6 bytes fit");
            Throws(() => client.Encrypt("kid", new byte[5]), "byte cap not enforced");
            Require(server.Decrypt("kid", client.Encrypt("kid", new byte[4])).Length == 4, "4 more bytes still fit");
            Throws(() => client.Encrypt("kid", [1]), "byte cap reached exactly");
        }

    }

    /// <summary>
    /// M3, the part that needs an ML-KEM provider: a key update starts a new phase, which resets both budgets.
    /// The cap binds application records only, so the control record that ends a spent phase is still sealable;
    /// capping it too would make the session fail stuck instead of fail closed.
    /// </summary>
    internal static void UsageLimitsResetByKeyUpdate()
    {
        byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
        byte[] root = RandomNumberGenerator.GetBytes(64), ex = RandomNumberGenerator.GetBytes(64);
        byte[] th = RandomNumberGenerator.GetBytes(64);
        using (var client = new AqsCs16Session(k1, k2, root, ex, th, 7, isClient: true, startSequence: 0,
                   maximumRecordsPerPhase: 2, maximumBytesPerPhase: 1UL << 20))
        using (var server = new AqsCs16Session(k1, k2, root, ex, th, 7, isClient: false))
        {
            server.Decrypt("kid", client.Encrypt("kid", [1]));
            server.Decrypt("kid", client.Encrypt("kid", [2]));
            Throws(() => client.Encrypt("kid", [3]), "cap reached before the update");
            // The cap binds application records only: the key-update control record is the way out of a spent
            // phase, so it must still be sealable. Capping it too would make the session fail stuck.
            AqsCs16Inbound atServer = server.Open("kid", client.CreateKeyUpdateRequest());
            client.Open("kid", atServer.Reply!);
            Require(server.Decrypt("kid", client.Encrypt("kid", [4]))[0] == 4, "the new phase has a fresh budget");
            Require(server.Decrypt("kid", client.Encrypt("kid", [5]))[0] == 5, "and it holds a second record");
            Throws(() => client.Encrypt("kid", [6]), "the new phase has the same cap");
        }
    }

    /// <summary>End-to-end CS-16: the CS-15 continuity behaviour still holds, and CS-15 is not interchangeable.</summary>
    internal static void ContinuityChain()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] serverSpki = serverAuth.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        ulong n = 300;
        using var clientChain = new AqsCs16ContinuityChain(serverSpki, clientSpki);
        using var serverChain = new AqsCs16ContinuityChain(serverSpki, clientSpki);

        for (ulong round = 1; round <= 2; round++)
        {
            var (c, s) = Handshake(serverAuth, clientAuth, serverSpki, clientSpki, clientChain, serverChain, n++);
            using (c)
            using (s)
            {
                byte[] up = c.Encrypt("dek-1", "hello"u8, "aad"u8);
                Require(up[23] == 16 && up.AsSpan(0, 4).SequenceEqual("AQF8"u8), "CS-16 frame and marker");
                Require(s.Session.Decrypt("dek-1", up, "aad"u8).AsSpan().SequenceEqual("hello"u8), "c2s record");
                Require(c.ExportKeyingMaterial("k", "v1"u8, 32).AsSpan()
                    .SequenceEqual(s.Session.ExportKeyingMaterial("k", "v1"u8, 32)), "exporter agrees");
            }
            Require(clientChain.Index == round && serverChain.Index == round, $"chains advanced to {round}");
        }

        // Fail-closed continuity and one-step recovery are inherited from CS-15.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var stripped = AqsCs16ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs16ServerHandshake.Respond(serverAuth, clientSpki, stripped.Offer, ctx, serverChain),
                "chain-less offer accepted by a server holding a chain");
            ulong before = serverChain.Index;
            var store = new InMemoryAqsCs7ReplayStore();
            var ctx2 = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            Require(store.TryIssue(ctx2), "issue");
            using (var ch = AqsCs16ClientHandshake.Start(serverSpki, clientSpki, ctx2, clientChain))
            using (var sh = AqsCs16ServerHandshake.Respond(serverAuth, clientSpki, ch.Offer, ctx2, serverChain))
            {
                using var proof = ch.VerifyServerAndCreateClientProof(sh.Response, clientAuth);
                using var acc = sh.Accept(proof, store);   // client never completes
            }
            Require(serverChain.Index == before + 1 && clientChain.Index == before, "server is one ahead");
            var (c, s) = Handshake(serverAuth, clientAuth, serverSpki, clientSpki, clientChain, serverChain, n++);
            c.Dispose(); s.Dispose();
            Require(clientChain.Index == serverChain.Index, "one recovery resynchronizes the pair");
        }

        // Downgrade: CS-15 and CS-16 offers and records are not interchangeable.
        {
            var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", n++);
            using var cs15 = AqsCs15ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs16ServerHandshake.Respond(serverAuth, clientSpki, cs15.Offer, ctx), "CS-15 offer accepted by CS-16");
            using var cs16 = AqsCs16ClientHandshake.Start(serverSpki, clientSpki, ctx);
            Throws(() => AqsCs15ServerHandshake.Respond(serverAuth, clientSpki, cs16.Offer, ctx), "CS-16 offer accepted by CS-15");
            byte[] k1 = RandomNumberGenerator.GetBytes(32), k2 = RandomNumberGenerator.GetBytes(32);
            byte[] th = RandomNumberGenerator.GetBytes(64), rk = RandomNumberGenerator.GetBytes(64), ex = RandomNumberGenerator.GetBytes(64);
            using var s15 = new AqsCs15Session(k1, k2, rk, ex, th, 5, isClient: true);
            using var s16 = new AqsCs16Session(k1, k2, rk, ex, th, 5, isClient: false);
            byte[] frame = s15.Encrypt("k", [1]);
            Require(!s16.TryOpen("k", frame, new byte[frame.Length], out _), "CS-15 record accepted by CS-16 session");
        }
    }

    private static (AqsCs16Session Client, AqsCs16ServerAcceptance Server) Handshake(MLDsa serverAuth, MLDsa clientAuth,
        byte[] serverSpki, byte[] clientSpki, AqsCs16ContinuityChain? clientChain, AqsCs16ContinuityChain? serverChain, ulong epoch)
    {
        var ctx = AqsCs7HandshakeContext.Create("client.example", "server.example", epoch);
        var store = new InMemoryAqsCs7ReplayStore();
        Require(store.TryIssue(ctx), "issue");
        using AqsCs16ClientHandshake client = AqsCs16ClientHandshake.Start(serverSpki, clientSpki,
            AqsCs7HandshakeContext.Parse(ctx.Export()), clientChain);
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH16"u8) && client.Offer[6] == 16, "CS-16 offer marker");
        using AqsCs16ServerHandshake server = AqsCs16ServerHandshake.Respond(serverAuth, clientSpki, client.Offer, ctx, serverChain);
        using AqsCs16ClientProof proof = client.VerifyServerAndCreateClientProof(server.Response, clientAuth);
        AqsCs16ServerAcceptance accepted = server.Accept(proof, store);
        return (client.Complete(accepted.ServerConfirmation), accepted);
    }

    private static string Get(string key) =>
        (string)typeof(AqsCs16Checks).GetField("V_" + key, Reflection.BindingFlags.NonPublic | Reflection.BindingFlags.Static)!.GetValue(null)!;

    private static byte[] Pattern(int length, int multiplier, int offset) =>
        Enumerable.Range(0, length).Select(i => (byte)((i * multiplier + offset) & 0xFF)).ToArray();

    private static byte[] Sequence(int start) =>
        Enumerable.Range(start, 32).Select(static i => (byte)i).ToArray();

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string label)
    {
        if (!actual.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new Exception($"AQS-CS-16 vector mismatch for {label}: {Convert.ToHexString(actual)}");
    }

    private static void Require(bool condition, string label)
    {
        if (!condition) throw new Exception($"AQS-CS-16 check failed: {label}");
    }

    private static void Throws(Action action, string label)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new Exception($"AQS-CS-16 check failed (no rejection): {label}");
    }
}
