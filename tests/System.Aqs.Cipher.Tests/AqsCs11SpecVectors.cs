// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// Cross-checks the .NET implementation against vectors produced by the independent, spec-derived
/// Python reference (tools/aqs_cs11_reference.py; docs/vectors/aqs-cs11-v1.1.json). The reference
/// was written from AQS-SPEC-CS11-001 v1.1 and RFC 8452 without calling this library.
/// </summary>
internal static class AqsCs11SpecVectors
{
    private const ulong Epoch = 7;
    private const string Context = "41515337010000000000000007000000006b2b4d80000000006b2b4df8000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private const string Transcript = "02573e724c582d2d612df52981d8b63e9387dadddbab1f622d624dc0a92dddf9460cc8b9a6ea8fa4d8346939227a95e2ba469150ce2974d9e81760f019e07b83";
    private const string ClientToServer = "c56ecf533e40f4da8f1a922a45ce29f4560815c90da322c17d94a823418cfca4";
    private const string ServerToClient = "f0b361a779e81bd372478b23a73adfeb5bc7f66ba9210a58c2f1a2ceac25dfdf";
    private const string ClientConfirmKey = "bff55dd27bdacecae9d0e3edb81bb9bf954abe1461697775fb43e314903dd12a";
    private const string ServerConfirmKey = "b4e21baefafb0ee243e5ba38d2290f19d3de4295fb266033aa2683d8826a5063";
    private const string ClientConfirmation = "9e430455ac0c19e740377c137aa483ec736ea3db72a9fafd41816e3cb687ee07";
    private const string ServerConfirmation = "6ca23ea826969629749a90920193a42bc9001e92ae30195cff225ef281f09f46";
    private const string Frame = "4151463400000000000000004151534301000b000000000000000700056b69642d31101112131415161718191a1b02573e724c582d2d612df52981d8b63e9387dadddbab1f622d624dc0a92dddf9460cc8b9a6ea8fa4d8346939227a95e2ba469150ce2974d9e81760f019e07b8377ce9d717a38f469bff7efe00abf6f6666156a7cc304f968dc6c2dbc61f9bb3d3da76f31bfcfa1bd06995006f24cce0b9d7e89e31d845c6948432b769f4cd469a7fc24936d6341";

    internal static void Run()
    {
        // Section 3: the canonical context parses and re-exports byte-for-byte.
        byte[] context = Convert.FromHexString(Context);
        var parsed = AqsCs7HandshakeContext.Parse(context);
        Require(parsed.Epoch == Epoch && parsed.ClientIdentity == "client.example" &&
                parsed.ServerIdentity == "server.example", "context fields");
        Require(parsed.Export().AsSpan().SequenceEqual(context), "context export");

        // Section 4: offer and transcript over fixed synthetic SPKI/ciphertext bytes.
        byte[] kemSpki = Pattern(1590, 7, 1);
        byte[] serverP256 = Pattern(91, 11, 3);
        byte[] clientP256 = Pattern(91, 13, 5);
        byte[] kemCiphertext = Pattern(MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes, 17, 9);
        byte[] offer = new AqsCs11Offer(clientP256, kemCiphertext).Export();
        byte[] transcript = AqsCs11KeySchedule.Transcript(context, kemSpki, serverP256, offer);
        Expect(transcript, Transcript, "transcript");

        // Section 5: combiner, expansion labels, and role-specific confirmations.
        byte[] ssKem = Enumerable.Range(0x40, 32).Select(static i => (byte)i).ToArray();
        byte[] ssEcdh = Enumerable.Range(0x80, 32).Select(static i => (byte)i).ToArray();
        AqsCs11KeySet keys = AqsCs11KeySchedule.Derive(ssKem, ssEcdh, transcript, Epoch);
        Expect(keys.C2S, ClientToServer, "client-to-server");
        Expect(keys.S2C, ServerToClient, "server-to-client");
        Expect(keys.ClientConfirm, ClientConfirmKey, "client-confirm");
        Expect(keys.ServerConfirm, ServerConfirmKey, "server-confirm");
        Expect(AqsCs11KeySchedule.Confirmation(keys.ClientConfirm, "client", transcript), ClientConfirmation, "client confirmation");
        Expect(AqsCs11KeySchedule.Confirmation(keys.ServerConfirm, "server", transcript), ServerConfirmation, "server confirmation");

        // Section 6: a real CS-11 server session opens the frame built entirely by the reference.
        byte[] frame = Convert.FromHexString(Frame);
        byte[] userAad = "tenant=a|obj=1"u8.ToArray();
        using (var server = NewServer(keys, transcript))
        {
            byte[] plaintext = server.Decrypt("kid-1", frame, userAad);
            Require(Encoding.UTF8.GetString(plaintext) == "AQS-CS-11 vector record", "reference frame plaintext");
            Require(!server.TryOpen("kid-1", frame, new byte[frame.Length], out _, userAad), "reference frame replay accepted");
        }

        // Every single-byte change to the reference frame, and wrong AAD/key ID, must fail closed.
        int[] positions = [0, 4, 11, 12, 18, 25, 30, frame.Length - 33, frame.Length - 1];
        foreach (int position in positions)
        {
            byte[] mutated = frame.ToArray();
            mutated[position] ^= 0x01;
            using var server = NewServer(keys, transcript);
            byte[] output = new byte[frame.Length];
            Require(!server.TryOpen("kid-1", mutated, output, out int written, userAad) && written == 0 &&
                    output.All(static b => b == 0), $"mutated byte {position} accepted");
        }
        using (var server = NewServer(keys, transcript))
            Require(!server.TryOpen("kid-1", frame, new byte[frame.Length], out _, "tenant=b|obj=1"u8), "wrong AAD accepted");
        using (var server = NewServer(keys, transcript))
            Require(!server.TryOpen("kid-2", frame, new byte[frame.Length], out _, userAad), "wrong key ID accepted");
        keys.Clear();
    }

    private static AqsCs4Session NewServer(AqsCs11KeySet keys, byte[] transcript) =>
        new(new AqsCs3Session(keys.C2S, keys.S2C, transcript, Epoch, isClient: false, profileMarker: 11));

    private static byte[] Pattern(int length, int multiplier, int offset) =>
        Enumerable.Range(0, length).Select(i => (byte)((i * multiplier + offset) & 0xFF)).ToArray();

    private static void Expect(ReadOnlySpan<byte> actual, string expectedHex, string label)
    {
        if (!actual.SequenceEqual(Convert.FromHexString(expectedHex)))
            throw new Exception($"AQS-CS-11 vector mismatch for {label}: {Convert.ToHexString(actual)}");
    }

    private static void Require(bool condition, string label)
    {
        if (!condition) throw new Exception($"AQS-CS-11 vector check failed: {label}");
    }
}
