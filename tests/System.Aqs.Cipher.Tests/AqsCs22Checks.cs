// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// AQS-CS-22 checks: reference vectors for the four handshake cases (full and resumed, with and without PSK),
/// a KMAC256 record sealed by the independent Python reference and opened here, both handshake modes end to
/// end, static-KEM authentication, mode-downgrade and resumption-limit refusals, and static-key persistence.
/// </summary>
internal static class AqsCs22Checks
{
    private const ulong Epoch = 22;
    private const ulong ChainIndex = 7;
    private const string Context = "41515337010000000000000016000000006b2b4d80000000006b2b4df8606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f000e000e636c69656e742e6578616d706c657365727665722e6578616d706c65";
    private static readonly Dictionary<string, string> Vectors = new()
    {
        ["server_identity_sha512"] = "748aab6e869d59a7241bab4147ef9699a89cce11b8a566f50ed762c8f5d8e1fd9de5c8c844da4b49d0813e05754d200f848bc6d26a04d798507538146bf5e9ad",
        ["client_identity_sha512"] = "2a1eb9d119137697ef4db0b92f5fb08131f0549ec790f82301a8fa26003104e83bc5d539b48f4a310d5d41f93d8cb23cc542c275241d111ce49b3a474995ac1f",
        ["chain_id"] = "ec714953cb226b55bb9df9d5b334b133",
        ["full_bootstrap_offer_sha512"] = "e34450bedd86e8735e10fd3a551098e0980b74e361e6485eb30000a1aa9bb17edb2012f3696363f5ab677983acb55f4609f388cfbfe84ef6a84c77d48c7bb038",
        ["full_bootstrap_share_sha512"] = "14673d8d34718473a38b90455772032614b77e4b431061a21601457a6519565f945cc422ca02f3bc06cb954aa4a6d61922911313a3fdab8ddd3b27fdffc6a318",
        ["full_bootstrap_transcript"] = "a95af109078c60ab3a69bcc7f95f6307d329dec93f2b694c6b0baf4ea56661d0fea68625fa2228adb5e613f251eb00d524159998be23cd95fbce176e1db85453",
        ["full_bootstrap_client_to_server"] = "61377f2a47b21199ff45bb42255a06aec15c7f741fd5b505a1eb45c6e8122bbf",
        ["full_bootstrap_server_to_client"] = "34510388620de1ca1dfe0fe013f34cc151fc52a66d58539d5579660444c30730",
        ["full_bootstrap_client_confirm"] = "5be76ac28303604f75d6d4cfc8144a945b4d0e7a17eadd063e7a028bce6c1e0c",
        ["full_bootstrap_server_confirm"] = "bd1a2d50afd5387a6aea4e38684498a3f5615029d704492630d304ec4adf48c2",
        ["full_bootstrap_continuity"] = "f4548962302ef453c38d1ee252bfadc344230479efa00ef2c8ec7e0044ca9aba",
        ["full_bootstrap_root"] = "4a1d7e94bbcba9d6f410b9f0307cc4426a0e10895b72a11493d65301e4fec4e4f047b27f6dccf3680ba18d4cb39c576dc4933167401ba840c2219114765c349c",
        ["full_bootstrap_exporter"] = "65aaf414d6f1e75c5ed1021df9c69ec880c8352998c5e06735c967c1fec2c87b27e0f9cf93353f192b1c94e736ca257e7cec1e70794434666f0590cdbf095ac6",
        ["full_bootstrap_client_confirmation"] = "97c931238cb765d072f1ba7d5ad64d8e57d2a60749db99b7bcb76fc17d901ab8",
        ["full_bootstrap_server_confirmation"] = "6b5bbca549b735c08f5e11d3ce845680f8aad7ad9a4a0d803cdb4d6793628434",
        ["full_bootstrap_export_test_32"] = "ca06d2cb7ebda1721b7a22a027017811a7089ef7e0fc7d5508b7b036cbd5079a",
        ["full_bootstrap_server_signature_message_sha512"] = "014f036c2e8f72dd16cb846987f6a74b4871a302836c32e6c48e50a908028f0d2bef8fc79a710f2c9c06b0b3975efe549c795adec5bd54e7b40da2c8b4cb749f",
        ["full_chainpsk_chain_binder"] = "c7d7d97f2c93e7ac075bc56e4487a7748939f3ec3e4f35ae47b9ba9db5d36b5a",
        ["full_chainpsk_offer_sha512"] = "116d9403a432cc537ba92da3b5a2d3b8345e2255ba7aef46223c782504312ce4a1d2335c245638aa60657af81ba9748c5c9be5b4a1a84c3041ea77b0c89a84fc",
        ["full_chainpsk_share_sha512"] = "14673d8d34718473a38b90455772032614b77e4b431061a21601457a6519565f945cc422ca02f3bc06cb954aa4a6d61922911313a3fdab8ddd3b27fdffc6a318",
        ["full_chainpsk_transcript"] = "d47ae7fd86da5bed2ed5d501b4f24b045755ede180ffb47e27345c44ad7093a59967bce358bde9884143d60307024200be98ac011d242542321b3634bea1445a",
        ["full_chainpsk_client_to_server"] = "dd86d2fa140ba997e89c5ee97aed2882160a8e8968e20c12c8420a5aab4bd4fd",
        ["full_chainpsk_server_to_client"] = "fd414471203b4cf751952c8c989c91e40b90854c98591f3ed1a401a8b73f9b1e",
        ["full_chainpsk_client_confirm"] = "d0ce8608a7184b9a9fb80240f8bcc92a26267a9835def981099fe75913115288",
        ["full_chainpsk_server_confirm"] = "572998ef74fcae00cab0cfff158d022c0f2cf9c427e262a1a9add351e3a51bed",
        ["full_chainpsk_continuity"] = "cf33d9dc29ed322520c4d28e5177d3781e580339e8f4c81892bd28e5254af1b0",
        ["full_chainpsk_root"] = "9e0dadf6558a647b6acfe075e331ff311595b9213d1959ec07783f6f6791911bcb4cdd8bfa1c1f6732f1d9fd49f0764ddd13eaf42fb81f55deda92bbcdb2af39",
        ["full_chainpsk_exporter"] = "d9c5c7e49adc0620f8a17f2c15d4eadb4c02d71781fba97fcaab3f5569d0db90e1b1a14d4765c42027c59d9157726f0ba94d1614fb4a6651c0cfb7931f802b87",
        ["full_chainpsk_client_confirmation"] = "56865a62c5c662f86a1ac98d7aa68df962e57775c040d4e32b624d960e713f4f",
        ["full_chainpsk_server_confirmation"] = "65b0f2295d29cae0243e005b0c8bf768230b6069f7da152b2d33764a76e11f1d",
        ["full_chainpsk_export_test_32"] = "2ddbb59568ad0b1cdb9e600088e04261f8c3d1aa7316c2139549b29164f8b806",
        ["full_chainpsk_server_signature_message_sha512"] = "a8a46b5e04e5cdd00972166eb50275484dd66eebe7ea52e53fb0a39dea8152647922d3167d34b9037f0bae922bafb55190190272f2d901cfca4085893803c238",
        ["full_chainpsk_frame_phase0_seq0"] = "415146450000000000000000000000000041515343010016000000000000001600056b69642d31606162636465666768696a6bd47ae7fd86da5bed2ed5d501b4f24b045755ede180ffb47e27345c44ad7093a59967bce358bde9884143d60307024200be98ac011d242542321b3634bea1445a3af67ddc278c2a1bdd2b7b222c21b2e614d6be13245e4682cf92158a28b4becbb72915fb369b4988a8516c0d4e674746fcad9dd27cf0aa426fc55329",
        ["full_chainpsk_phase1_root"] = "988cf8309d758a84c30bf22fc411db94cd13f64a58222b8066f8197b09b955cd0f09efe0cee16edf668396e00dc8ce50c6609a8bb955c488bead988aa9afdc4e",
        ["full_chainpsk_phase1_client_to_server"] = "e2c628e034ed47a4e2ce0f2a5a2e0b249685592e7dcfe473ab7e03f99aed7f0d",
        ["resumed_chain_chain_binder"] = "539652c2aaca50590d6ab144878c8c92dfb8ad61effe7dea2a549695d2135f27",
        ["resumed_chain_offer_sha512"] = "16a1d442d02340a1d34c71c9f885aa12298d38bf2b07c0244f49cf80588c1d2d89fbb67405f7eac20fc9d5801626024fc7e5a1b5736f25686b2b720019d7b204",
        ["resumed_chain_share_sha512"] = "cdeda57ae4805382ff0abe5a92254197d16987af5e182434c1a19fda796bc62f030a1f47e2b31ef14d7320987f03ce434c5743e96d2ae6e3651caed03ef9e5f2",
        ["resumed_chain_transcript"] = "ad17c74c5f96fbaec26da9cb8c7b624c74a29c41ef13b086b99ba9c6649ddee5c1eb56d07e5bd7e4d4ac98e27fce8f361a4f8b3643fc003c028feb2e6f8dbfad",
        ["resumed_chain_client_to_server"] = "52254f9fa9afaae63d43f61ea6dc566b8f5452d3dda141abefe599da8d956aab",
        ["resumed_chain_server_to_client"] = "16cc1fada312509fadadf2e6ef2b3dc34943fc9aa450b65cdb901d2fa85ed478",
        ["resumed_chain_client_confirm"] = "da6177e29174120c8c01a1720b2ea76cd975a35515b1a7cdb66134c37e9f6944",
        ["resumed_chain_server_confirm"] = "df8d20bbb0384e2287a30ce7399a1aee74565950adf5f887583eb90eecaecaf3",
        ["resumed_chain_continuity"] = "e4458fb01bd8efa4abbb9dca8f71f83dc4bd17ffa4a305a5d99550cfb8208a26",
        ["resumed_chain_root"] = "fa94724134b4b6491ff82e587dce9f700171cd33437f5331f4eeabfc0106d027f7634e19e367b1e5570a0c141e539b1e1a27f03d4d284c4cfef5fde25a61d208",
        ["resumed_chain_exporter"] = "4aeb7e7a8c5a349a541b1ed24cee2154eef81b0d01f5c305ad5f02d3330bf32a3f2642ec452ab7a2c93fd735b5f68a54806fb1a85a1e39c27ee0597b38d217fa",
        ["resumed_chain_client_confirmation"] = "515b3d5c1f1cf2974fa7559de4ec40961fba2b0a9f31f6972afbfebfcc35828c",
        ["resumed_chain_server_confirmation"] = "9f7cf5fe2504da847f5d89ee4984ec1fa50e1e6887839fd5c1dd72d6328f8227",
        ["resumed_chain_export_test_32"] = "f6fbf0978968e3e95938f2e406123fad63a62750592ab0b5de7b7ae886296da4",
        ["resumed_chainpsk_chain_binder"] = "89570367c3a399ffda30d38024cc9f84c2b1a4336d0b608ec72c7c081a1b6c66",
        ["resumed_chainpsk_offer_sha512"] = "6c005e9ab02158c224dcd7c6d72108cc3462c2c2817b496605d6def029d466a1ad4eef2cb30bd912cf82c9587e6b889a8192a41577e615681ec809d25b38a673",
        ["resumed_chainpsk_share_sha512"] = "cdeda57ae4805382ff0abe5a92254197d16987af5e182434c1a19fda796bc62f030a1f47e2b31ef14d7320987f03ce434c5743e96d2ae6e3651caed03ef9e5f2",
        ["resumed_chainpsk_transcript"] = "9cbd991df2d369bb5d954144a36d6f7421ba0a6e5691758c454f9dd37386a38f1033834bbef862156cf566a68c5f29c8d8c34b7ac172a513c99f68f9d0809ff2",
        ["resumed_chainpsk_client_to_server"] = "9a217de8d0c2c7180c13a36db27e9de62bf619265cad078324eeca7829fc28db",
        ["resumed_chainpsk_server_to_client"] = "4e1ef57ebe3654e1bdb6d3bd6207615d771cdf9f611960910c684c7f5ad8b76e",
        ["resumed_chainpsk_client_confirm"] = "4e337a150f9ac8f2efaa25b622cd0b4bd8bab1a131c10ea97119b32541c0a2b2",
        ["resumed_chainpsk_server_confirm"] = "9943e18a0dcd24adf5ac83592e46f1ceef9c72df31237372670bd4287e8b28f4",
        ["resumed_chainpsk_continuity"] = "d7fa0cea466f85a7220a853fefe1aa3d9cb3dd3a359eb027bce85b5c6e769d02",
        ["resumed_chainpsk_root"] = "e97303751a74a0d815df29d3784cc887268b0f1b092d26f87162834f595d36ef02b1345abb2381c8e54f27630efb1713cf49ac273790c62190b678c54f0b4603",
        ["resumed_chainpsk_exporter"] = "fe7c42e620be35c648c83c37af63dc861faedd143b46ed81091216b65553aaef71d5035d35cf7b6e2161d36c8ed965df9b2833177af875dc07ad673521131e5d",
        ["resumed_chainpsk_client_confirmation"] = "249e68b10cdb2e8ed8cab9933cd683645605e0ff0702732d3b6587696c777fc1",
        ["resumed_chainpsk_server_confirmation"] = "eef268e8352c14309817eb9680e5b5c7e2dc08e41a853966bc8f2a6637d6cebb",
        ["resumed_chainpsk_export_test_32"] = "b58dcbeacc308434748ca472200866c5fe42e38bb363c0f36c511401c5f3e7ae",
    };

    /// <summary>
    /// The CS-22 encodings, transcript and 312-byte key schedule against the Python reference, whose Keccak,
    /// cSHAKE256, KMAC256 and AES-256-GCM-SIV are written from the standards rather than calling .NET. The
    /// full+chain+PSK case also opens a record the reference sealed, which pins the KMAC256 record layer.
    /// </summary>
    internal static void ReferenceVectors()
    {
        byte[] context = Convert.FromHexString(Context);
        Require(AqsCs7HandshakeContext.Parse(context).Export().AsSpan().SequenceEqual(context), "context round trip");
        int ekSize = MLKemAlgorithm.MLKem1024.EncapsulationKeySizeInBytes, ctSize = MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes;
        byte[] serverIdentity = Identity(Pattern(2614, 3, 2), Pattern(ekSize, 61, 7), Pattern(7237, 67, 3));
        byte[] clientIdentity = Identity(Pattern(2614, 5, 4), Pattern(ekSize, 71, 9), Pattern(7237, 73, 5));
        Require(serverIdentity.Length == AqsCs22Identity.Size, "identity encoding is 11,431 bytes");
        Expect(SHA512.HashData(serverIdentity), Get("server_identity_sha512"), "server identity encoding");
        Expect(SHA512.HashData(clientIdentity), Get("client_identity_sha512"), "client identity encoding");
        byte[] clientX448 = Pattern(56, 13, 5), serverX448 = Pattern(56, 11, 3);
        byte[] ek = Pattern(ekSize, 29, 3), ct = Pattern(ctSize, 31, 11);
        byte[] hqcPk = Pattern(7237, 37, 13), hqcCt = Pattern(14421, 41, 17);
        byte[] offerKemCt = Pattern(ctSize, 43, 19), offerHqcCt = Pattern(14421, 47, 23);
        byte[] shareKemCt = Pattern(ctSize, 53, 29), shareHqcCt = Pattern(14421, 59, 31);
        byte[] ssKem = Sequence(0x40), ssHqc = Sequence(0xE0), psk = Sequence(0xA0), chain = Sequence(0x10);
        byte[] ssX448 = Pattern(56, 7, 1);
        byte[] authSk = Sequence(0x00), authSh = Sequence(0x20), authCk = Sequence(0x60), authCh = Sequence(0x80);
        byte[] zero = new byte[32];

        byte[] chainId = AqsCs22ContinuityChain.ComputeChainId(serverIdentity, clientIdentity);
        Expect(chainId, Get("chain_id"), "chain identifier");

        (string Name, AqsCs22HandshakeMode Mode, byte[] PskId, byte[] Psk, byte[] Chain, ulong Index)[] cases =
        [
            ("full_bootstrap", AqsCs22HandshakeMode.Full, [], zero, zero, 0),
            ("full_chainpsk", AqsCs22HandshakeMode.Full, "psk-1"u8.ToArray(), psk, chain, ChainIndex),
            ("resumed_chain", AqsCs22HandshakeMode.Resumed, [], zero, chain, ChainIndex),
            ("resumed_chainpsk", AqsCs22HandshakeMode.Resumed, "psk-1"u8.ToArray(), psk, chain, ChainIndex),
        ];
        foreach (var (name, mode, pskId, pskKey, chainKey, index) in cases)
        {
            bool full = mode == AqsCs22HandshakeMode.Full;
            byte[] oKem = full ? offerKemCt : [], oHqc = full ? offerHqcCt : [];
            byte[] sKem = full ? shareKemCt : [], sHqc = full ? shareHqcCt : [];
            byte[] binder = index == 0 ? [] : AqsCs22KeySchedule.ChainBinder(chainKey, chainId, index, mode, ek, clientX448, hqcPk, oKem, oHqc, pskId);
            if (index != 0) Expect(binder, Get($"{name}_chain_binder"), $"{name} chain binder");
            byte[] offer = AqsCs22Offer.Build(mode, clientX448, ek, hqcPk, oKem, oHqc, pskId, index, binder);
            byte[] share = AqsCs22ServerShare.Build(mode, serverX448, ct, hqcCt, sKem, sHqc);
            Expect(SHA512.HashData(offer), Get($"{name}_offer_sha512"), $"{name} offer encoding");
            Expect(SHA512.HashData(share), Get($"{name}_share_sha512"), $"{name} share encoding");
            Require(AqsCs22Offer.ReadMode(offer) == mode && AqsCs22Offer.ReadChainIndex(offer) == index, $"{name} offer parses back");
            byte[] th = AqsCs22KeySchedule.Transcript(context, serverIdentity, clientIdentity, offer, share);
            Expect(th, Get($"{name}_transcript"), $"{name} transcript");
            var keys = full
                ? AqsCs22KeySchedule.Derive(ssKem, ssHqc, ssX448, pskKey, chainKey, authSk, authSh, authCk, authCh, th, Epoch,
                    out byte[] root, out byte[] exporter, out byte[] chainNext)
                : AqsCs22KeySchedule.Derive(ssKem, ssHqc, ssX448, pskKey, chainKey, zero, zero, zero, zero, th, Epoch,
                    out root, out exporter, out chainNext);
            Expect(keys.C2S, Get($"{name}_client_to_server"), $"{name} client-to-server");
            Expect(keys.S2C, Get($"{name}_server_to_client"), $"{name} server-to-client");
            Expect(keys.ClientConfirm, Get($"{name}_client_confirm"), $"{name} client confirm key");
            Expect(keys.ServerConfirm, Get($"{name}_server_confirm"), $"{name} server confirm key");
            Expect(root, Get($"{name}_root"), $"{name} root");
            Expect(exporter, Get($"{name}_exporter"), $"{name} exporter secret");
            Expect(chainNext, Get($"{name}_continuity"), $"{name} next chain value");
            Expect(AqsCs22KeySchedule.Confirmation(keys.ClientConfirm, "client", th), Get($"{name}_client_confirmation"), $"{name} client confirmation");
            Expect(AqsCs22KeySchedule.Confirmation(keys.ServerConfirm, "server", th), Get($"{name}_server_confirmation"), $"{name} server confirmation");
            if (full)
                Expect(SHA512.HashData(AqsCs22KeySchedule.SignatureMessage("server", th)), Get($"{name}_server_signature_message_sha512"), $"{name} signature message");
            using var server = new AqsCs22Session(keys.C2S, keys.S2C, root, exporter, th, Epoch, isClient: false);
            Expect(server.ExportKeyingMaterial("EXPORTER-test", "ctx"u8, 32), Get($"{name}_export_test_32"), $"{name} exporter output");
            if (name == "full_chainpsk")
            {
                byte[] frame = Convert.FromHexString(Get("full_chainpsk_frame_phase0_seq0"));
                Require(frame.AsSpan(0, 4).SequenceEqual("AQFE"u8) && frame[23] == 22, "the reference frame is AQFE with record marker 22");
                Require(Encoding.ASCII.GetString(server.Decrypt("kid-1", frame, "aad"u8)) == "cs22 phase 0",
                    "a KMAC256 record sealed by the Python reference opens in a C# session");
                AqsCs22KeySchedule.KeyUpdate(root, Sequence(0xC0), th, Epoch, 1, Pattern(ekSize, 19, 7), Pattern(ctSize, 23, 1),
                    out byte[] root1, out byte[] c2s1, out _);
                Expect(root1, Get("full_chainpsk_phase1_root"), "phase-1 root");
                Expect(c2s1, Get("full_chainpsk_phase1_client_to_server"), "phase-1 client-to-server");
            }
            keys.Clear();
        }

        // Every one of the four static-KEM secrets is load-bearing: changing any one changes every derived key.
        byte[] th0 = Convert.FromHexString(Get("full_bootstrap_transcript"));
        byte[] baseline = AqsCs22KeySchedule.Derive(ssKem, ssHqc, ssX448, zero, zero, authSk, authSh, authCk, authCh, th0, Epoch,
            out _, out _, out _).C2S;
        for (int which = 0; which < 4; which++)
        {
            byte[][] a = [authSk.ToArray(), authSh.ToArray(), authCk.ToArray(), authCh.ToArray()];
            a[which][0] ^= 1;
            byte[] changed = AqsCs22KeySchedule.Derive(ssKem, ssHqc, ssX448, zero, zero, a[0], a[1], a[2], a[3], th0, Epoch,
                out _, out _, out _).C2S;
            Require(!changed.AsSpan().SequenceEqual(baseline), $"static-KEM secret {which} changes the traffic key");
        }
    }

    /// <summary>Full mode, then resumed mode, then full again, with real keys; records, exporters, chain and counter.</summary>
    internal static void Handshake()
    {
        using var peers = Peers.Create();
        using var clientChain = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var serverChain = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);

        Throws(() => AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity,
            NewContext(1), clientChain, mode: AqsCs22HandshakeMode.Resumed), "resumption without a chain is refused by the client");

        var (offer, response) = RunHandshake(peers, clientChain, serverChain, AqsCs22HandshakeMode.Full, 2, "full");
        int sig = MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes;
        Require(offer == 28 + 56 + 1568 + 7237 + 1568 + 14421, "full offer size");
        Require(response == 18 + 56 + 1568 + 14421 + 1568 + 14421 + sig, "full response size");
        Require(clientChain.Index == 1 && serverChain.Index == 1 && serverChain.ResumptionsSinceFull == 0, "full handshake advanced the chain");

        (offer, response) = RunHandshake(peers, clientChain, serverChain, AqsCs22HandshakeMode.Resumed, 3, "resumed");
        Require(offer == 28 + 56 + 1568 + 7237 + 32 && response == 18 + 56 + 1568 + 14421, "resumed messages carry no static-KEM or signature bytes");
        Require(clientChain.Index == 2 && serverChain.ResumptionsSinceFull == 1 && clientChain.ResumptionsSinceFull == 1, "resumption counted");

        RunHandshake(peers, clientChain, serverChain, AqsCs22HandshakeMode.Resumed, 4, "resumed again");
        Require(serverChain.ResumptionsSinceFull == 2, "second resumption counted");
        RunHandshake(peers, clientChain, serverChain, AqsCs22HandshakeMode.Full, 5, "full after resumption");
        Require(clientChain.Index == 4 && serverChain.ResumptionsSinceFull == 0 && clientChain.ResumptionsSinceFull == 0, "full handshake resets the counter");

        // The chain state survives export and import, counter included.
        RunHandshake(peers, clientChain, serverChain, AqsCs22HandshakeMode.Resumed, 6, "resumed before export");
        byte[] exported = serverChain.Export();
        Require(exported.Length == 102, "chain export is 102 bytes");
        using var reloaded = AqsCs22ContinuityChain.Import(exported, peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        Require(reloaded.Index == serverChain.Index && reloaded.ResumptionsSinceFull == 1 && reloaded.HasChain, "chain import restores index and counter");
        Throws(() => AqsCs22ContinuityChain.Import(exported, peers.Client.PublicIdentity, peers.Server.PublicIdentity), "chain state is bound to its identity pair");
        RunHandshake(peers, clientChain, reloaded, AqsCs22HandshakeMode.Resumed, 7, "resumed against an imported chain");
    }

    /// <summary>Downgrade, mode-flip, tampering and resumption-limit refusals.</summary>
    internal static void Refusals()
    {
        using var peers = Peers.Create();
        using var clientChain = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var serverChain = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var freshServerChain = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);

        // Mode bytes cannot be flipped: the offer lengths are mode-dependent, and the share must echo the offer.
        var ctx = NewContext(10);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx))
        {
            byte[] flipped = client.Offer.ToArray(); flipped[7] = 1;
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, flipped, ctx), "a full offer relabelled as resumed is refused");
            byte[] badSuite = client.Offer.ToArray(); badSuite[6] = 17;
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, badSuite, ctx), "a wrong suite byte is refused");
            using var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx);
            byte[] resp = server.Response.ToArray(); resp[7] = 1;
            Throws(() => client.VerifyServerAndCreateClientProof(resp, peers.Client), "a share whose mode differs from the offer is refused");
            Throws(() => client.VerifyServerAndCreateClientProof(server.Response, null), "full mode requires the client private identity");
            using var other = AqsCs22PrivateIdentity.Generate(peers.ClientSigning);
            Throws(() => client.VerifyServerAndCreateClientProof(server.Response, other), "a private identity that is not the pinned one is refused");
        }

        // Tampering with a static-KEM ciphertext in either direction breaks authentication.
        ctx = NewContext(11);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx))
        {
            byte[] tampered = client.Offer.ToArray();
            tampered[28 + 56 + 1568 + 7237 + 5] ^= 1; // inside the offer's static ML-KEM ciphertext
            using var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, tampered, ctx);
            Throws(() => client.VerifyServerAndCreateClientProof(server.Response, peers.Client), "an offer with a modified static ciphertext fails server authentication");
        }
        ctx = NewContext(12);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx))
        using (var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx))
        {
            byte[] resp = server.Response.ToArray();
            resp[18 + 56 + 1568 + 14421 + 1568 + 9] ^= 1; // inside the share's static HQC ciphertext
            Throws(() => client.VerifyServerAndCreateClientProof(resp, peers.Client), "a share with a modified static ciphertext is refused");
        }

        // The property CS-22 adds. An impostor that has broken ML-DSA-87 (modelled by giving it the server's real
        // signing key) builds a response over the client's real transcript, with the pinned server identity in it,
        // so the server signature VERIFIES. It still cannot finish: the session keys also need the two secrets the
        // client encapsulated to the server's static ML-KEM-1024 and HQC-256 keys, which it does not hold.
        ImpostorWithForgedSignatureFails(peers);

        // A resumed offer needs a chain on the server, and a resumed proof must not carry a signature.
        RunHandshake(peers, clientChain, serverChain, AqsCs22HandshakeMode.Full, 14, "bootstrap");
        ctx = NewContext(15);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx, clientChain, mode: AqsCs22HandshakeMode.Resumed))
        {
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx, freshServerChain),
                "a resumed offer to a server without a chain is refused");
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx),
                "a resumed offer to a server with no chain argument is refused");
            var store = new InMemoryAqsCs7ReplayStore(); store.TryIssue(ctx);
            using var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx, serverChain);
            using var proof = client.VerifyServerAndCreateClientProof(server.Response, null);
            Require(proof.Signature.Length == 0, "a resumed proof carries no signature");
            using var forged = new AqsCs22ClientProof(proof.ProtocolContext.ToArray(), new byte[MLDsaAlgorithm.MLDsa87.SignatureSizeInBytes], proof.Confirmation.ToArray());
            Throws(() => server.Accept(forged, store), "a resumed proof with a signature is refused");
            Require(store.Count == 0, "a refused proof leaves the challenge unconsumed");
            using var bad = new AqsCs22ClientProof(proof.ProtocolContext.ToArray(), [], new byte[32]);
            Throws(() => server.Accept(bad, store), "a wrong resumed key confirmation is refused");
        }

        // A server that holds the chain refuses an offer that drops it.
        ctx = NewContext(16);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx))
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx, serverChain),
                "an offer that drops a held chain is refused");

        // The resumption limit forces a full handshake.
        using var limitClient = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var limitServer = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        RunHandshake(peers, limitClient, limitServer, AqsCs22HandshakeMode.Full, 20, "limit bootstrap");
        RunHandshake(peers, limitClient, limitServer, AqsCs22HandshakeMode.Resumed, 21, "limit resume 1", maximumResumptions: 2);
        RunHandshake(peers, limitClient, limitServer, AqsCs22HandshakeMode.Resumed, 22, "limit resume 2", maximumResumptions: 2);
        ctx = NewContext(23);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx, limitClient, mode: AqsCs22HandshakeMode.Resumed))
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx, limitServer, maximumResumptions: 2),
                "a third resumption over a limit of 2 is refused");
        RunHandshake(peers, limitClient, limitServer, AqsCs22HandshakeMode.Full, 24, "full after the limit");
        RunHandshake(peers, limitClient, limitServer, AqsCs22HandshakeMode.Resumed, 25, "resume after the limit reset", maximumResumptions: 2);

        // Other profiles' offers and records are refused: profiles are never negotiated.
#pragma warning disable SYSLIB5006
        byte[] serverSpki = peers.ServerSigning.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = peers.ClientSigning.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        ctx = NewContext(26);
        using (var legacy = AqsCs17ClientHandshake.Start(serverSpki, clientSpki, ctx))
            Throws(() => AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, legacy.Offer, ctx), "a CS-17 offer is refused by a CS-22 server");
        byte[] key = Sequence(1), root = new byte[64], th = new byte[64];
        using var s17 = new AqsCs17Session(key, key, root, root, th, 1, isClient: true);
        using var r22 = new AqsCs22Session(key, key, root, root, th, 1, isClient: false);
        byte[] f17 = s17.Encrypt("k", [1]);
        Require(!r22.TryOpen("k", f17, new byte[f17.Length], out _), "a CS-17 record is refused by a CS-22 session");
        using var s22 = new AqsCs22Session(key, key, root, root, th, 1, isClient: true);
        byte[] f22 = s22.Encrypt("k", [1]);
        Require(f22.AsSpan(0, 4).SequenceEqual("AQFE"u8) && f22[23] == 22, "a CS-22 record is AQFE with record marker 22");
        Require(f17[23] == 16, "CS-17 sessions use record marker 16 (CS-16's HMAC record layer): recorded, not changed");
    }

    /// <summary>Static KEM keys survive export and import; mismatched or malformed exports are refused.</summary>
    internal static void StaticKeys()
    {
        using var peers = Peers.Create();
        byte[] exported = peers.Server.ExportKemPrivateKeys();
        try
        {
            Require(exported.AsSpan(0, 8).SequenceEqual("AQSKEM22"u8), "export magic");
            using var restored = AqsCs22PrivateIdentity.Import(peers.ServerSigning, exported);
            Require(restored.PublicIdentity.AsSpan().SequenceEqual(peers.Server.PublicIdentity), "import restores the public identity");
            var restoredPeers = new Peers(peers.ServerSigning, peers.ClientSigning, restored, peers.Client, owns: false);
            using var cc = new AqsCs22ContinuityChain(restored.PublicIdentity, peers.Client.PublicIdentity);
            using var sc = new AqsCs22ContinuityChain(restored.PublicIdentity, peers.Client.PublicIdentity);
            RunHandshake(restoredPeers, cc, sc, AqsCs22HandshakeMode.Full, 30, "full handshake with imported static keys");

            using var other = AqsCs22PrivateIdentity.Generate(peers.ServerSigning);
            byte[] otherExport = other.ExportKemPrivateKeys();
            // Splice the other identity's HQC public key onto this identity's HQC private key.
            int hqcSkLength = (int)BinaryPrimitives.ReadUInt32BigEndian(exported.AsSpan(9 + 64));
            int pkOffset = 9 + 64 + 4 + hqcSkLength + 4;
            byte[] spliced = exported.ToArray();
            otherExport.AsSpan(otherExport.Length - 7237).CopyTo(spliced.AsSpan(pkOffset));
            Throws(() => AqsCs22PrivateIdentity.Import(peers.ServerSigning, spliced), "an HQC private key paired with another public key is refused");
            Throws(() => AqsCs22PrivateIdentity.Import(peers.ServerSigning, exported.AsSpan(0, exported.Length - 1)), "a truncated export is refused");
            byte[] badMagic = exported.ToArray(); badMagic[0] ^= 1;
            Throws(() => AqsCs22PrivateIdentity.Import(peers.ServerSigning, badMagic), "an export with the wrong magic is refused");
            using MLDsa small = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65);
            Throws(() => AqsCs22PrivateIdentity.Generate(small), "an ML-DSA-65 signing key is refused");
            CryptographicOperations.ZeroMemory(otherExport);
        }
        finally { CryptographicOperations.ZeroMemory(exported); }
    }

    /// <summary>
    /// Mutation fuzzing of every CS-22 input surface. A mutated input must either be refused with
    /// CryptographicException or ArgumentException, or (for parsers of key material) parse into something the
    /// handshake later refuses. Never another exception type, and never an accepted handshake.
    /// </summary>
    internal static void Robustness()
    {
        int seed = int.TryParse(Environment.GetEnvironmentVariable("AQS_CS22_FUZZ_SEED"), out int s) ? s : 2212;
        int rounds = int.TryParse(Environment.GetEnvironmentVariable("AQS_CS22_FUZZ_ROUNDS"), out int r) && r > 0 ? r : 200;
        var rng = new Random(seed);
        using var peers = Peers.Create();
        int refused = 0;

        // 1. Server response: the same client object is reused, since a refused response leaves it unchanged.
        var ctx = NewContext(40);
        var store = new InMemoryAqsCs7ReplayStore(); store.TryIssue(ctx);
        using (var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx))
        using (var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx))
        {
            for (int i = 0; i < rounds; i++)
                refused += MustRefuse(() => client.VerifyServerAndCreateClientProof(Mutate(server.Response, rng), peers.Client).Dispose(), $"mutated response {i}");
            // 2. Client proof: Accept is retried with mutations, then the genuine proof must still succeed.
            using var proof = client.VerifyServerAndCreateClientProof(server.Response, peers.Client);
            for (int i = 0; i < rounds; i++)
            {
                byte[] sig = proof.Signature.ToArray(), conf = proof.Confirmation.ToArray(), pc = proof.ProtocolContext.ToArray();
                switch (rng.Next(3))
                {
                    case 0: sig = Mutate(sig, rng); break;
                    case 1: conf = Mutate(conf, rng); break;
                    default: pc = Mutate(pc, rng); break;
                }
                using var bad = new AqsCs22ClientProof(pc, sig, conf);
                refused += MustRefuse(() => server.Accept(bad, store).Dispose(), $"mutated proof {i}");
            }
            Require(store.Count == 0, "refused proofs consumed nothing");
            using var accepted = server.Accept(proof, store);
            using var session = client.Complete(accepted.ServerConfirmation);
            // 3. Records: a mutated record is refused and does not disturb the session.
            for (int i = 0; i < rounds; i++)
            {
                byte[] frame = session.Encrypt("kid-1", "payload"u8, "aad"u8);
                refused += MustRefuse(() => accepted.Session.Decrypt("kid-1", Mutate(frame, rng), "aad"u8), $"mutated record {i}");
                Require(Encoding.ASCII.GetString(accepted.Session.Decrypt("kid-1", frame, "aad"u8)) == "payload", $"genuine record after mutated record {i}");
            }
        }

        // 4. Mutated offers: each runs a complete handshake attempt, which must fail somewhere.
        for (int i = 0; i < Math.Max(20, rounds / 10); i++)
        {
            var c = NewContext((ulong)(100 + i));
            var st = new InMemoryAqsCs7ReplayStore(); st.TryIssue(c);
            using var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, c);
            byte[] offer = Mutate(client.Offer, rng);
            refused += MustRefuse(() =>
            {
                using var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, offer, c);
                using var proof = client.VerifyServerAndCreateClientProof(server.Response, peers.Client);
                using var accepted = server.Accept(proof, st);
                client.Complete(accepted.ServerConfirmation).Dispose();
            }, $"mutated offer {i}");
        }

        // 5. Stored state and identities: parse or refuse, never crash. Parsed-but-wrong values are refused later.
        using var chain = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        byte[] chainBytes = chain.Export(), kemBytes = peers.Server.ExportKemPrivateKeys();
        try
        {
            for (int i = 0; i < rounds; i++)
            {
                byte[] mc = Mutate(chainBytes, rng), mk = Mutate(kemBytes, rng), mi = Mutate(peers.Server.PublicIdentity, rng);
                Tolerate(() => AqsCs22ContinuityChain.Import(mc, peers.Server.PublicIdentity, peers.Client.PublicIdentity).Dispose(), $"mutated chain state {i}");
                Tolerate(() => AqsCs22PrivateIdentity.Import(peers.ServerSigning, mk).Dispose(), $"mutated static key export {i}");
                Tolerate(() => AqsCs22ClientHandshake.Start(mi, peers.Client.PublicIdentity, NewContext(500)).Dispose(), $"mutated identity {i}");
            }
            // Oversized length fields specifically (the OverflowException class of bug).
            byte[] huge = kemBytes.ToArray();
            BinaryPrimitives.WriteUInt32BigEndian(huge.AsSpan(9 + 64), 0xFFFFFFF0);
            Tolerate(() => AqsCs22PrivateIdentity.Import(peers.ServerSigning, huge).Dispose(), "static key export with a 4 GiB length");
            byte[] hugeId = peers.Server.PublicIdentity.ToArray();
            BinaryPrimitives.WriteUInt32BigEndian(hugeId, 0xFFFFFFF0);
            Tolerate(() => AqsCs22ClientHandshake.Start(hugeId, peers.Client.PublicIdentity, NewContext(501)).Dispose(), "identity with a 4 GiB length");
        }
        finally { CryptographicOperations.ZeroMemory(kemBytes); }
        Require(refused > 0, "the fuzzer exercised refusals");
    }

    /// <summary>
    /// A server shares one private identity across concurrent handshakes with different clients; each client
    /// has its own chain. Every handshake must succeed and every session pair must agree.
    /// </summary>
    internal static void Concurrency()
    {
        using MLDsa serverSigning = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using var server = AqsCs22PrivateIdentity.Generate(serverSigning);
        const int clients = 16;
        var store = new InMemoryAqsCs7ReplayStore();
        var failures = new System.Collections.Concurrent.ConcurrentBag<string>();
        Parallel.For(0, clients, new ParallelOptions { MaxDegreeOfParallelism = Environment.ProcessorCount }, i =>
        {
            try
            {
                using MLDsa signing = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
                using var client = AqsCs22PrivateIdentity.Generate(signing);
                var pair = new Peers(serverSigning, signing, server, client, owns: false);
                using var cc = new AqsCs22ContinuityChain(server.PublicIdentity, client.PublicIdentity);
                using var sc = new AqsCs22ContinuityChain(server.PublicIdentity, client.PublicIdentity);
                for (int round = 0; round < 3; round++)
                {
                    var mode = round == 0 ? AqsCs22HandshakeMode.Full : AqsCs22HandshakeMode.Resumed;
                    var ctx = NewContext((ulong)(10_000 + i * 10 + round));
                    store.TryIssue(ctx);
                    using var h = AqsCs22ClientHandshake.Start(server.PublicIdentity, client.PublicIdentity, ctx, cc, mode: mode);
                    using var srv = AqsCs22ServerHandshake.Respond(server, client.PublicIdentity, h.Offer, ctx, sc);
                    using var proof = h.VerifyServerAndCreateClientProof(srv.Response, mode == AqsCs22HandshakeMode.Full ? client : null);
                    using var acc = srv.Accept(proof, store);
                    using var cs = h.Complete(acc.ServerConfirmation);
                    byte[] rec = cs.Encrypt("k", BitConverter.GetBytes(i));
                    if (!acc.Session.Decrypt("k", rec).AsSpan().SequenceEqual(BitConverter.GetBytes(i))) failures.Add($"client {i} round {round}: record mismatch");
                }
            }
            catch (Exception e) { failures.Add($"client {i}: {e.GetType().Name}: {e.Message}"); }
        });
        Require(failures.IsEmpty, "concurrent handshakes over one shared server identity: " + string.Join("; ", failures));
        Require(store.Count == clients * 3, "every concurrent challenge consumed exactly once");
    }

    /// <summary>
    /// Two handshakes at once for one peer pair over the same chain objects, in every completion order. Each side
    /// commits a chain value only if no other handshake committed since it read the chain, so the server confirms
    /// at most one of two overlapping handshakes, and the client cannot commit a stale one. The pair must remain
    /// usable afterwards in every order. (Before this guard a reordered completion left the two sides with
    /// different chain values, and every later handshake for the pair, full or resumed, was refused.)
    /// </summary>
    internal static void SamePeerOverlap()
    {
        using var peers = Peers.Create();
        foreach (bool clientReversed in new[] { false, true })
        {
            using var cc = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
            using var sc = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
            RunHandshake(peers, cc, sc, AqsCs22HandshakeMode.Full, 60, "overlap bootstrap");
            var c1 = NewContext(61); var c2 = NewContext(62);
            var store = new InMemoryAqsCs7ReplayStore(); store.TryIssue(c1); store.TryIssue(c2);
            using var a = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, c1, cc, mode: AqsCs22HandshakeMode.Resumed);
            using var b = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, c2, cc, mode: AqsCs22HandshakeMode.Resumed);
            using var sa = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, a.Offer, c1, sc);
            using var sb = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, b.Offer, c2, sc);
            using var pa = a.VerifyServerAndCreateClientProof(sa.Response, null);
            using var pb = b.VerifyServerAndCreateClientProof(sb.Response, null);
            // The server finishes b first; a's commit is now stale and must be refused.
            using var accB = sb.Accept(pb, store);
            Throws(() => sa.Accept(pa, store), "the server refuses the second of two overlapping handshakes");
            Require(sc.Index == 2, "the server committed exactly once");
            // The client only ever receives one confirmation; a forged one for a is refused by key confirmation.
            if (clientReversed) Throws(() => a.Complete(new byte[32]), "no confirmation exists for the refused handshake");
            b.Complete(accB.ServerConfirmation).Dispose();
            Require(cc.Index == 2, "the client committed exactly once");
            RunHandshake(peers, cc, sc, AqsCs22HandshakeMode.Resumed, 63, $"resumed after overlap (reversed={clientReversed})");
            RunHandshake(peers, cc, sc, AqsCs22HandshakeMode.Full, 64, $"full after overlap (reversed={clientReversed})");
        }

        // The client-side guard on its own: two server chain copies (as after a server failover from one
        // export) both confirm; the client commits the first it completes and refuses the second.
        using var cc2 = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var sc2 = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        RunHandshake(peers, cc2, sc2, AqsCs22HandshakeMode.Full, 70, "failover bootstrap");
        using var replica = AqsCs22ContinuityChain.Import(sc2.Export(), peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        var d1 = NewContext(71); var d2 = NewContext(72);
        var st = new InMemoryAqsCs7ReplayStore(); st.TryIssue(d1); st.TryIssue(d2);
        using var x = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, d1, cc2, mode: AqsCs22HandshakeMode.Resumed);
        using var y = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, d2, cc2, mode: AqsCs22HandshakeMode.Resumed);
        using var sx = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, x.Offer, d1, sc2);
        using var sy = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, y.Offer, d2, replica);
        using var px = x.VerifyServerAndCreateClientProof(sx.Response, null);
        using var py = y.VerifyServerAndCreateClientProof(sy.Response, null);
        using var ax = sx.Accept(px, st);
        using var ay = sy.Accept(py, st);
        y.Complete(ay.ServerConfirmation).Dispose();
        Throws(() => x.Complete(ax.ServerConfirmation), "the client refuses to commit a second handshake over a chain that has moved");
        RunHandshake(peers, cc2, replica, AqsCs22HandshakeMode.Resumed, 73, "the client continues with the replica it committed against");
    }

    /// <summary>A mutation that is guaranteed to differ from the input (two flips of one bit would cancel).</summary>
    private static byte[] Mutate(byte[] input, Random rng)
    {
        while (true)
        {
            byte[] m = MutateOnce(input, rng);
            if (!m.AsSpan().SequenceEqual(input)) return m;
        }
    }

    private static byte[] MutateOnce(byte[] input, Random rng)
    {
        byte[] b = input.ToArray();
        switch (rng.Next(6))
        {
            case 0: return b.AsSpan(0, rng.Next(b.Length)).ToArray();                     // truncate
            case 1: return [.. b, .. new byte[rng.Next(1, 40)]];                           // extend
            case 2: b[rng.Next(Math.Min(b.Length, 40))] ^= (byte)rng.Next(1, 256); return b; // header byte
            default:
                int flips = rng.Next(1, 4);
                for (int k = 0; k < flips; k++) b[rng.Next(b.Length)] ^= (byte)(1 << rng.Next(8));
                return b;
        }
    }

    /// <summary>The action must throw an expected exception type. Returns 1 for counting.</summary>
    private static int MustRefuse(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return 1; }
        catch (ArgumentException) { return 1; }
        catch (Exception e) { throw new InvalidOperationException($"AQS-CS-22 check failed: {what} threw {e.GetType().FullName}: {e.Message}"); }
        throw new InvalidOperationException($"AQS-CS-22 check failed: {what} was accepted.");
    }

    /// <summary>The action may succeed or throw an expected type, but nothing else.</summary>
    private static void Tolerate(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { }
        catch (ArgumentException) { }
        catch (Exception e) { throw new InvalidOperationException($"AQS-CS-22 check failed: {what} threw {e.GetType().FullName}: {e.Message}"); }
    }

    /// <summary>CS-17 against CS-22 full and CS-22 resumed: medians over interleaved runs, and message sizes.</summary>
    internal static void Benchmark()
    {
        using var peers = Peers.Create();
#pragma warning disable SYSLIB5006
        byte[] serverSpki = peers.ServerSigning.ExportSubjectPublicKeyInfo();
        byte[] clientSpki = peers.ClientSigning.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using var chain17 = new AqsCs17ContinuityChain(serverSpki, clientSpki);
        using var chain17s = new AqsCs17ContinuityChain(serverSpki, clientSpki);
        using var fullC = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var fullS = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var resC = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        using var resS = new AqsCs22ContinuityChain(peers.Server.PublicIdentity, peers.Client.PublicIdentity);
        RunHandshake(peers, resC, resS, AqsCs22HandshakeMode.Full, 900, "resumption bootstrap");
        int n = int.TryParse(Environment.GetEnvironmentVariable("AQS_CS22_BENCH_N"), out int parsed) && parsed > 10 ? parsed : 61;
        List<double> t17 = [], tFull = [], tRes = [];
        int o17 = 0, r17 = 0, oF = 0, rF = 0, oR = 0, rR = 0;
        var sw = new System.Diagnostics.Stopwatch();
        for (int i = 0; i < n; i++)
        {
            var c17 = NewContext((ulong)(1000 + i));
            var st = new InMemoryAqsCs7ReplayStore(); st.TryIssue(c17);
            sw.Restart();
            using (var c = AqsCs17ClientHandshake.Start(serverSpki, clientSpki, c17, chain17))
            using (var srv = AqsCs17ServerHandshake.Respond(peers.ServerSigning, clientSpki, c.Offer, c17, chain17s))
            {
                using var proof = c.VerifyServerAndCreateClientProof(srv.Response, peers.ClientSigning);
                using var acc = srv.Accept(proof, st);
                using var cs = c.Complete(acc.ServerConfirmation);
                o17 = c.Offer.Length; r17 = srv.Response.Length;
            }
            if (i > 0) t17.Add(sw.Elapsed.TotalMilliseconds);
            sw.Restart();
            (oF, rF) = RunHandshake(peers, fullC, fullS, AqsCs22HandshakeMode.Full, (ulong)(3000 + i), "bench full", exchangeRecords: false);
            if (i > 0) tFull.Add(sw.Elapsed.TotalMilliseconds);
            sw.Restart();
            (oR, rR) = RunHandshake(peers, resC, resS, AqsCs22HandshakeMode.Resumed, (ulong)(5000 + i), "bench resumed", maximumResumptions: int.MaxValue, exchangeRecords: false);
            if (i > 0) tRes.Add(sw.Elapsed.TotalMilliseconds);
        }
        t17.Sort(); tFull.Sort(); tRes.Sort();
        int m = t17.Count / 2;
        Console.WriteLine($"BENCH CS-22 handshake n={t17.Count} median_ms CS-17={t17[m]:F3} CS-22-full={tFull[m]:F3} CS-22-resumed={tRes[m]:F3} " +
                          $"min_ms CS-17={t17[0]:F3} CS-22-full={tFull[0]:F3} CS-22-resumed={tRes[0]:F3}");
        Console.WriteLine($"BENCH CS-22 ratio full/CS-17={tFull[m] / t17[m]:F2} resumed/CS-17={tRes[m] / t17[m]:F2}");
        Console.WriteLine($"BENCH CS-22 bytes offer CS-17={o17} full={oF} resumed={oR} response CS-17={r17} full={rF} resumed={rR} " +
                          $"total CS-17={o17 + r17} full={oF + rF} resumed={oR + rR}");

        // Record cost: CS-17 sessions run CS-16's HMAC record layer (marker 16), CS-22 sessions the KMAC256 one.
        byte[] key = new byte[32], root = new byte[64], th = new byte[64];
        RandomNumberGenerator.Fill(key); RandomNumberGenerator.Fill(th);
        foreach (int size in new[] { 64, 1024, 16384 })
        {
            byte[] payload = new byte[size];
            int records = size >= 16384 ? 2000 : 10000;
            double Run(Func<byte[]> seal, Func<byte[], byte[]> open)
            {
                for (int w = 0; w < 200; w++) open(seal());
                var t = System.Diagnostics.Stopwatch.StartNew();
                for (int k = 0; k < records; k++) open(seal());
                return t.Elapsed.TotalMilliseconds * 1000 / records;
            }
            using var a17 = new AqsCs17Session(key, key, root, root, th, 1, isClient: true);
            using var b17 = new AqsCs17Session(key, key, root, root, th, 1, isClient: false);
            using var a22 = new AqsCs22Session(key, key, root, root, th, 1, isClient: true);
            using var b22 = new AqsCs22Session(key, key, root, root, th, 1, isClient: false);
            double u17 = Run(() => a17.Encrypt("k", payload), f => b17.Decrypt("k", f));
            double u22 = Run(() => a22.Encrypt("k", payload), f => b22.Decrypt("k", f));
            Console.WriteLine($"BENCH CS-22 record seal+open {size} B: CS-17(HMAC layer)={u17:F2} us CS-22(KMAC layer)={u22:F2} us ratio={u22 / u17:F2}");
        }
    }

    private static (int Offer, int Response) RunHandshake(Peers peers, AqsCs22ContinuityChain clientChain, AqsCs22ContinuityChain serverChain,
        AqsCs22HandshakeMode mode, ulong epoch, string what, int maximumResumptions = AqsCs22ServerHandshake.DefaultMaximumResumptions,
        bool exchangeRecords = true)
    {
        var ctx = NewContext(epoch);
        var store = new InMemoryAqsCs7ReplayStore();
        store.TryIssue(ctx);
        using var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx, clientChain, mode: mode);
        Require(client.Offer.AsSpan(0, 5).SequenceEqual("AQH22"u8) && client.Offer[6] == 22 && client.Offer[7] == (byte)mode, $"{what}: offer header");
        using var server = AqsCs22ServerHandshake.Respond(peers.Server, peers.Client.PublicIdentity, client.Offer, ctx, serverChain,
            maximumResumptions: maximumResumptions);
        Require(server.Mode == mode, $"{what}: server mode");
        using var proof = client.VerifyServerAndCreateClientProof(server.Response, mode == AqsCs22HandshakeMode.Full ? peers.Client : null);
        using var accepted = server.Accept(proof, store);
        using var clientSession = client.Complete(accepted.ServerConfirmation);
        using var serverSession = accepted.Session;
        if (exchangeRecords)
        {
            byte[] record = clientSession.Encrypt("kid-1", "cs22 hello"u8, "aad"u8);
            Require(record[23] == 22, $"{what}: record marker 22");
            Require(Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", record, "aad"u8)) == "cs22 hello", $"{what}: record opens");
            Throws(() => serverSession.Decrypt("kid-1", record, "aad"u8), $"{what}: a replayed record is refused");
            byte[] back = serverSession.Encrypt("kid-1", "cs22 reply"u8);
            Require(Encoding.ASCII.GetString(clientSession.Decrypt("kid-1", back)) == "cs22 reply", $"{what}: reverse direction");
            Require(clientSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32).AsSpan()
                .SequenceEqual(serverSession.ExportKeyingMaterial("EXPORTER-x", "c"u8, 32)), $"{what}: exporters agree");
            // One ML-KEM-1024 healing key update in each session.
            byte[] request = clientSession.CreateKeyUpdateRequest();
            var inbound = serverSession.Open("kid-1", request);
            Require(inbound.Kind == AqsCs22RecordKind.KeyUpdateRequest && inbound.Reply is not null, $"{what}: key-update request");
            Require(clientSession.Open("kid-1", inbound.Reply!).Kind == AqsCs22RecordKind.KeyUpdateResponse, $"{what}: key-update response");
            byte[] after = clientSession.Encrypt("kid-1", "phase 1"u8);
            Require(Encoding.ASCII.GetString(serverSession.Decrypt("kid-1", after)) == "phase 1", $"{what}: phase-1 record");
        }
        Require(store.Count == 1, $"{what}: challenge consumed once");
        return (client.Offer.Length, server.Response.Length);
    }

    private static void ImpostorWithForgedSignatureFails(Peers peers)
    {
        var ctx = NewContext(13);
        using var client = AqsCs22ClientHandshake.Start(peers.Server.PublicIdentity, peers.Client.PublicIdentity, ctx);
        using var impostorKeys = AqsCs22PrivateIdentity.Generate(peers.ServerSigning); // its own static keys, not the server's
        var offer = AqsCs22Offer.Import(client.Offer);
        var clientId = AqsCs22Identity.Parse(peers.Client.PublicIdentity);
        using MLKem clientEphemeral = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, offer.EncapsulationKey);
        using MLKem clientStatic = MLKem.ImportEncapsulationKey(MLKemAlgorithm.MLKem1024, clientId.KemEncapsulationKey);
        using var x448 = AqsCs17X448.KeyPair.Generate();
        byte[] ct = new byte[MLKemAlgorithm.MLKem1024.CiphertextSizeInBytes], ss = new byte[32];
        clientEphemeral.Encapsulate(ct, ss);
        var (hqcCt, ssHqc) = AqsCs17Hqc.Encapsulate(offer.HqcPublicKey);
        byte[] ssX448 = x448.Agree(offer.X448PublicKey);
        byte[] authCt = new byte[ct.Length], ssCk = new byte[32];
        clientStatic.Encapsulate(authCt, ssCk);
        var (authHqcCt, ssCh) = AqsCs17Hqc.Encapsulate(clientId.HqcPublicKey);
        byte[] share = AqsCs22ServerShare.Build(AqsCs22HandshakeMode.Full, x448.PublicKey, ct, hqcCt, authCt, authHqcCt);
        byte[] th = AqsCs22KeySchedule.Transcript(ctx.ToProtocolContext(), peers.Server.PublicIdentity, peers.Client.PublicIdentity, client.Offer, share);
        byte[] response = [.. share, .. peers.ServerSigning.SignData(AqsCs22KeySchedule.SignatureMessage("server", th), [])];

        // The forged signature is accepted: ML-DSA-87 alone no longer stands between the impostor and the client.
        using var proof = client.VerifyServerAndCreateClientProof(response, peers.Client);
        // Its best guess at the server's static secrets is its own decapsulation (ML-KEM implicit rejection).
        byte[] guessK = impostorKeys.DecapsulateMlKem(offer.AuthKemCiphertext), guessH = impostorKeys.DecapsulateHqc(offer.AuthHqcCiphertext);
        var keys = AqsCs22KeySchedule.Derive(ss, ssHqc, ssX448, new byte[32], new byte[32], guessK, guessH, ssCk, ssCh, th, ctx.Epoch,
            out _, out _, out _);
        Require(!AqsCs22KeySchedule.Confirmation(keys.ClientConfirm, "client", th).AsSpan().SequenceEqual(proof.Confirmation),
            "the impostor cannot verify the client's key confirmation");
        Throws(() => client.Complete(AqsCs22KeySchedule.Confirmation(keys.ServerConfirm, "server", th)),
            "an impostor with a valid ML-DSA-87 signature but without the static KEM keys is refused");

        // Control: with the real static secrets the same forged flow would complete, so the refusal above is
        // caused by the static-KEM layer and nothing else.
        byte[] realK = peers.Server.DecapsulateMlKem(offer.AuthKemCiphertext), realH = peers.Server.DecapsulateHqc(offer.AuthHqcCiphertext);
        var real = AqsCs22KeySchedule.Derive(ss, ssHqc, ssX448, new byte[32], new byte[32], realK, realH, ssCk, ssCh, th, ctx.Epoch,
            out _, out _, out _);
        Require(AqsCs22KeySchedule.Confirmation(real.ClientConfirm, "client", th).AsSpan().SequenceEqual(proof.Confirmation),
            "control: the real static secrets reproduce the client's confirmation");
    }

    private static AqsCs7HandshakeContext NewContext(ulong epoch) => AqsCs7HandshakeContext.Create("client.example", "server.example", epoch);

    private sealed class Peers(MLDsa serverSigning, MLDsa clientSigning, AqsCs22PrivateIdentity server, AqsCs22PrivateIdentity client, bool owns) : IDisposable
    {
        internal MLDsa ServerSigning { get; } = serverSigning;
        internal MLDsa ClientSigning { get; } = clientSigning;
        internal AqsCs22PrivateIdentity Server { get; } = server;
        internal AqsCs22PrivateIdentity Client { get; } = client;

        internal static Peers Create()
        {
            MLDsa s = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87), c = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
            return new Peers(s, c, AqsCs22PrivateIdentity.Generate(s), AqsCs22PrivateIdentity.Generate(c), owns: true);
        }

        public void Dispose()
        {
            if (!owns) return;
            Server.Dispose(); Client.Dispose(); ServerSigning.Dispose(); ClientSigning.Dispose();
        }
    }

    private static byte[] Identity(byte[] spki, byte[] ek, byte[] hqc)
    {
        byte[] result = new byte[12 + spki.Length + ek.Length + hqc.Length];
        int offset = 0;
        foreach (byte[] part in new[] { spki, ek, hqc })
        {
            BinaryPrimitives.WriteUInt32BigEndian(result.AsSpan(offset), (uint)part.Length);
            part.CopyTo(result, offset + 4);
            offset += 4 + part.Length;
        }
        return result;
    }

    private static string Get(string name) => Vectors[name];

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
            $"AQS-CS-22 {what} matches the reference vector");

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"AQS-CS-22 check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        catch (InvalidOperationException) { return; }
        catch (ArgumentException) { return; }
        throw new InvalidOperationException($"AQS-CS-22 check failed: {what}.");
    }
}
