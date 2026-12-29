// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
// Managed FIPS 205 SLH-DSA-SHA2-256f.
//
// Written against NIST FIPS 205 (August 2024), security category 5, SHA2 parameter set:
//   n = 32, h = 68, d = 17, h' = 4, a = 9, k = 35, lg_w = 4, m = 49
//   public key 64 B (PK.seed || PK.root), private key 128 B, signature 49 856 B
//
// Tweakable hashes are the Section 11.2.2 definitions (security categories 3 and 5), which use
// SHA-256 for F and PRF and SHA-512 for H and T_l -- NOT SHA-256 throughout, which is the
// category-1 variant in Section 11.2.1. Addresses are compressed to 22 bytes before hashing:
// ADRSc = ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32].
//
// This is hand-written cryptographic code. It is validated by bidirectional cross-checking against
// OpenSSL 3.5.3 and BouncyCastle, which were themselves shown to agree byte for byte. It carries no
// independent review and no validation. Where a platform SLH-DSA backend exists, prefer it.

using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Algorithms;

/// <summary>Managed FIPS 205 SLH-DSA-SHA2-256f: key generation, signing and verification.</summary>
public static class AqsFips205Sha2_256f
{
    public const int N = 32;
    public const int PublicKeySize = 2 * N;      // PK.seed || PK.root
    public const int PrivateKeySize = 4 * N;     // SK.seed || SK.prf || PK.seed || PK.root
    public const int SignatureSize = 49856;

    private const int H = 68, D = 17, HPrime = 4, A = 9, K = 35, LgW = 4, W = 16;
    private const int Len1 = 64, Len2 = 3, Len = Len1 + Len2;   // 67
    private const int M = 49;                                    // message digest bytes
    private const int MdBytes = (K * A + 7) / 8;                 // 40
    private const int TreeIdxBytes = (H - H / D + 7) / 8;        // 8
    private const int LeafIdxBytes = (H / D + 7) / 8;            // 1

    // idx_tree = toInt(...) mod 2^(h - h/d). Here h - h/d = 64, and C# masks a 64-bit shift count to 6 bits,
    // so (1UL << 64) - 1 evaluates to 0 rather than ulong.MaxValue. Writing that shift directly pinned idx_tree
    // to zero -- self-consistently, so signing and verification still agreed and every internal test passed.
    // Only the bidirectional cross-check against BouncyCastle caught it.
    private const ulong TreeIdxMask = (H - H / D) >= 64 ? ulong.MaxValue : (1UL << (H - H / D)) - 1;

    // ADRS types.
    private const uint WotsHash = 0, WotsPk = 1, TreeType = 2, ForsTree = 3, ForsRoots = 4, WotsPrf = 5, ForsPrf = 6;

    // ---------------------------------------------------------------- addresses

    private static void SetLayer(Span<byte> a, uint l) => BinaryPrimitives.WriteUInt32BigEndian(a[..4], l);

    private static void SetTree(Span<byte> a, ulong t)
    {
        a.Slice(4, 4).Clear();                                    // top 4 of the 12-byte tree address
        BinaryPrimitives.WriteUInt64BigEndian(a.Slice(8, 8), t);
    }

    private static void SetTypeAndClear(Span<byte> a, uint y)
    {
        BinaryPrimitives.WriteUInt32BigEndian(a.Slice(16, 4), y);
        a.Slice(20, 12).Clear();
    }

    private static void SetKeyPair(Span<byte> a, uint i) => BinaryPrimitives.WriteUInt32BigEndian(a.Slice(20, 4), i);
    private static uint GetKeyPair(ReadOnlySpan<byte> a) => BinaryPrimitives.ReadUInt32BigEndian(a.Slice(20, 4));
    private static void SetChain(Span<byte> a, uint i) => BinaryPrimitives.WriteUInt32BigEndian(a.Slice(24, 4), i);
    private static void SetTreeHeight(Span<byte> a, uint i) => BinaryPrimitives.WriteUInt32BigEndian(a.Slice(24, 4), i);
    private static void SetHash(Span<byte> a, uint i) => BinaryPrimitives.WriteUInt32BigEndian(a.Slice(28, 4), i);
    private static void SetTreeIndex(Span<byte> a, uint i) => BinaryPrimitives.WriteUInt32BigEndian(a.Slice(28, 4), i);
    private static uint GetTreeIndex(ReadOnlySpan<byte> a) => BinaryPrimitives.ReadUInt32BigEndian(a.Slice(28, 4));

    /// <summary>ADRSc = ADRS[3] || ADRS[8..16] || ADRS[19] || ADRS[20..32], 22 bytes.</summary>
    private static void Compress(ReadOnlySpan<byte> adrs, Span<byte> c)
    {
        c[0] = adrs[3];
        adrs.Slice(8, 8).CopyTo(c[1..]);
        c[9] = adrs[19];
        adrs.Slice(20, 12).CopyTo(c[10..]);
    }

    // ---------------------------------------------------------- tweakable hashes

    /// <summary>F and PRF: Trunc_n(SHA-256(PK.seed || toByte(0, 64-n) || ADRSc || X)).</summary>
    /// <remarks>
    /// One-shot SHA256.HashData over a stack buffer, not IncrementalHash. A signature performs about 310 000 of
    /// these, and creating an IncrementalHash per call allocates and takes a native handle each time: that cost
    /// dominated the measured 269 ms, against about 42 ms for the hashing itself. Trunc_32 of SHA-256 is the whole
    /// digest, so the output is written straight to the destination.
    /// </remarks>
    private static void Sha256Tweak(ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> adrs, ReadOnlySpan<byte> x, Span<byte> dest)
    {
        Span<byte> buf = stackalloc byte[N + (64 - N) + 22 + N];     // 118; x is always n bytes here
        pkSeed.CopyTo(buf);
        buf.Slice(N, 64 - N).Clear();
        Compress(adrs, buf.Slice(64, 22));
        x.CopyTo(buf[86..]);
        SHA256.HashData(buf, dest[..N]);
    }

    /// <summary>H and T_l: Trunc_n(SHA-512(PK.seed || toByte(0, 128-n) || ADRSc || X)).</summary>
    private static void Sha512Tweak(ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> adrs, ReadOnlySpan<byte> x, Span<byte> dest)
    {
        int prefix = N + (128 - N) + 22;                              // 150
        int total = prefix + x.Length;
        byte[]? rented = null;
        Span<byte> buf = total <= 256 ? stackalloc byte[256] : (rented = new byte[total]);
        buf = buf[..total];
        pkSeed.CopyTo(buf);
        buf.Slice(N, 128 - N).Clear();
        Compress(adrs, buf.Slice(128, 22));
        x.CopyTo(buf[prefix..]);
        Span<byte> full = stackalloc byte[64];
        SHA512.HashData(buf, full);
        full[..N].CopyTo(dest);
        if (rented is not null) CryptographicOperations.ZeroMemory(rented);
    }

    /// <summary>PRF_msg = Trunc_n(HMAC-SHA-512(SK.prf, opt_rand || M)).</summary>
    private static void PrfMsg(ReadOnlySpan<byte> skPrf, ReadOnlySpan<byte> optRand, ReadOnlySpan<byte> msg, Span<byte> dest)
    {
        using IncrementalHash h = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA512, skPrf);
        h.AppendData(optRand);
        h.AppendData(msg);
        Span<byte> full = stackalloc byte[64];
        h.GetHashAndReset(full);
        full[..N].CopyTo(dest);
    }

    /// <summary>H_msg = MGF1-SHA-512(R || PK.seed || SHA-512(R || PK.seed || PK.root || M), m).</summary>
    private static void HMsg(ReadOnlySpan<byte> r, ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> pkRoot,
        ReadOnlySpan<byte> msg, Span<byte> dest)
    {
        Span<byte> inner = stackalloc byte[64];
        using (IncrementalHash h = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
        {
            h.AppendData(r); h.AppendData(pkSeed); h.AppendData(pkRoot); h.AppendData(msg);
            h.GetHashAndReset(inner);
        }
        // MGF1-SHA-512 over seed = R || PK.seed || inner
        Span<byte> block = stackalloc byte[64];
        Span<byte> ctr = stackalloc byte[4];
        int written = 0;
        for (uint counter = 0; written < dest.Length; counter++)
        {
            BinaryPrimitives.WriteUInt32BigEndian(ctr, counter);
            using IncrementalHash h = IncrementalHash.CreateHash(HashAlgorithmName.SHA512);
            h.AppendData(r); h.AppendData(pkSeed); h.AppendData(inner); h.AppendData(ctr);
            h.GetHashAndReset(block);
            int take = Math.Min(block.Length, dest.Length - written);
            block[..take].CopyTo(dest[written..]);
            written += take;
        }
    }

    // ------------------------------------------------------------------ helpers

    /// <summary>Algorithm 4: base_2b.</summary>
    private static void Base2B(ReadOnlySpan<byte> x, int b, Span<uint> output)
    {
        int inIdx = 0, bits = 0;
        ulong total = 0;
        for (int outIdx = 0; outIdx < output.Length; outIdx++)
        {
            while (bits < b)
            {
                total = (total << 8) + x[inIdx++];
                bits += 8;
            }
            bits -= b;
            output[outIdx] = (uint)((total >> bits) & ((1UL << b) - 1));
        }
    }

    // -------------------------------------------------------------------- WOTS+

    /// <summary>Algorithm 5: chain.</summary>
    private static void Chain(ReadOnlySpan<byte> input, uint start, uint steps, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        input.CopyTo(dest);
        for (uint j = start; j < start + steps; j++)
        {
            SetHash(adrs, j);
            Sha256Tweak(pkSeed, adrs, dest[..N], dest);
        }
    }

    /// <summary>Converts a message to its WOTS+ digit vector, checksum appended (Algorithm 7 lines 1-9).</summary>
    private static void WotsDigits(ReadOnlySpan<byte> msg, Span<uint> digits)
    {
        Base2B(msg, LgW, digits[..Len1]);
        uint csum = 0;
        for (int i = 0; i < Len1; i++) csum += (uint)(W - 1 - digits[i]);
        csum <<= (8 - ((Len2 * LgW) % 8)) % 8;                    // lg_w = 4, len2 = 3 -> shift 4
        Span<byte> csumBytes = stackalloc byte[(Len2 * LgW + 7) / 8];   // 2
        for (int i = csumBytes.Length - 1; i >= 0; i--) { csumBytes[i] = (byte)csum; csum >>= 8; }
        Base2B(csumBytes, LgW, digits.Slice(Len1, Len2));
    }

    /// <summary>Algorithm 6: wots_pkGen.</summary>
    private static void WotsPkGen(ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> pkSeed, Span<byte> adrs, Span<byte> dest)
    {
        Span<byte> skAdrs = stackalloc byte[32];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, WotsPrf);
        SetKeyPair(skAdrs, GetKeyPair(adrs));
        Span<byte> tmp = stackalloc byte[Len * N];
        Span<byte> sk = stackalloc byte[N];
        for (uint i = 0; i < Len; i++)
        {
            SetChain(skAdrs, i);
            Sha256Tweak(pkSeed, skAdrs, skSeed, sk);
            SetChain(adrs, i);
            Chain(sk, 0, (uint)(W - 1), pkSeed, adrs, tmp.Slice((int)i * N, N));
        }
        Span<byte> pkAdrs = stackalloc byte[32];
        adrs.CopyTo(pkAdrs);
        SetTypeAndClear(pkAdrs, WotsPk);
        SetKeyPair(pkAdrs, GetKeyPair(adrs));
        Sha512Tweak(pkSeed, pkAdrs, tmp, dest);
    }

    /// <summary>Algorithm 7: wots_sign.</summary>
    private static void WotsSign(ReadOnlySpan<byte> msg, ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        Span<uint> digits = stackalloc uint[Len];
        WotsDigits(msg, digits);
        Span<byte> skAdrs = stackalloc byte[32];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, WotsPrf);
        SetKeyPair(skAdrs, GetKeyPair(adrs));
        Span<byte> sk = stackalloc byte[N];
        for (uint i = 0; i < Len; i++)
        {
            SetChain(skAdrs, i);
            Sha256Tweak(pkSeed, skAdrs, skSeed, sk);
            SetChain(adrs, i);
            Chain(sk, 0, digits[(int)i], pkSeed, adrs, dest.Slice((int)i * N, N));
        }
    }

    /// <summary>Algorithm 8: wots_pkFromSig.</summary>
    private static void WotsPkFromSig(ReadOnlySpan<byte> sig, ReadOnlySpan<byte> msg, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        Span<uint> digits = stackalloc uint[Len];
        WotsDigits(msg, digits);
        Span<byte> tmp = stackalloc byte[Len * N];
        for (uint i = 0; i < Len; i++)
        {
            SetChain(adrs, i);
            Chain(sig.Slice((int)i * N, N), digits[(int)i], (uint)(W - 1 - digits[(int)i]), pkSeed, adrs,
                tmp.Slice((int)i * N, N));
        }
        Span<byte> pkAdrs = stackalloc byte[32];
        adrs.CopyTo(pkAdrs);
        SetTypeAndClear(pkAdrs, WotsPk);
        SetKeyPair(pkAdrs, GetKeyPair(adrs));
        Sha512Tweak(pkSeed, pkAdrs, tmp, dest);
    }

    // --------------------------------------------------------------------- XMSS

    /// <summary>Algorithm 9: xmss_node, recursive.</summary>
    private static void XmssNode(ReadOnlySpan<byte> skSeed, uint i, uint z, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        if (z == 0)
        {
            SetTypeAndClear(adrs, WotsHash);
            SetKeyPair(adrs, i);
            WotsPkGen(skSeed, pkSeed, adrs, dest);
            return;
        }
        Span<byte> lnode = stackalloc byte[N];
        Span<byte> rnode = stackalloc byte[N];
        XmssNode(skSeed, 2 * i, z - 1, pkSeed, adrs, lnode);
        XmssNode(skSeed, 2 * i + 1, z - 1, pkSeed, adrs, rnode);
        SetTypeAndClear(adrs, TreeType);
        SetTreeHeight(adrs, z);
        SetTreeIndex(adrs, i);
        Span<byte> pair = stackalloc byte[2 * N];
        lnode.CopyTo(pair);
        rnode.CopyTo(pair[N..]);
        Sha512Tweak(pkSeed, adrs, pair, dest);
    }

    /// <summary>Algorithm 10: xmss_sign. Writes WOTS+ signature then the authentication path.</summary>
    private static void XmssSign(ReadOnlySpan<byte> msg, ReadOnlySpan<byte> skSeed, uint idx,
        ReadOnlySpan<byte> pkSeed, Span<byte> adrs, Span<byte> dest)
    {
        for (uint j = 0; j < HPrime; j++)
        {
            uint k = (idx >> (int)j) ^ 1;
            XmssNode(skSeed, k, j, pkSeed, adrs, dest.Slice(Len * N + (int)j * N, N));
        }
        SetTypeAndClear(adrs, WotsHash);
        SetKeyPair(adrs, idx);
        WotsSign(msg, skSeed, pkSeed, adrs, dest[..(Len * N)]);
    }

    /// <summary>Algorithm 11: xmss_pkFromSig.</summary>
    private static void XmssPkFromSig(uint idx, ReadOnlySpan<byte> sigXmss, ReadOnlySpan<byte> msg,
        ReadOnlySpan<byte> pkSeed, Span<byte> adrs, Span<byte> dest)
    {
        SetTypeAndClear(adrs, WotsHash);
        SetKeyPair(adrs, idx);
        Span<byte> node = stackalloc byte[N];
        WotsPkFromSig(sigXmss[..(Len * N)], msg, pkSeed, adrs, node);

        SetTypeAndClear(adrs, TreeType);
        SetTreeIndex(adrs, idx);
        Span<byte> pair = stackalloc byte[2 * N];
        for (uint j = 0; j < HPrime; j++)
        {
            SetTreeHeight(adrs, j + 1);
            ReadOnlySpan<byte> auth = sigXmss.Slice(Len * N + (int)j * N, N);
            if (((idx >> (int)j) & 1) == 0)
            {
                SetTreeIndex(adrs, GetTreeIndex(adrs) / 2);
                node.CopyTo(pair);
                auth.CopyTo(pair[N..]);
            }
            else
            {
                SetTreeIndex(adrs, (GetTreeIndex(adrs) - 1) / 2);
                auth.CopyTo(pair);
                node.CopyTo(pair[N..]);
            }
            Sha512Tweak(pkSeed, adrs, pair, node);
        }
        node.CopyTo(dest);
    }

    // ---------------------------------------------------------------- hypertree

    /// <summary>Algorithm 12: ht_sign.</summary>
    private static void HtSign(ReadOnlySpan<byte> msg, ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> pkSeed,
        ulong idxTree, uint idxLeaf, Span<byte> dest)
    {
        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetLayer(adrs, 0);
        SetTree(adrs, idxTree);
        int xmssSigSize = (Len + HPrime) * N;
        XmssSign(msg, skSeed, idxLeaf, pkSeed, adrs, dest[..xmssSigSize]);

        Span<byte> root = stackalloc byte[N];
        XmssPkFromSig(idxLeaf, dest[..xmssSigSize], msg, pkSeed, adrs, root);

        for (uint j = 1; j < D; j++)
        {
            idxLeaf = (uint)(idxTree & ((1UL << HPrime) - 1));
            idxTree >>= HPrime;
            adrs.Clear();
            SetLayer(adrs, j);
            SetTree(adrs, idxTree);
            Span<byte> slot = dest.Slice((int)j * xmssSigSize, xmssSigSize);
            XmssSign(root, skSeed, idxLeaf, pkSeed, adrs, slot);
            if (j < D - 1)
                XmssPkFromSig(idxLeaf, slot, root, pkSeed, adrs, root);
        }
    }

    /// <summary>Algorithm 13: ht_verify.</summary>
    private static bool HtVerify(ReadOnlySpan<byte> msg, ReadOnlySpan<byte> sigHt, ReadOnlySpan<byte> pkSeed,
        ulong idxTree, uint idxLeaf, ReadOnlySpan<byte> pkRoot)
    {
        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetLayer(adrs, 0);
        SetTree(adrs, idxTree);
        int xmssSigSize = (Len + HPrime) * N;
        Span<byte> node = stackalloc byte[N];
        Span<byte> copy = stackalloc byte[N];   // hoisted: a stackalloc inside the loop risks overflow (CA2014)
        XmssPkFromSig(idxLeaf, sigHt[..xmssSigSize], msg, pkSeed, adrs, node);

        for (uint j = 1; j < D; j++)
        {
            idxLeaf = (uint)(idxTree & ((1UL << HPrime) - 1));
            idxTree >>= HPrime;
            adrs.Clear();
            SetLayer(adrs, j);
            SetTree(adrs, idxTree);
            node.CopyTo(copy);
            XmssPkFromSig(idxLeaf, sigHt.Slice((int)j * xmssSigSize, xmssSigSize), copy, pkSeed, adrs, node);
        }
        return CryptographicOperations.FixedTimeEquals(node, pkRoot);
    }

    // --------------------------------------------------------------------- FORS

    /// <summary>Algorithm 14: fors_skGen.</summary>
    private static void ForsSkGen(ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> pkSeed, ReadOnlySpan<byte> adrs,
        uint idx, Span<byte> dest)
    {
        Span<byte> skAdrs = stackalloc byte[32];
        adrs.CopyTo(skAdrs);
        SetTypeAndClear(skAdrs, ForsPrf);
        SetKeyPair(skAdrs, GetKeyPair(adrs));
        SetTreeIndex(skAdrs, idx);
        Sha256Tweak(pkSeed, skAdrs, skSeed, dest);
    }

    /// <summary>Algorithm 15: fors_node, recursive.</summary>
    private static void ForsNode(ReadOnlySpan<byte> skSeed, uint i, uint z, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        if (z == 0)
        {
            Span<byte> sk = stackalloc byte[N];
            ForsSkGen(skSeed, pkSeed, adrs, i, sk);
            SetTreeHeight(adrs, 0);
            SetTreeIndex(adrs, i);
            Sha256Tweak(pkSeed, adrs, sk, dest);
            return;
        }
        Span<byte> lnode = stackalloc byte[N];
        Span<byte> rnode = stackalloc byte[N];
        ForsNode(skSeed, 2 * i, z - 1, pkSeed, adrs, lnode);
        ForsNode(skSeed, 2 * i + 1, z - 1, pkSeed, adrs, rnode);
        SetTreeHeight(adrs, z);
        SetTreeIndex(adrs, i);
        Span<byte> pair = stackalloc byte[2 * N];
        lnode.CopyTo(pair);
        rnode.CopyTo(pair[N..]);
        Sha512Tweak(pkSeed, adrs, pair, dest);
    }

    /// <summary>Algorithm 16: fors_sign.</summary>
    private static void ForsSign(ReadOnlySpan<byte> md, ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        Span<uint> indices = stackalloc uint[K];
        Base2B(md, A, indices);
        int stride = (1 + A) * N;
        for (uint i = 0; i < K; i++)
        {
            Span<byte> slot = dest.Slice((int)i * stride, stride);
            ForsSkGen(skSeed, pkSeed, adrs, (i << A) + indices[(int)i], slot[..N]);
            for (uint j = 0; j < A; j++)
            {
                uint s = (indices[(int)i] >> (int)j) ^ 1;
                ForsNode(skSeed, (i << (A - (int)j)) + s, j, pkSeed, adrs, slot.Slice(N + (int)j * N, N));
            }
        }
    }

    /// <summary>Algorithm 17: fors_pkFromSig.</summary>
    private static void ForsPkFromSig(ReadOnlySpan<byte> sigFors, ReadOnlySpan<byte> md, ReadOnlySpan<byte> pkSeed,
        Span<byte> adrs, Span<byte> dest)
    {
        Span<uint> indices = stackalloc uint[K];
        Base2B(md, A, indices);
        Span<byte> roots = stackalloc byte[K * N];
        int stride = (1 + A) * N;
        Span<byte> node = stackalloc byte[N];
        Span<byte> pair = stackalloc byte[2 * N];
        for (uint i = 0; i < K; i++)
        {
            ReadOnlySpan<byte> slot = sigFors.Slice((int)i * stride, stride);
            SetTreeHeight(adrs, 0);
            SetTreeIndex(adrs, (i << A) + indices[(int)i]);
            Sha256Tweak(pkSeed, adrs, slot[..N], node);

            for (uint j = 0; j < A; j++)
            {
                ReadOnlySpan<byte> auth = slot.Slice(N + (int)j * N, N);
                SetTreeHeight(adrs, j + 1);
                if (((indices[(int)i] >> (int)j) & 1) == 0)
                {
                    SetTreeIndex(adrs, GetTreeIndex(adrs) / 2);
                    node.CopyTo(pair);
                    auth.CopyTo(pair[N..]);
                }
                else
                {
                    SetTreeIndex(adrs, (GetTreeIndex(adrs) - 1) / 2);
                    auth.CopyTo(pair);
                    node.CopyTo(pair[N..]);
                }
                Sha512Tweak(pkSeed, adrs, pair, node);
            }
            node.CopyTo(roots[((int)i * N)..]);
        }
        Span<byte> forsPkAdrs = stackalloc byte[32];
        adrs.CopyTo(forsPkAdrs);
        SetTypeAndClear(forsPkAdrs, ForsRoots);
        SetKeyPair(forsPkAdrs, GetKeyPair(adrs));
        Sha512Tweak(pkSeed, forsPkAdrs, roots, dest);
    }

    // ----------------------------------------------------------- key generation

    /// <summary>Algorithm 21 / 18: slh_keygen.</summary>
    public static (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        byte[] skSeed = RandomNumberGenerator.GetBytes(N);
        byte[] skPrf = RandomNumberGenerator.GetBytes(N);
        byte[] pkSeed = RandomNumberGenerator.GetBytes(N);
        return GenerateKeyPairFromSeeds(skSeed, skPrf, pkSeed);
    }

    /// <summary>Algorithm 18: slh_keygen_internal, with caller-supplied seeds (for known-answer tests).</summary>
    public static (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPairFromSeeds(
        ReadOnlySpan<byte> skSeed, ReadOnlySpan<byte> skPrf, ReadOnlySpan<byte> pkSeed)
    {
        if (skSeed.Length != N || skPrf.Length != N || pkSeed.Length != N)
            throw new ArgumentException($"SLH-DSA-SHA2-256f seeds must each be {N} bytes.");
        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetLayer(adrs, D - 1);
        SetTree(adrs, 0);
        byte[] root = new byte[N];
        XmssNode(skSeed, 0, HPrime, pkSeed, adrs, root);

        byte[] pk = new byte[PublicKeySize];
        pkSeed.CopyTo(pk);
        root.CopyTo(pk.AsSpan(N));
        byte[] sk = new byte[PrivateKeySize];
        skSeed.CopyTo(sk);
        skPrf.CopyTo(sk.AsSpan(N));
        pkSeed.CopyTo(sk.AsSpan(2 * N));
        root.CopyTo(sk.AsSpan(3 * N));
        return (pk, sk);
    }

    // ------------------------------------------------------------------ signing

    /// <summary>Algorithm 22: slh_sign, pure variant with a FIPS 205 context string.</summary>
    public static byte[] Sign(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
        => SignInternal(privateKey, Frame(message, context), RandomNumberGenerator.GetBytes(N));

    /// <summary>Deterministic variant: addrnd = PK.seed (FIPS 205 Section 9.2).</summary>
    public static byte[] SignDeterministic(ReadOnlySpan<byte> privateKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        if (privateKey.Length != PrivateKeySize) throw new ArgumentException("private key length");
        return SignInternal(privateKey, Frame(message, context), privateKey.Slice(2 * N, N).ToArray());
    }

    /// <summary>M' = toByte(0,1) || toByte(|ctx|,1) || ctx || M for the pure, non-prehash variant.</summary>
    private static byte[] Frame(ReadOnlySpan<byte> message, ReadOnlySpan<byte> context)
    {
        if (context.Length > 255) throw new ArgumentException("FIPS 205 limits the context to 255 bytes.", nameof(context));
        byte[] framed = new byte[2 + context.Length + message.Length];
        framed[0] = 0;
        framed[1] = (byte)context.Length;
        context.CopyTo(framed.AsSpan(2));
        message.CopyTo(framed.AsSpan(2 + context.Length));
        return framed;
    }

    /// <summary>Algorithm 19: slh_sign_internal.</summary>
    private static byte[] SignInternal(ReadOnlySpan<byte> sk, ReadOnlySpan<byte> framed, ReadOnlySpan<byte> addrnd)
    {
        if (sk.Length != PrivateKeySize) throw new ArgumentException($"SLH-DSA private key must be {PrivateKeySize} bytes.");
        ReadOnlySpan<byte> skSeed = sk[..N], skPrf = sk.Slice(N, N), pkSeed = sk.Slice(2 * N, N), pkRoot = sk.Slice(3 * N, N);

        byte[] sig = new byte[SignatureSize];
        Span<byte> r = sig.AsSpan(0, N);
        PrfMsg(skPrf, addrnd, framed, r);

        Span<byte> digest = stackalloc byte[M];
        HMsg(r, pkSeed, pkRoot, framed, digest);

        ReadOnlySpan<byte> md = digest[..MdBytes];
        ulong idxTree = ReadBigEndian(digest.Slice(MdBytes, TreeIdxBytes)) & TreeIdxMask;
        uint idxLeaf = (uint)(ReadBigEndian(digest.Slice(MdBytes + TreeIdxBytes, LeafIdxBytes)) & ((1UL << HPrime) - 1));

        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetTree(adrs, idxTree);
        SetTypeAndClear(adrs, ForsTree);
        SetKeyPair(adrs, idxLeaf);

        int forsSize = K * (1 + A) * N;
        Span<byte> sigFors = sig.AsSpan(N, forsSize);
        ForsSign(md, skSeed, pkSeed, adrs, sigFors);

        Span<byte> forsPk = stackalloc byte[N];
        ForsPkFromSig(sigFors, md, pkSeed, adrs, forsPk);

        HtSign(forsPk, skSeed, pkSeed, idxTree, idxLeaf, sig.AsSpan(N + forsSize));
        return sig;
    }

    // ------------------------------------------------------------- verification

    /// <summary>Algorithm 24 / 20: slh_verify.</summary>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> signature, ReadOnlySpan<byte> context)
    {
        if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize) return false;
        if (context.Length > 255) return false;
        byte[] framed = Frame(message, context);
        ReadOnlySpan<byte> pkSeed = publicKey[..N], pkRoot = publicKey.Slice(N, N);

        ReadOnlySpan<byte> r = signature[..N];
        int forsSize = K * (1 + A) * N;
        ReadOnlySpan<byte> sigFors = signature.Slice(N, forsSize);
        ReadOnlySpan<byte> sigHt = signature[(N + forsSize)..];

        Span<byte> digest = stackalloc byte[M];
        HMsg(r, pkSeed, pkRoot, framed, digest);
        ReadOnlySpan<byte> md = digest[..MdBytes];
        ulong idxTree = ReadBigEndian(digest.Slice(MdBytes, TreeIdxBytes)) & TreeIdxMask;
        uint idxLeaf = (uint)(ReadBigEndian(digest.Slice(MdBytes + TreeIdxBytes, LeafIdxBytes)) & ((1UL << HPrime) - 1));

        Span<byte> adrs = stackalloc byte[32];
        adrs.Clear();
        SetTree(adrs, idxTree);
        SetTypeAndClear(adrs, ForsTree);
        SetKeyPair(adrs, idxLeaf);

        Span<byte> forsPk = stackalloc byte[N];
        ForsPkFromSig(sigFors, md, pkSeed, adrs, forsPk);
        return HtVerify(forsPk, sigHt, pkSeed, idxTree, idxLeaf, pkRoot);
    }

    private static ulong ReadBigEndian(ReadOnlySpan<byte> bytes)
    {
        ulong v = 0;
        foreach (byte b in bytes) v = (v << 8) | b;
        return v;
    }
}
