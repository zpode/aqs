// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using ArmAes = System.Runtime.Intrinsics.Arm.Aes;
using System.Security.Cryptography;

namespace System.Aqs.Provider;

/// <summary>
/// AQS optimization round 12: direct POLYVAL (RFC 8452) using a hardware 64x64 carry-less multiply:
/// x86 PCLMULQDQ, or ARMv8 PMULL (FEAT_PMULL, exposed by .NET as Arm.Aes.PolynomialMultiplyWideningLower).
/// Elements are little-endian 128-bit polynomials. dot(a, b) = a*b*x^-128 mod
/// P = x^128 + x^127 + x^126 + x^121 + 1, computed as a 256-bit carry-less product followed by a
/// Montgomery reduction. Because P^-1 = P (mod x^128) in characteristic 2 and
/// P - x^128 - 1 = c*x^64 with c = 0xC200000000000000, the reduction needs only two 64x64 products.
/// The instruction sequence has no secret-dependent branch, table index, or loop bound. This is
/// source-level reasoning; binary-level constant-time evidence remains open. Output is byte-identical
/// to the scalar kernel, which stays as the fallback and the differential-test oracle.
/// </summary>
internal static class AqsPolyvalClmul
{
    private const ulong ReductionConstant = 0xC200000000000000UL;

    internal static bool IsSupported => Pclmulqdq.IsSupported || ArmAes.IsSupported;

    /// <summary>Name of the active hardware multiply, for test and benchmark reporting.</summary>
    internal static string Instruction => Pclmulqdq.IsSupported ? "PCLMULQDQ" : ArmAes.IsSupported ? "PMULL" : "none";

    internal static void Polyval(ReadOnlySpan<byte> h, Span<byte> result, ReadOnlySpan<byte> aad, ReadOnlySpan<byte> plaintext)
    {
        if (!IsSupported) throw new PlatformNotSupportedException("No hardware carry-less multiply (PCLMULQDQ/PMULL) is available.");
        ulong h0 = BinaryPrimitives.ReadUInt64LittleEndian(h);
        ulong h1 = BinaryPrimitives.ReadUInt64LittleEndian(h[8..]);
        ulong s0 = 0, s1 = 0;
        try
        {
            Absorb(aad, h0, h1, ref s0, ref s1);
            Absorb(plaintext, h0, h1, ref s0, ref s1);
            s0 ^= checked((ulong)aad.Length * 8);
            s1 ^= checked((ulong)plaintext.Length * 8);
            Dot(ref s0, ref s1, h0, h1);
            BinaryPrimitives.WriteUInt64LittleEndian(result, s0);
            BinaryPrimitives.WriteUInt64LittleEndian(result[8..], s1);
        }
        finally
        {
            h0 = h1 = s0 = s1 = 0;
        }
    }

    private static void Absorb(ReadOnlySpan<byte> input, ulong h0, ulong h1, ref ulong s0, ref ulong s1)
    {
        int full = input.Length & ~15;
        for (int i = 0; i < full; i += 16)
        {
            s0 ^= BinaryPrimitives.ReadUInt64LittleEndian(input[i..]);
            s1 ^= BinaryPrimitives.ReadUInt64LittleEndian(input[(i + 8)..]);
            Dot(ref s0, ref s1, h0, h1);
        }
        if (full == input.Length) return;
        Span<byte> block = stackalloc byte[16];
        block.Clear();
        input[full..].CopyTo(block);
        s0 ^= BinaryPrimitives.ReadUInt64LittleEndian(block);
        s1 ^= BinaryPrimitives.ReadUInt64LittleEndian(block[8..]);
        CryptographicOperations.ZeroMemory(block);
        Dot(ref s0, ref s1, h0, h1);
    }

    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    private static Vector128<ulong> Mul(ulong a, ulong b)
    {
        // Both instructions return the 128-bit carry-less product with element 0 = low 64 bits.
        // The branch depends only on the CPU, never on data; the JIT folds it to one path.
        if (Pclmulqdq.IsSupported)
            return Pclmulqdq.CarrylessMultiply(Vector128.CreateScalar(a), Vector128.CreateScalar(b), 0x00);
        if (ArmAes.IsSupported)
            return ArmAes.PolynomialMultiplyWideningLower(Vector64.Create(a), Vector64.Create(b));
        throw new PlatformNotSupportedException();
    }

    /// <summary>(s1:s0) = dot((s1:s0), (h1:h0)).</summary>
    [MethodImpl(MethodImplOptions.AggressiveInlining)]
    internal static void Dot(ref ulong s0, ref ulong s1, ulong h0, ulong h1)
    {
        Vector128<ulong> lo = Mul(s0, h0);
        Vector128<ulong> hi = Mul(s1, h1);
        Vector128<ulong> mid = Mul(s0, h1) ^ Mul(s1, h0);
        ulong t0 = lo.GetElement(0);
        ulong t1 = lo.GetElement(1) ^ mid.GetElement(0);
        ulong t2 = hi.GetElement(0) ^ mid.GetElement(1);
        ulong t3 = hi.GetElement(1);
        Vector128<ulong> q0 = Mul(t0, ReductionConstant);
        ulong m1 = t1 ^ q0.GetElement(0);
        Vector128<ulong> q1 = Mul(m1, ReductionConstant);
        s1 = t3 ^ m1 ^ q1.GetElement(1);
        s0 = t2 ^ t0 ^ q1.GetElement(0) ^ q0.GetElement(1);
    }
}
