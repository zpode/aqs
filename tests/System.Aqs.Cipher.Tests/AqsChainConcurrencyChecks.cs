// Copyright 2026 Edzel Buhisan
// SPDX-License-Identifier: Apache-2.0
using System.Aqs.Cipher.Algorithms;
using System.Security.Cryptography;

namespace System.Aqs.Cipher.Tests;

/// <summary>
/// Continuity-chain commits under overlapping handshakes for the earlier profiles. CS-15 to CS-21 share the code
/// that CS-22's SamePeerOverlap check found could permanently lock a peer pair out; the default CS-17 and the
/// dependency-free CS-18 are exercised here.
/// </summary>
internal static class AqsChainConcurrencyChecks
{
    /// <summary>
    /// AQS-CS-17 overlapping handshakes for one peer pair (the chain-commit guard ported from CS-22). The server
    /// confirms at most one of two overlapping handshakes; the client refuses to commit over a chain that has
    /// moved (two server replicas); the pair stays usable afterwards. Removing the guard makes this fail.
    /// </summary>
    internal static void Cs17()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] s = serverAuth.ExportSubjectPublicKeyInfo(), c = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using var cc = new AqsCs17ContinuityChain(s, c);
        using var sc = new AqsCs17ContinuityChain(s, c);
        var store = new InMemoryAqsCs7ReplayStore();
        void Run(AqsCs17ContinuityChain clientChain, AqsCs17ContinuityChain serverChain, ulong epoch)
        {
            var ctx = Ctx(epoch); store.TryIssue(ctx);
            using var h = AqsCs17ClientHandshake.Start(s, c, ctx, clientChain);
            using var srv = AqsCs17ServerHandshake.Respond(serverAuth, c, h.Offer, ctx, serverChain);
            using var proof = h.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, store);
            h.Complete(acc.ServerConfirmation).Dispose();
        }
        Run(cc, sc, 1);
        foreach (bool serverFirstB in new[] { true, false })
        {
            var c1 = Ctx(serverFirstB ? 10UL : 20UL); var c2 = Ctx(serverFirstB ? 11UL : 21UL);
            store.TryIssue(c1); store.TryIssue(c2);
            using var a = AqsCs17ClientHandshake.Start(s, c, c1, cc);
            using var b = AqsCs17ClientHandshake.Start(s, c, c2, cc);
            using var sa = AqsCs17ServerHandshake.Respond(serverAuth, c, a.Offer, c1, sc);
            using var sb = AqsCs17ServerHandshake.Respond(serverAuth, c, b.Offer, c2, sc);
            using var pa = a.VerifyServerAndCreateClientProof(sa.Response, clientAuth);
            using var pb = b.VerifyServerAndCreateClientProof(sb.Response, clientAuth);
            var (winnerServer, winnerProof, winnerClient, loserServer, loserProof) = serverFirstB ? (sb, pb, b, sa, pa) : (sa, pa, a, sb, pb);
            ulong before = sc.Index;
            using var accepted = winnerServer.Accept(winnerProof, store);
            Throws(() => loserServer.Accept(loserProof, store), "AQS-CS-17 server refuses the second of two overlapping handshakes");
            Require(sc.Index == before + 1, "AQS-CS-17 server committed exactly once");
            winnerClient.Complete(accepted.ServerConfirmation).Dispose();
            Require(cc.Index == sc.Index, "AQS-CS-17 both sides hold the same chain index");
            Run(cc, sc, serverFirstB ? 12UL : 22UL);
        }
        using var replica = AqsCs17ContinuityChain.Import(sc.Export(), s, c);
        var d1 = Ctx(30); var d2 = Ctx(31); store.TryIssue(d1); store.TryIssue(d2);
        using var x = AqsCs17ClientHandshake.Start(s, c, d1, cc);
        using var y = AqsCs17ClientHandshake.Start(s, c, d2, cc);
        using var sx = AqsCs17ServerHandshake.Respond(serverAuth, c, x.Offer, d1, sc);
        using var sy = AqsCs17ServerHandshake.Respond(serverAuth, c, y.Offer, d2, replica);
        using var px = x.VerifyServerAndCreateClientProof(sx.Response, clientAuth);
        using var py = y.VerifyServerAndCreateClientProof(sy.Response, clientAuth);
        using var ax = sx.Accept(px, store);
        using var ay = sy.Accept(py, store);
        y.Complete(ay.ServerConfirmation).Dispose();
        Throws(() => x.Complete(ax.ServerConfirmation), "AQS-CS-17 client refuses to commit over a chain that has moved");
        Run(cc, replica, 32);
    }

    /// <summary>
    /// AQS-CS-18 overlapping handshakes for one peer pair (the chain-commit guard ported from CS-22). The server
    /// confirms at most one of two overlapping handshakes; the client refuses to commit over a chain that has
    /// moved (two server replicas); the pair stays usable afterwards. Removing the guard makes this fail.
    /// </summary>
    internal static void Cs18()
    {
        using MLDsa serverAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
        using MLDsa clientAuth = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa87);
#pragma warning disable SYSLIB5006
        byte[] s = serverAuth.ExportSubjectPublicKeyInfo(), c = clientAuth.ExportSubjectPublicKeyInfo();
#pragma warning restore SYSLIB5006
        using var cc = new AqsCs18ContinuityChain(s, c);
        using var sc = new AqsCs18ContinuityChain(s, c);
        var store = new InMemoryAqsCs7ReplayStore();
        void Run(AqsCs18ContinuityChain clientChain, AqsCs18ContinuityChain serverChain, ulong epoch)
        {
            var ctx = Ctx(epoch); store.TryIssue(ctx);
            using var h = AqsCs18ClientHandshake.Start(s, c, ctx, clientChain);
            using var srv = AqsCs18ServerHandshake.Respond(serverAuth, c, h.Offer, ctx, serverChain);
            using var proof = h.VerifyServerAndCreateClientProof(srv.Response, clientAuth);
            using var acc = srv.Accept(proof, store);
            h.Complete(acc.ServerConfirmation).Dispose();
        }
        Run(cc, sc, 1);
        foreach (bool serverFirstB in new[] { true, false })
        {
            var c1 = Ctx(serverFirstB ? 10UL : 20UL); var c2 = Ctx(serverFirstB ? 11UL : 21UL);
            store.TryIssue(c1); store.TryIssue(c2);
            using var a = AqsCs18ClientHandshake.Start(s, c, c1, cc);
            using var b = AqsCs18ClientHandshake.Start(s, c, c2, cc);
            using var sa = AqsCs18ServerHandshake.Respond(serverAuth, c, a.Offer, c1, sc);
            using var sb = AqsCs18ServerHandshake.Respond(serverAuth, c, b.Offer, c2, sc);
            using var pa = a.VerifyServerAndCreateClientProof(sa.Response, clientAuth);
            using var pb = b.VerifyServerAndCreateClientProof(sb.Response, clientAuth);
            var (winnerServer, winnerProof, winnerClient, loserServer, loserProof) = serverFirstB ? (sb, pb, b, sa, pa) : (sa, pa, a, sb, pb);
            ulong before = sc.Index;
            using var accepted = winnerServer.Accept(winnerProof, store);
            Throws(() => loserServer.Accept(loserProof, store), "AQS-CS-18 server refuses the second of two overlapping handshakes");
            Require(sc.Index == before + 1, "AQS-CS-18 server committed exactly once");
            winnerClient.Complete(accepted.ServerConfirmation).Dispose();
            Require(cc.Index == sc.Index, "AQS-CS-18 both sides hold the same chain index");
            Run(cc, sc, serverFirstB ? 12UL : 22UL);
        }
        using var replica = AqsCs18ContinuityChain.Import(sc.Export(), s, c);
        var d1 = Ctx(30); var d2 = Ctx(31); store.TryIssue(d1); store.TryIssue(d2);
        using var x = AqsCs18ClientHandshake.Start(s, c, d1, cc);
        using var y = AqsCs18ClientHandshake.Start(s, c, d2, cc);
        using var sx = AqsCs18ServerHandshake.Respond(serverAuth, c, x.Offer, d1, sc);
        using var sy = AqsCs18ServerHandshake.Respond(serverAuth, c, y.Offer, d2, replica);
        using var px = x.VerifyServerAndCreateClientProof(sx.Response, clientAuth);
        using var py = y.VerifyServerAndCreateClientProof(sy.Response, clientAuth);
        using var ax = sx.Accept(px, store);
        using var ay = sy.Accept(py, store);
        y.Complete(ay.ServerConfirmation).Dispose();
        Throws(() => x.Complete(ax.ServerConfirmation), "AQS-CS-18 client refuses to commit over a chain that has moved");
        Run(cc, replica, 32);
    }

    private static AqsCs7HandshakeContext Ctx(ulong epoch) => AqsCs7HandshakeContext.Create("client.example", "server.example", epoch);

    private static void Require(bool condition, string what)
    {
        if (!condition) throw new InvalidOperationException($"check failed: {what}.");
    }

    private static void Throws(Action action, string what)
    {
        try { action(); }
        catch (CryptographicException) { return; }
        throw new InvalidOperationException($"check failed: {what}.");
    }
}
