using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>
/// What one test of <see cref="DPoPProofStep"/> starts from: a clock, a trusted issuer, a caller with its own P-384 key, and
/// a record of used proofs. The tokens and proofs are made without the library. The library's own check then reads the
/// tokens.
/// </summary>
internal sealed class ProofScenario : IDisposable
{
    private const string Issuer = "https://issuer.test";
    private const string Audience = "https://api.test";

    private readonly List<ECDsa> _keys = [];
    private readonly ECDsa _issuerKey;
    private readonly TokenValidator _validator;

    /// <summary>Makes the keys of the issuer and the caller.</summary>
    internal ProofScenario()
    {
        _issuerKey = NewKey(ECCurve.NamedCurves.nistP384);
        Caller = NewKey(ECCurve.NamedCurves.nistP384);
        JsonObject issuerJwk = JwkOf(_issuerKey);
        issuerJwk["kid"] = "k1";
        var options = new TokenValidatorOptions { Issuer = Issuer, Audience = Audience };
        options.IssuerKeys.Add(new JsonWebKey(issuerJwk.ToJsonString()));
        _validator = new TokenValidator(options, Clock);
    }

    /// <summary>The app's clock. It stands still at a whole second until the test moves it.</summary>
    internal StillClock Clock { get; } = new();

    /// <summary>The caller's key.</summary>
    internal ECDsa Caller { get; }

    /// <summary>The record that <see cref="NewStep"/> uses.</summary>
    internal ProofRecordStub Record { get; } = new();

    /// <summary>The app's services. There are none.</summary>
    internal ServiceProvider Services { get; } = new ServiceCollection().BuildServiceProvider();

    /// <inheritdoc/>
    public void Dispose()
    {
        _keys.ForEach(key => key.Dispose());
        Services.Dispose();
    }

    /// <summary>Writes the public part of a key as a JWK, with nothing but the key in it.</summary>
    internal static JsonObject JwkOf(ECDsa key)
    {
        ECParameters parameters = key.ExportParameters(includePrivateParameters: false);

        return new JsonObject
        {
            ["kty"] = "EC",
            ["crv"] = $"P-{key.KeySize}",
            ["x"] = Base64Url.EncodeToString(parameters.Q.X),
            ["y"] = Base64Url.EncodeToString(parameters.Q.Y),
        };
    }

    /// <summary>The RFC 7638 thumbprint of an EC key.</summary>
    internal static string ThumbprintOf(JsonObject jwk) =>
        Hash($$"""{"crv":"{{jwk["crv"]}}","kty":"EC","x":"{{jwk["x"]}}","y":"{{jwk["y"]}}"}""");

    /// <summary>Asserts a refusal, and that its text says something without any part of the token or the proof.</summary>
    internal static void ShouldRefuse(DPoPProofResult result, DPoPProofOutcome outcome, string token, StringValues proofs)
    {
        result.Outcome.Should().Be(outcome, "the step said: {0}", result.Error);
        result.Error.Should().NotBeNullOrWhiteSpace();
        string[] parts = [.. proofs.Append(token).SelectMany(text => text!.Split('.')).Where(part => part.Length > 8)];
        result.Error.Should().NotContainAny(parts);
    }

    /// <summary>Makes a key that the scenario disposes.</summary>
    internal ECDsa NewKey(ECCurve curve)
    {
        var key = ECDsa.Create(curve);
        _keys.Add(key);

        return key;
    }

    /// <summary>Makes the step of an app that shares <see cref="Record"/>.</summary>
    internal DPoPProofStep NewStep(bool allowES512 = false) =>
        new(new DPoPOptions { SharedProofRecord = _ => Record }, allowES512, Services, Clock);

    /// <summary>Makes a good token that names a key, or the caller's when it is null.</summary>
    internal string NewToken(ECDsa? key = null) => NewToken(JwkOf(key ?? Caller));

    /// <summary>Makes a good token that names a key.</summary>
    internal string NewToken(JsonObject jwk) => NewTokenWith(new JsonObject { ["jkt"] = ThumbprintOf(jwk) });

    /// <summary>Makes a good token with any value in <c>cnf</c>. Null writes a JSON null.</summary>
    internal string NewTokenWith(JsonNode? confirmation)
    {
        JsonObject claims = TokenClaims();
        claims["cnf"] = confirmation;

        return SignToken(claims);
    }

    /// <summary>Makes a good token without <c>cnf</c>.</summary>
    internal string NewTokenWithoutKey() => SignToken(TokenClaims());

    /// <summary>Makes a good proof for <c>GET https://api.test/me</c>, not signed yet, with a new <c>jti</c>.</summary>
    /// <param name="token">The token that the proof goes with.</param>
    /// <param name="key">The key that the proof names, or null for the caller's.</param>
    internal ProofDraft NewProof(string token, ECDsa? key = null) => new(
        new JsonObject
        {
            ["typ"] = "dpop+jwt",
            ["alg"] = (key ?? Caller).KeySize == 521 ? "ES512" : "ES384",
            ["jwk"] = JwkOf(key ?? Caller),
        },
        new JsonObject
        {
            ["jti"] = Guid.NewGuid().ToString(),
            ["htm"] = "GET",
            ["htu"] = "https://api.test/me",
            ["iat"] = Clock.Now.ToUnixTimeSeconds(),
            ["ath"] = Hash(token),
        });

    /// <summary>Asks the step about <c>GET https://api.test/me</c>, or about a changed request.</summary>
    internal async Task<DPoPProofResult> CheckAsync(
        DPoPProofStep step,
        string token,
        StringValues proofs,
        Action<HttpRequest>? change = null,
        CancellationToken? cancellationToken = null)
    {
        TokenCheckResult checkedToken = await _validator.CheckAsync(token, TestContext.Current.CancellationToken);
        checkedToken.Error.Should().BeNull("the step gets accepted tokens only");
        HttpRequest request = new DefaultHttpContext().Request;
        request.Method = HttpMethods.Get;
        request.Scheme = "https";
        request.Host = new HostString("api.test");
        request.Path = "/me";
        request.Headers["DPoP"] = proofs;
        change?.Invoke(request);

        return await step.CheckAsync(
            request,
            token,
            checkedToken.Identity!, // Never null for an accepted token.
            cancellationToken ?? TestContext.Current.CancellationToken);
    }

    /// <summary>Asserts that a proof is accepted.</summary>
    internal async Task ShouldAcceptAsync(
        DPoPProofStep step,
        string token,
        string proof,
        string what,
        Action<HttpRequest>? change = null)
    {
        DPoPProofResult result = await CheckAsync(step, token, proof, change);

        result.Should().Be(new DPoPProofResult(DPoPProofOutcome.Accepted, null), "this was sent: {0}", what);
    }

    /// <summary>Asserts that the step accepts a good token with a new good proof.</summary>
    internal Task ShouldAcceptGoodProofAsync(DPoPProofStep step)
    {
        string token = NewToken();

        return ShouldAcceptAsync(step, token, NewProof(token).SignedBy(Caller), "a good proof as the control");
    }

    private static string Hash(string text) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    private JsonObject TokenClaims()
    {
        long now = Clock.Now.ToUnixTimeSeconds();

        return new JsonObject
        {
            ["iss"] = Issuer,
            ["aud"] = Audience,
            ["sub"] = "user-1",
            ["iat"] = now,
            ["exp"] = now + 600,
        };
    }

    private string SignToken(JsonObject claims) =>
        new ProofDraft(new JsonObject { ["alg"] = "ES384", ["kid"] = "k1", ["typ"] = "at+jwt" }, claims).SignedBy(_issuerKey);
}
