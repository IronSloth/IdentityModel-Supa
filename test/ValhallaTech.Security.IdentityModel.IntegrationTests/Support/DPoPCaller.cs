using System;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// A caller of the DPoP test API, with a key of its own. It makes tokens that name its key, and proofs, without the library.
/// </summary>
/// <param name="scenario">The issuer and the clock. It also disposes the caller's key.</param>
/// <param name="algorithm">The algorithm of the caller's key.</param>
internal sealed class DPoPCaller(TokenScenario scenario, string algorithm = "ES384")
{
    /// <summary>The address in a good proof.</summary>
    public const string Address = $"{TokenScenario.Audience}/me";

    /// <summary>The caller's key.</summary>
    public TestKey Key { get; } = scenario.CreateKey("caller", algorithm);

    /// <summary>The base64url SHA-256 of a text, as in <c>ath</c>.</summary>
    public static string Hash(string text) => Base64Url.EncodeToString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));

    /// <summary>The RFC 7638 thumbprint of a public JWK. RFC 9964 adds <c>alg</c> for ML-DSA keys.</summary>
    public static string ThumbprintOf(JsonObject jwk) => Hash((string?)jwk["kty"] == "AKP"
        ? $$"""{"alg":"{{jwk["alg"]}}","kty":"AKP","pub":"{{jwk["pub"]}}"}"""
        : $$"""{"crv":"{{jwk["crv"]}}","kty":"EC","x":"{{jwk["x"]}}","y":"{{jwk["y"]}}"}""");

    /// <summary>Writes the caller's public key as a new JWK, with nothing but the key in it.</summary>
    public JsonObject PublicJwk()
    {
        JsonObject jwk = Key.PublicJwk();
        jwk.Remove("kid");
        jwk.Remove("use");
        if (algorithm.StartsWith("ES", StringComparison.Ordinal))
        {
            jwk.Remove("alg");
        }

        return jwk;
    }

    /// <summary>The bound token: the good token that also names the caller's key.</summary>
    public string BoundToken() => Bind(scenario.GoodToken()).SignedBy(scenario.K1);

    /// <summary>Makes a token name the caller's key.</summary>
    public TestToken Bind(TestToken token) =>
        token.WithClaim("cnf", new JsonObject { ["jkt"] = ThumbprintOf(PublicJwk()) });

    /// <summary>The good proof for <c>GET https://api.test/me</c>, not signed yet, with a new <c>jti</c>.</summary>
    /// <param name="token">The token that the proof goes with.</param>
    public TestToken GoodProof(string token) => new TestToken()
        .WithHeader("typ", "dpop+jwt")
        .WithHeader("alg", algorithm)
        .WithHeader("jwk", PublicJwk())
        .WithClaim("jti", Guid.NewGuid().ToString())
        .WithClaim("htm", "GET")
        .WithClaim("htu", Address)
        .WithClaim("iat", scenario.Clock.GetUtcNow().ToUnixTimeSeconds())
        .WithClaim("ath", Hash(token));

    /// <summary>A good request with a new bound token and a new proof.</summary>
    public DPoPRequest GoodRequest() => RequestWith(BoundToken());

    /// <summary>A request with a token, and with a good proof or a changed one.</summary>
    /// <param name="token">The token.</param>
    /// <param name="change">Changes the proof before the caller signs it, or null.</param>
    public DPoPRequest RequestWith(string token, Action<TestToken>? change = null)
    {
        TestToken proof = GoodProof(token);
        change?.Invoke(proof);

        return new DPoPRequest($"DPoP {token}", proof.SignedBy(Key));
    }
}
