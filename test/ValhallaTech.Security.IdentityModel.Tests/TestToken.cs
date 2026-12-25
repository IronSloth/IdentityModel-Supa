using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Makes and reads signed tokens, without the library.</summary>
internal static class TestToken
{
    /// <summary>The issuer of every test token.</summary>
    internal const string Issuer = "https://issuer.test";

    /// <summary>The audience of every test token.</summary>
    internal const string Audience = "https://api.test";

    /// <summary>
    /// Makes a token that is right in every way when the key and its ID are. It is for <c>user-1</c> and lasts 600 seconds
    /// from <see cref="TestClock.s_noon"/>. Without an ID, the header has no <c>kid</c>.
    /// </summary>
    internal static string Sign(ECDsa key, JsonNode? keyId)
    {
        (string algorithm, HashAlgorithmName hash) = key.KeySize switch
        {
            521 => ("ES512", HashAlgorithmName.SHA512),
            384 => ("ES384", HashAlgorithmName.SHA384),
            _ => ("ES256", HashAlgorithmName.SHA256),
        };
        var header = new JsonObject { ["alg"] = algorithm, ["typ"] = "at+jwt" };
        if (keyId is not null)
        {
            header["kid"] = keyId;
        }

        long now = TestClock.s_noon.ToUnixTimeSeconds();
        var claims = new JsonObject
        {
            ["iss"] = Issuer,
            ["aud"] = Audience,
            ["sub"] = "user-1",
            ["iat"] = now,
            ["exp"] = now + 600,
        };

        string content = $"{Encode(header.ToJsonString())}.{Encode(claims.ToJsonString())}";
        return $"{content}.{TestKeys.Encode(key.SignData(Encoding.ASCII.GetBytes(content), hash))}";
    }

    /// <summary>Encodes text as base64url.</summary>
    internal static string Encode(string text) => TestKeys.Encode(Encoding.UTF8.GetBytes(text));

    /// <summary>Reads a token's claims, and checks nothing.</summary>
    internal static JsonObject ReadClaims(string token) =>
        JsonNode.Parse(Base64Url.DecodeFromChars(token.Split('.')[1])) as JsonObject ?? [];

    /// <summary>Reads a claim that is a number of seconds, or gives null when the token has no such claim.</summary>
    internal static long? ReadSeconds(this JsonObject claims, string name) => claims[name]?.GetValue<long>();
}
