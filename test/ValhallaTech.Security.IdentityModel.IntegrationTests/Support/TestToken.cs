using System;
using System.Buffers.Text;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>
/// Makes signed tokens without the library, so a test can write any header, claim or signature. It also takes tokens apart.
/// </summary>
internal sealed class TestToken
{
    /// <summary>The token's header.</summary>
    public JsonObject Header { get; } = [];

    /// <summary>The token's claims.</summary>
    public JsonObject Claims { get; } = [];

    /// <summary>Signs any two texts as the header and the claims, also when they are not JSON.</summary>
    public static string Write(string header, string claims, Func<byte[], byte[]> sign)
    {
        string content = $"{Encode(Encoding.UTF8.GetBytes(header))}.{Encode(Encoding.UTF8.GetBytes(claims))}";

        return $"{content}.{Encode(sign(Encoding.ASCII.GetBytes(content)))}";
    }

    /// <summary>Reads the header of a token in its compact form.</summary>
    public static JsonElement ReadHeader(string token) => JsonElement.Parse(ReadPart(token, 0));

    /// <summary>Decodes one part of a token in its compact form.</summary>
    public static byte[] ReadPart(string token, int index) => Base64Url.DecodeFromChars(token.Split('.')[index]);

    /// <summary>Reads a text member of a JSON object, or null when it is missing or not text.</summary>
    public static string? ReadText(JsonElement json, string name) =>
        json.TryGetProperty(name, out JsonElement value) && value.ValueKind is JsonValueKind.String
            ? value.GetString()
            : null;

    /// <summary>Sets a header field, or removes it when the value is null.</summary>
    public TestToken WithHeader(string name, JsonNode? value)
    {
        Set(Header, name, value);

        return this;
    }

    /// <summary>Sets a claim, or removes it when the value is null.</summary>
    public TestToken WithClaim(string name, JsonNode? value)
    {
        Set(Claims, name, value);

        return this;
    }

    /// <summary>Signs the token with a key, also when its header names another key or algorithm.</summary>
    public string SignedBy(TestKey key) => SignedBy(data => key.Sign(data, (string?)Header["alg"] ?? key.Algorithm));

    /// <summary>Signs the token with a function.</summary>
    public string SignedBy(Func<byte[], byte[]> sign) => Write(Header.ToJsonString(), Claims.ToJsonString(), sign);

    /// <summary>Leaves the signature empty.</summary>
    public string Unsigned() => SignedBy(_ => []);

    private static string Encode(byte[] data) => Base64Url.EncodeToString(data);

    private static void Set(JsonObject target, string name, JsonNode? value)
    {
        if (value is null)
        {
            target.Remove(name);
        }
        else
        {
            target[name] = value;
        }
    }
}
