using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>A proof or a token that is not signed yet. A test can change any field and any claim.</summary>
/// <param name="Header">The header.</param>
/// <param name="Claims">The claims.</param>
internal sealed record ProofDraft(JsonObject Header, JsonObject Claims)
{
    /// <summary>Signs any two texts as the header and the claims, also when they are not JSON.</summary>
    internal static string Sign(string header, string claims, ECDsa key)
    {
        string content = $"{Encode(header)}.{Encode(claims)}";
        HashAlgorithmName hash = key.KeySize == 521 ? HashAlgorithmName.SHA512 : HashAlgorithmName.SHA384;

        return $"{content}.{Base64Url.EncodeToString(key.SignData(Encoding.ASCII.GetBytes(content), hash))}";
    }

    /// <summary>Sets a header field. Null writes a JSON null.</summary>
    internal ProofDraft WithHeader(string name, JsonNode? value)
    {
        Header[name] = value;

        return this;
    }

    /// <summary>Sets a claim. Null writes a JSON null.</summary>
    internal ProofDraft WithClaim(string name, JsonNode? value)
    {
        Claims[name] = value;

        return this;
    }

    /// <summary>Signs with a key, also when the header names another one.</summary>
    internal string SignedBy(ECDsa key) => Sign(Header.ToJsonString(), Claims.ToJsonString(), key);

    private static string Encode(string text) => Base64Url.EncodeToString(Encoding.UTF8.GetBytes(text));
}
