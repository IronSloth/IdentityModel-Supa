using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>
/// Unit tests of <see cref="DPoPProofStep"/> for the members of a proof's <c>jwk</c>. A proof holds only the public part of
/// its key.
/// </summary>
public sealed class PublicProofKeyTests : IDisposable
{
    /// <summary>What each row does to a good <c>jwk</c>. The text is the private part of the caller's key.</summary>
    private static readonly Dictionary<string, Func<JsonObject, string, JsonNode>> s_notPublic = new()
    {
        ["has d and an empty D"] = (jwk, d) => With(With(jwk, "d", d), "D", ""),
        ["has an empty d and D"] = (jwk, d) => With(With(jwk, "d", ""), "D", d),
        ["has D and an empty d"] = (jwk, d) => With(With(jwk, "D", d), "d", ""),
        ["has D"] = (jwk, d) => With(jwk, "D", d),
        ["has an empty D"] = (jwk, _) => With(jwk, "D", ""),
        ["has K"] = (jwk, d) => With(jwk, "K", d),
        ["has PRIV"] = (jwk, d) => With(jwk, "PRIV", d),
        ["has d as null"] = (jwk, _) => With(jwk, "d", null),
        ["has an empty d"] = (jwk, _) => With(jwk, "d", ""),
        ["has an empty p"] = (jwk, _) => With(jwk, "p", ""),
        ["has an empty q"] = (jwk, _) => With(jwk, "q", ""),
        ["has an empty dp"] = (jwk, _) => With(jwk, "dp", ""),
        ["has an empty dq"] = (jwk, _) => With(jwk, "dq", ""),
        ["has an empty qi"] = (jwk, _) => With(jwk, "qi", ""),
        ["has an empty oth"] = (jwk, _) => With(jwk, "oth", new JsonArray()),
        ["has k"] = (jwk, d) => With(jwk, "k", d),
        ["has priv"] = (jwk, d) => With(jwk, "priv", d),
        ["is a text with d and an empty D"] = (jwk, d) => With(With(jwk, "d", d), "D", "").ToJsonString(),
    };

    /// <summary>Members that a public key can have beside its own.</summary>
    private static readonly Dictionary<string, string> s_public = new()
    {
        ["note"] = "any text",
        ["kid"] = "key-1",
        ["use"] = "sig",
        ["alg"] = "ES384",
    };

    private readonly ProofScenario _scenario = new();

    /// <summary>One case per <c>jwk</c> that is not only a public key.</summary>
    public static IEnumerable<TheoryDataRow<string>> NotPublicRows => s_notPublic.Keys.Select(row => new TheoryDataRow<string>(row)
    {
        TestDisplayName = $"DPoPProofStep: refuses a proof whose jwk {row}",
        Label = string.Empty,
    });

    /// <summary>One case per extra member of a public key.</summary>
    public static IEnumerable<TheoryDataRow<string>> PublicRows => s_public.Keys.Select(row => new TheoryDataRow<string>(row)
    {
        TestDisplayName = $"DPoPProofStep: accepts a proof whose public jwk also has {row}",
        Label = string.Empty,
    });

    /// <inheritdoc/>
    public void Dispose() => _scenario.Dispose();

    /// <summary>The name of the member decides, whatever its value and its letter case.</summary>
    [Theory]
    [MemberData(nameof(NotPublicRows))]
    public async Task Should_RefuseTheProof_When_ItsKeyIsNotOnlyPublic(string row)
    {
        DPoPProofStep step = _scenario.NewStep();
        await _scenario.ShouldAcceptGoodProofAsync(step);
        ECParameters key = _scenario.Caller.ExportParameters(includePrivateParameters: true);
        JsonNode jwk = s_notPublic[row](ProofScenario.JwkOf(_scenario.Caller), Base64Url.EncodeToString(key.D));
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).WithHeader("jwk", jwk).SignedBy(_scenario.Caller);

        DPoPProofResult result = await _scenario.CheckAsync(step, token, proof);

        ProofScenario.ShouldRefuse(result, DPoPProofOutcome.ProofRefused, token, proof);
    }

    /// <summary>RFC 7517 allows other members in a key, and a reader ignores the ones that it does not know.</summary>
    [Theory]
    [MemberData(nameof(PublicRows))]
    public async Task Should_AcceptTheProof_When_ItsPublicKeyHasAnotherMember(string name)
    {
        JsonObject jwk = With(ProofScenario.JwkOf(_scenario.Caller), name, s_public[name]);
        string token = _scenario.NewToken();
        string proof = _scenario.NewProof(token).WithHeader("jwk", jwk).SignedBy(_scenario.Caller);

        await _scenario.ShouldAcceptAsync(_scenario.NewStep(), token, proof, $"a public key with {name}");
    }

    private static JsonObject With(JsonObject jwk, string name, JsonNode? value)
    {
        jwk[name] = value;

        return jwk;
    }
}
