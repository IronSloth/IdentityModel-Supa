using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Mime;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>
/// Tests a metadata document and a key set in which a JSON object has a name twice. The whole read fails then. Each test
/// first accepts the token of the good key <c>k1</c> when every name is there once.
/// </summary>
public class RepeatedMemberNameTests
{
    private const string KeySetAddress = $"{TestToken.Issuer}/keys";
    private const string Metadata = $$"""{"issuer":"{{TestToken.Issuer}}","jwks_uri":"{{KeySetAddress}}"}""";

    /// <summary>What to add after the members of the metadata document.</summary>
    private static readonly Dictionary<string, string> s_metadata = new()
    {
        ["the issuer twice"] = $"\"issuer\":\"{TestToken.Issuer}\"",
        ["the address of the key set twice"] = $"\"jwks_uri\":\"{KeySetAddress}\"",
        ["another member twice"] = "\"note\":1,\"note\":1",
        ["a name twice in an object"] = """ "note":{"a":1,"a":1} """,
    };

    /// <summary>What to add after the members of the key set. A 0 stands for the good key.</summary>
    private static readonly Dictionary<string, string> s_keySets = new()
    {
        ["the keys twice"] = "\"keys\":[0]",
        ["another member twice"] = "\"note\":1,\"note\":1",
        ["a name twice in an object"] = """ "note":{"a":1,"a":1} """,
    };

    /// <summary>What to add after the members of one key.</summary>
    private static readonly Dictionary<string, string> s_keys = new()
    {
        ["the key ID twice"] = "\"kid\":\"0\"",
        ["the kind twice"] = "\"kty\":\"EC\"",
        ["another member twice"] = "\"note\":1,\"note\":1",
        ["a name twice in an object"] = """ "note":{"a":1,"a":1} """,
    };

    /// <summary>One row for each change of the metadata document.</summary>
    public static IEnumerable<TheoryDataRow<string>> MetadataRows => TestRows.Named(s_metadata.Keys);

    /// <summary>One row for each change of the key set.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeySetRows => TestRows.Named(s_keySets.Keys);

    /// <summary>One row for each change of a key.</summary>
    public static IEnumerable<TheoryDataRow<string>> KeyRows => TestRows.Named(s_keys.Keys);

    /// <summary>The metadata document is not read when a name repeats in it.</summary>
    [Theory(DisplayName = "PublishedKeySet: reads no keys through a metadata document with")]
    [MemberData(nameof(MetadataRows))]
    public async Task Should_FailTheRead_When_MetadataRepeatsAName(string name)
    {
        using ECDsa good = TestKeys.NewP384();

        await ShouldFailTheReadAsync(good, Add(Metadata, s_metadata[name]), KeySet(Jwk(good, "k1")));
    }

    /// <summary>The key set is not read when a name repeats in it.</summary>
    [Theory(DisplayName = "PublishedKeySet: reads no keys from a key set with")]
    [MemberData(nameof(KeySetRows))]
    public async Task Should_FailTheRead_When_KeySetRepeatsAName(string name)
    {
        using ECDsa good = TestKeys.NewP384();
        string key = Jwk(good, "k1");
        string members = s_keySets[name].Replace("0", key, StringComparison.Ordinal);

        await ShouldFailTheReadAsync(good, Metadata, Add(KeySet(key), members));
    }

    /// <summary>One key in which a name repeats makes the whole read fail, also for the good key beside it.</summary>
    [Theory(DisplayName = "PublishedKeySet: reads no keys when one key has")]
    [MemberData(nameof(KeyRows))]
    public async Task Should_FailTheRead_When_OneKeyRepeatsAName(string name)
    {
        using ECDsa good = TestKeys.NewP384();
        using ECDsa other = TestKeys.NewP384();
        string repeated = Add(Jwk(other, "k2"), s_keys[name].Replace("0", "k2", StringComparison.Ordinal));

        await ShouldFailTheReadAsync(good, Metadata, KeySet(Jwk(good, "k1"), repeated));
    }

    private static async Task ShouldFailTheReadAsync(ECDsa good, string metadata, string keySet)
    {
        string token = TestToken.Sign(good, "k1");
        TokenCheckResult control = await CheckAsync(token, Metadata, KeySet(Jwk(good, "k1")));
        control.IsValid.Should().BeTrue("the same documents with every name once give the good key");

        TokenCheckResult result = await CheckAsync(token, metadata, keySet);

        result.IsValid.Should().BeFalse();
        result.IssuerUnavailable.Should().BeTrue("the whole read failed");
        result.Identity.Should().BeNull();
        result.Error.Should().NotBeNullOrWhiteSpace();
    }

    private static async Task<TokenCheckResult> CheckAsync(string token, string metadata, string keySet)
    {
        using var issuer = new TextIssuer(metadata, keySet);
        var validator = new TokenValidator(
            new TokenValidatorOptions
            {
                Issuer = TestToken.Issuer,
                Audience = TestToken.Audience,
                BackchannelHttpHandler = issuer,
            },
            new TestClock(TestClock.s_noon));

        return await validator.CheckAsync(token, TestContext.Current.CancellationToken);
    }

    private static string Jwk(ECDsa key, string keyId) => TestKeys.Public(key, keyId, "ES384").ToJsonString();

    private static string KeySet(params string[] keys) => $$"""{"keys":[{{string.Join(',', keys)}}]}""";

    /// <summary>Adds members at the end of a JSON object.</summary>
    private static string Add(string json, string members) => $"{json[..^1]},{members}}}";

    /// <summary>Answers for the test issuer with two texts, exactly as they are.</summary>
    private sealed class TextIssuer(string metadata, string keySet) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            string body = request.RequestUri?.AbsoluteUri == KeySetAddress ? keySet : metadata;

            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body, Encoding.UTF8, MediaTypeNames.Application.Json),
                RequestMessage = request,
            });
        }
    }
}
