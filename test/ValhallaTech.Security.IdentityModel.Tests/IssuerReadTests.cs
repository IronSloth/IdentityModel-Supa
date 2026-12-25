using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json.Nodes;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests the one read of an issuer's keys, and that a check gives a result whatever the issuer sends.</summary>
public class IssuerReadTests
{
    private const string Metadata = $"{TestToken.Issuer}/.well-known/openid-configuration";
    private const string KeySet = $"{TestToken.Issuer}/keys";

    private static readonly Dictionary<string, Func<HttpRequestMessage, HttpResponseMessage>> s_wrongMetadata = new()
    {
        ["names another issuer"] = _ => Json(MetadataFor("https://other.test", KeySet)),
        ["names the issuer with a slash more"] = _ => Json(MetadataFor($"{TestToken.Issuer}/", KeySet)),
        ["gives an http address for the keys"] = _ => Json(MetadataFor(TestToken.Issuer, "http://issuer.test/keys")),
        ["gives no address for the keys"] = _ => Json("""{"issuer":"https://issuer.test"}"""),
        ["is no JSON"] = _ => Json("not json"),
        ["is larger than 1 MB"] = _ => Json(MetadataFor(TestToken.Issuer, KeySet) + new string(' ', 1024 * 1024)),
        ["comes with status 503"] = _ => new HttpResponseMessage(HttpStatusCode.ServiceUnavailable),
        ["comes from another address after a redirect"] = request =>
        {
            request.RequestUri = new Uri("https://issuer.test/moved");
            return Json(MetadataFor(TestToken.Issuer, KeySet));
        },
        ["cannot be read"] = _ => throw new InvalidOperationException("The handler fails."),
    };

    /// <summary>One row for each wrong metadata document.</summary>
    public static IEnumerable<TheoryDataRow<string>> WrongMetadata => TestRows.Named(s_wrongMetadata.Keys);

    /// <summary>A failed read refuses the token, says that the issuer was unavailable, and is never an exception.</summary>
    [Theory(DisplayName = "Issuer keys: refuses the token when the metadata document")]
    [MemberData(nameof(WrongMetadata))]
    public async Task Should_SayIssuerIsUnavailable_When_ReadFails(string name)
    {
        using ECDsa key = TestKeys.NewP384();
        using var issuer = new Handler((request, _) => Task.FromResult(
            request.RequestUri?.AbsoluteUri == Metadata ? s_wrongMetadata[name](request) : AnswerWith(request, key)));

        TokenCheckResult result = await NewValidator(issuer).CheckAsync(
            TestToken.Sign(key, "k1"),
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.IssuerUnavailable.Should().BeTrue();
        result.Error.Should().NotBeNullOrWhiteSpace();
    }

    /// <summary>Tokens that come at the same time wait for the same read. A caller that gives up does not end it.</summary>
    [Fact(DisplayName = "Issuer keys: reads them once for tokens that come at the same time")]
    public async Task Should_ReadOnce_When_TokensComeTogether()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using ECDsa key = TestKeys.NewP384();
        var gate = new TaskCompletionSource();
        int requests = 0;
        using var issuer = new Handler(async (request, _) =>
        {
            Interlocked.Increment(ref requests);
            await gate.Task;
            return AnswerWith(request, key);
        });
        TokenValidator validator = NewValidator(issuer);
        string token = TestToken.Sign(key, "k1");
        using var givesUp = new CancellationTokenSource();

        Task<TokenCheckResult> canceled = validator.CheckAsync(token, givesUp.Token);
        Task<TokenCheckResult> first = validator.CheckAsync(token, ct);
        Task<TokenCheckResult> second = validator.CheckAsync(token, ct);
        await givesUp.CancelAsync();
        Func<Task> act = () => canceled;
        await act.Should().ThrowAsync<OperationCanceledException>();
        gate.SetResult();

        (await first).IsValid.Should().BeTrue();
        (await second).IsValid.Should().BeTrue();
        requests.Should().Be(2, "one read has two requests");
    }

    /// <summary>The key set is not asked for when nothing in the token can be right.</summary>
    [Fact(DisplayName = "Issuer keys: asks nobody for a token of an unknown issuer")]
    public async Task Should_AskNobody_When_IssuerIsUnknown()
    {
        using ECDsa key = TestKeys.NewP384();
        int requests = 0;
        using var issuer = new Handler((request, _) =>
        {
            Interlocked.Increment(ref requests);
            return Task.FromResult(AnswerWith(request, key));
        });
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://other.test",
            Audience = TestToken.Audience,
            BackchannelHttpHandler = issuer,
        });

        TokenCheckResult result = await validator.CheckAsync(
            TestToken.Sign(key, "k1"),
            TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.IssuerUnavailable.Should().BeFalse();
        requests.Should().Be(0);
    }

    /// <summary>Claims that Microsoft.IdentityModel cannot turn into an identity are a refusal too.</summary>
    [Fact(DisplayName = "Claims: refuses a token whose actor claim is no token")]
    public async Task Should_RefuseToken_When_ActorClaimCannotBeRead()
    {
        using ECDsa key = TestKeys.NewP384();
        using var signingKey = SigningKey.FromECDsa(key, keyId: "k1");
        using var issuer = new Handler((request, _) => Task.FromResult(AnswerWith(request, key)));
        var clock = new TestClock(TestClock.s_noon);
        var creator = new TokenCreator(
            new TokenCreatorOptions { Issuer = TestToken.Issuer, SigningKey = signingKey },
            clock);
        var description = new TokenDescription { Audience = TestToken.Audience, Subject = "user-1" };
        description.Claims[System.Security.Claims.ClaimTypes.Actor] = "abcd.abcd.abcd";
        string token = await creator.CreateSignedAsync(description, TestContext.Current.CancellationToken);

        TokenCheckResult result = await NewValidator(issuer).CheckAsync(token, TestContext.Current.CancellationToken);

        result.IsValid.Should().BeFalse();
        result.Identity.Should().BeNull();
        result.Error.Should().Be("The token's claims cannot be read.");
    }

    private static TokenValidator NewValidator(HttpMessageHandler handler) => new(
        new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            BackchannelHttpHandler = handler,
        },
        new TestClock(TestClock.s_noon));

    private static HttpResponseMessage AnswerWith(HttpRequestMessage request, ECDsa key) =>
        request.RequestUri?.AbsoluteUri switch
        {
            Metadata => Json(MetadataFor(TestToken.Issuer, KeySet)),
            KeySet => Json(new JsonObject { ["keys"] = new JsonArray(TestKeys.Public(key, "k1", "ES384")) }.ToJsonString()),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        };

    private static string MetadataFor(string issuer, string keySet) =>
        new JsonObject { ["issuer"] = issuer, ["jwks_uri"] = keySet }.ToJsonString();

    private static HttpResponseMessage Json(string body) => new(HttpStatusCode.OK) { Content = new StringContent(body) };

    /// <summary>Answers each request with a function.</summary>
    private sealed class Handler(Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> answer)
        : HttpMessageHandler
    {
        /// <inheritdoc/>
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            HttpResponseMessage response = await answer(request, cancellationToken);
            response.RequestMessage = request;
            return response;
        }
    }
}
