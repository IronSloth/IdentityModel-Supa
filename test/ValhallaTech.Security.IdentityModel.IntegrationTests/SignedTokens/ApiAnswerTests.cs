using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Primitives;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>The whole answer to a request that is not signed in: status, headers and body.</summary>
public class ApiAnswerTests
{
    private const string Provider = "https://provider.test";
    private const string RefusedAnswer = "401 [WWW-Authenticate: Bearer error=\"invalid_token\"] ";
    private const string NoTokenAnswer = "401 [WWW-Authenticate: Bearer] ";

    /// <summary>The <c>Authorization</c> headers of each row, and the whole answer.</summary>
    private static readonly Dictionary<string, (Func<TokenScenario, StringValues> Headers, string Answer)> s_rows = new()
    {
        ["no header"] = (_ => StringValues.Empty, NoTokenAnswer),
        ["another scheme"] = (_ => "Basic abc", NoTokenAnswer),
        ["a scheme that starts with Bearer"] = (_ => "Bearers abc", NoTokenAnswer),
        ["the scheme without a token"] = (_ => "Bearer", RefusedAnswer),
        ["a malformed token"] = (_ => "Bearer abc", RefusedAnswer),
        ["two headers"] = (
            scenario => new StringValues([$"Bearer {MakeGood(scenario)}", $"Bearer {MakeGood(scenario)}"]),
            RefusedAnswer),
        ["another audience"] = (
            scenario => $"Bearer {scenario.GoodToken().WithClaim("aud", Provider).SignedBy(scenario.K1)}",
            RefusedAnswer),
        ["an unknown issuer"] = (
            scenario => $"Bearer {scenario.GoodToken().WithClaim("iss", "https://unknown.test").SignedBy(scenario.K1)}",
            RefusedAnswer),
        ["an issuer whose keys cannot be read"] = (
            scenario => $"Bearer {scenario.GoodToken().WithClaim("iss", Provider).SignedBy(scenario.K1)}",
            RefusedAnswer),
        ["the scheme in lowercase"] = (scenario => $"bearer {MakeGood(scenario)}", "200 [] "),
        ["two spaces before the token"] = (scenario => $"Bearer  {MakeGood(scenario)}", "200 [] "),
    };

    /// <summary>One case per kind of request.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("API answer", s_rows.Keys);

    /// <summary>Every refusal has the same answer, and only a request without a token has another.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_GiveTheWholeAnswer_When_ARequestIsSent(string row)
    {
        (Func<TokenScenario, StringValues> makeHeaders, string expected) = s_rows[row];
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        WebApplicationBuilder builder = WebApplication.CreateSlimBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<TimeProvider>(scenario.Clock);
        builder.Services.AddHouseTokenAuthentication(options =>
        {
            scenario.Configure(options);
            options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256"));
        });
        await using WebApplication app = builder.Build();
        app.MapGet("/", () => { }).RequireAuthorization();
        await app.StartAsync(cancellationToken);

        HttpContext context = await app.GetTestServer().SendAsync(
            request => request.Request.Headers.Authorization = makeHeaders(scenario),
            cancellationToken);
        using var reader = new StreamReader(context.Response.Body);
        string body = await reader.ReadToEndAsync(cancellationToken);

        string headers = string.Join(", ", context.Response.Headers.Select(header => $"{header.Key}: {header.Value}"));
        $"{context.Response.StatusCode} [{headers}] {body}".Should().Be(expected);
    }

    private static string MakeGood(TokenScenario scenario) => scenario.GoodToken().SignedBy(scenario.K1);
}
