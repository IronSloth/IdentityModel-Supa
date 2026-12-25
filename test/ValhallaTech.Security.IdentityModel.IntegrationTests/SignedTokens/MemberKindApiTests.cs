using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using ValhallaTech.Security.IdentityModel.AspNetCore;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>
/// The API's answer when a header field or a claim that should be text is another kind of JSON value. It is never a server
/// error, also on an endpoint that needs no sign-in.
/// </summary>
public class MemberKindApiTests
{
    private static readonly string[] s_required = ["alg", "kid", "typ", "iss", "aud"];

    private static readonly string[] s_optional = ["cty", "sub"];

    private static readonly string[] s_headerFields = ["alg", "kid", "typ", "cty"];

    /// <summary>The JSON text of each kind of value.</summary>
    private static readonly Dictionary<string, string> s_kinds = new()
    {
        ["null"] = "null",
        ["a number"] = "7",
        ["an object"] = """{"a":"b"}""",
        ["a list"] = "[null,7]",
    };

    /// <summary>One case per member and kind of value.</summary>
    public static IEnumerable<TheoryDataRow<string, string>> Rows =>
        from member in s_required.Concat(s_optional)
        from kind in s_kinds.Keys
        select new TheoryDataRow<string, string>(member, kind)
        {
            TestDisplayName = $"API answer: {member} is {kind}",
            Label = string.Empty,
        };

    /// <summary>A required member that is no text gives 401, and an endpoint that is open to all still answers.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_NeverGiveAServerError_When_AMemberIsNoText(string member, string kind)
    {
        await using var scenario = new TokenScenario();
        await using WebApplication app = await AppHost.StartAsync(
            services =>
            {
                services.AddSingleton<TimeProvider>(scenario.Clock);
                services.AddHouseTokenAuthentication(scenario.Configure);
            },
            app =>
            {
                app.MapGet("/me", () => "signed in").RequireAuthorization();
                app.MapGet("/open", () => "open");
            });
        (int Status, string Body) control = await app.GetAsync("/me", scenario.GoodToken().SignedBy(scenario.K1));
        control.Should().Be((StatusCodes.Status200OK, "signed in"));
        TestToken changed = scenario.GoodToken();
        (s_headerFields.Contains(member) ? changed.Header : changed.Claims)[member] = JsonNode.Parse(s_kinds[kind]);
        string token = changed.SignedBy(data => scenario.K1.Sign(data, scenario.K1.Algorithm));

        (int Status, string Body) signedIn = await app.GetAsync("/me", token);
        (int Status, string Body) open = await app.GetAsync("/open", token);

        open.Should().Be((StatusCodes.Status200OK, "open"));
        if (s_required.Contains(member))
        {
            signedIn.Should().Be((StatusCodes.Status401Unauthorized, string.Empty));
        }
        else
        {
            signedIn.Status.Should().BeOneOf(StatusCodes.Status200OK, StatusCodes.Status401Unauthorized);
        }
    }
}
