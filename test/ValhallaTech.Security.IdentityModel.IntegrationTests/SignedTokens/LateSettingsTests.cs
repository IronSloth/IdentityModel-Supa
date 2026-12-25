using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>
/// AC-16: no setting turns a core check off. The app changes ASP.NET Core's <see cref="JwtBearerOptions"/> after the one
/// step. Each test writes to its output whether anything read the change.
/// </summary>
[Trait("AC", "AC-16")]
[SuppressMessage("Security", "CA5404", Justification = "The tests show that turning a check off here has no effect.")]
[SuppressMessage("Security", "CA5405", Justification = "The tests show that replacing a check here has no effect.")]
public class LateSettingsTests(ITestOutputHelper output)
{
    /// <summary>Makes each bad token.</summary>
    private static readonly Dictionary<string, Func<TokenScenario, string>> s_badTokens = new()
    {
        ["alg none"] = scenario => scenario.GoodToken().WithHeader("alg", "none").Unsigned(),
        ["ES256"] = scenario =>
        {
            TestKey key = scenario.PublishKey(TokenScenario.Issuer, "p-256", "ES256");

            return scenario.TokenFor(TokenScenario.Issuer, key).SignedBy(key);
        },
        ["unknown issuer"] = scenario =>
            scenario.GoodToken().WithClaim("iss", "https://unknown.test").SignedBy(scenario.K1),
        ["other audience"] = scenario =>
            scenario.GoodToken().WithClaim("aud", "https://other.test").SignedBy(scenario.K1),
        ["expired 1 hour ago"] = scenario => MakeExpired(scenario, TimeSpan.FromHours(1)),
        ["expired 2 minutes ago"] = scenario => MakeExpired(scenario, TimeSpan.FromMinutes(2)),
        ["no exp"] = scenario => scenario.GoodToken().WithClaim("exp", null).SignedBy(scenario.K1),
        ["typ JWT"] = scenario => scenario.GoodToken().WithHeader("typ", "JWT").SignedBy(scenario.K1),
        ["kid k2"] = scenario => scenario.GoodToken().WithHeader("kid", "k2").SignedBy(scenario.K1),
        ["untrusted key"] = scenario => scenario.GoodToken().SignedBy(scenario.CreateKey("k1", "ES384")),
    };

    /// <summary>What each row changes, and the names of the bad tokens that it then sends.</summary>
    private static readonly Dictionary<string, (Action<TokenValidationParameters> Change, string[] Tokens)> s_rows = new()
    {
        ["RequireSignedTokens is false"] = (settings => settings.RequireSignedTokens = false, ["alg none"]),
        ["ValidAlgorithms adds ES256"] = (settings => settings.ValidAlgorithms = ["ES384", "ES256"], ["ES256"]),
        ["ValidAlgorithms is null"] = (settings => settings.ValidAlgorithms = null, ["ES256"]),
        ["ValidateIssuer is false"] = (settings => settings.ValidateIssuer = false, ["unknown issuer"]),
        ["ValidateAudience is false"] = (settings => settings.ValidateAudience = false, ["other audience"]),
        ["ValidateLifetime is false"] = (settings => settings.ValidateLifetime = false, ["expired 1 hour ago"]),
        ["RequireExpirationTime is false"] = (settings => settings.RequireExpirationTime = false, ["no exp"]),
        ["ClockSkew is 10 minutes"] =
            (settings => settings.ClockSkew = TimeSpan.FromMinutes(10), ["expired 2 minutes ago"]),
        ["ValidTypes is null"] = (settings => settings.ValidTypes = null, ["typ JWT"]),
        ["TryAllIssuerSigningKeys is true"] = (settings => settings.TryAllIssuerSigningKeys = true, ["kid k2"]),
        ["an own signature check says yes"] =
            (settings => settings.SignatureValidator = (token, _) => new JsonWebToken(token), ["alg none", "untrusted key"]),
        ["an own algorithm check says yes"] = (settings => settings.AlgorithmValidator = (_, _, _, _) => true, ["ES256"]),
        ["an own issuer check says yes"] =
            (settings => settings.IssuerValidator = (issuer, _, _) => issuer, ["unknown issuer"]),
        ["an own audience check says yes"] =
            (settings => settings.AudienceValidator = (_, _, _) => true, ["other audience"]),
        ["an own lifetime check says yes"] =
            (settings => settings.LifetimeValidator = (_, _, _, _) => true, ["expired 1 hour ago"]),
        ["an own type check says yes"] = (settings => settings.TypeValidator = (type, _, _) => type, ["typ JWT"]),
        ["an own key check says yes"] =
            (settings => settings.IssuerSigningKeyValidator = (_, _, _) => true, ["kid k2", "untrusted key"]),
    };

    /// <summary>One case per attempt.</summary>
    public static IEnumerable<TheoryDataRow<string>> Rows => TestRows.Once("AC-16", s_rows.Keys);

    /// <summary>The bad token that each change would let in is still refused.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_StillRefuseTheToken_When_TheAppLoosensJwtBearerOptions(string row)
    {
        (Action<TokenValidationParameters> change, string[] tokenNames) = s_rows[row];
        CancellationToken cancellationToken = TestContext.Current.CancellationToken;
        await using var scenario = new TokenScenario();
        string[] tokens = Array.ConvertAll(tokenNames, name => s_badTokens[name](scenario));
        bool isReached = false;
        await using TestApi api = await TestApi.StartAsync(
            scenario.Configure,
            scenario.Clock,
            services => services.PostConfigureAll<JwtBearerOptions>(options =>
            {
                isReached = true;
                change(options.TokenValidationParameters);
            }),
            cancellationToken);

        ApiAnswer control = await api.GetMeAsync($"Bearer {scenario.GoodToken().SignedBy(scenario.K1)}", cancellationToken);
        control.Should().Be(ApiAnswer.Accepted, "the good token is the control");
        for (int i = 0; i < tokens.Length; i++)
        {
            ApiAnswer answer = await api.GetMeAsync($"Bearer {tokens[i]}", cancellationToken);
            answer.Should().Be(ApiAnswer.Refused, "this was sent: {0}", tokenNames[i]);
        }

        output.WriteLine($"{row}: {(isReached ? "read by the app, and the token was refused" : "unreachable")}");
    }

    private static string MakeExpired(TokenScenario scenario, TimeSpan age)
    {
        long expires = (scenario.Clock.GetUtcNow() - age).ToUnixTimeSeconds();

        return scenario.GoodToken().WithClaim("iat", expires - 600).WithClaim("exp", expires).SignedBy(scenario.K1);
    }
}
