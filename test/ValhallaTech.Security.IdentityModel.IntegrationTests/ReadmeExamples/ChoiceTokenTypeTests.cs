using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: choice-token-type
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>choice-token-type</c>.</summary>
[Trait("AC", "AC-60")]
public class ChoiceTokenTypeTests
{
    /// <summary>The example accepts the named type, and no other one.</summary>
    [Fact(DisplayName = "AC-60 readme example choice-token-type: accepts the named type only")]
    public async Task Should_AcceptTheNamedTypeOnly_When_TheExampleNamesIt()
    {
        await using TokenScenario scenario = ExampleApp.NewScenario();
        TestIssuers issuers = scenario.Issuers;

        #region example: choice-token-type
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",

            // The exact typ of this issuer's access tokens, letter case included. It replaces at+jwt.
            TokenType = "access+jwt",
            #endregion
            BackchannelHttpHandler = issuers,
            #region example: choice-token-type
        });
        #endregion

        TestKey key = scenario.PublishKey("https://login.example.com", "key-1", "ES384");
        TokenCheckResult named = await CheckAsync(scenario, validator, key, "access+jwt");
        TokenCheckResult other = await CheckAsync(scenario, validator, key, "at+jwt");
        named.IsValid.Should().BeTrue("the error is {0}", named.Error);
        other.IsValid.Should().BeFalse();
    }

    private static Task<TokenCheckResult> CheckAsync(
        TokenScenario scenario,
        TokenValidator validator,
        TestKey key,
        string type)
    {
        string token = scenario.TokenFor("https://login.example.com", key)
            .WithHeader("typ", type)
            .WithClaim("aud", "https://orders.example.com")
            .SignedBy(key);

        return validator.CheckAsync(token, TestContext.Current.CancellationToken);
    }
}
