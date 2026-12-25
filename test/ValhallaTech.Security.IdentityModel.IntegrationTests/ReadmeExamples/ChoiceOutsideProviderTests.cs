using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;
#region example: choice-outside-provider
using ValhallaTech.Security.IdentityModel;

#endregion

namespace ReadmeExamples;

/// <summary>The readme example <c>choice-outside-provider</c>.</summary>
[Trait("AC", "AC-60")]
public class ChoiceOutsideProviderTests
{
    /// <summary>The example accepts RS256 from the named provider, and not from its own issuer.</summary>
    [Fact(DisplayName = "AC-60 readme example choice-outside-provider: accepts RS256 from the named provider only")]
    public async Task Should_AcceptRS256FromTheProviderOnly_When_TheExampleNamesIt()
    {
        await using TokenScenario scenario = ExampleApp.NewScenario();
        TestIssuers issuers = scenario.Issuers;

        #region example: choice-outside-provider
        // Identify a user by iss together with sub, because two issuers can use the same sub.
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = "https://login.example.com",
            Audience = "https://orders.example.com",

            // The RSA keys of this provider count for its own tokens only, and only at 3072 bits or more.
            OutsideProviders = { new OutsideProvider("https://partner.example.net", "RS256") },
            #endregion
            BackchannelHttpHandler = issuers,
            #region example: choice-outside-provider
        });
        #endregion

        TokenCheckResult fromProvider = await CheckAsync(scenario, validator, "https://partner.example.net");
        TokenCheckResult fromIssuer = await CheckAsync(scenario, validator, "https://login.example.com");
        fromProvider.IsValid.Should().BeTrue("the error is {0}", fromProvider.Error);
        fromIssuer.IsValid.Should().BeFalse();
    }

    private static Task<TokenCheckResult> CheckAsync(TokenScenario scenario, TokenValidator validator, string issuer)
    {
        TestKey key = scenario.PublishKey(issuer, "rsa-1", "RS256");
        string token = scenario.TokenFor(issuer, key).WithClaim("aud", "https://orders.example.com").SignedBy(key);

        return validator.CheckAsync(token, TestContext.Current.CancellationToken);
    }
}
