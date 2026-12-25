using System.Collections.Generic;
using System.Threading.Tasks;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.SignedTokens;

/// <summary>AC-7: a key ID only selects a trusted key.</summary>
[Trait("AC", "AC-7")]
public class KeyIdTests
{
    /// <summary>The <c>kid</c> of each row. Null means that the header has none.</summary>
    private static readonly Dictionary<string, string?> s_rows = new()
    {
        ["refuses a missing kid"] = null,
        ["refuses an empty kid"] = string.Empty,
        ["refuses kid k2 that is not published"] = "k2",
        ["refuses kid K1 in the wrong letter case"] = "K1",
        ["refuses kid ../../dev/null"] = "../../dev/null",
        ["refuses kid ' OR 1=1--"] = "' OR 1=1--",
        ["refuses a kid of 10000 characters"] = new string('k', 10_000),
    };

    /// <summary>One case per <c>kid</c> and route.</summary>
    public static IEnumerable<TheoryDataRow<string, Route>> Rows => TestRows.ForBothRoutes("AC-7 T-3", s_rows.Keys);

    /// <summary>A token that <c>k1</c> signed is refused when its header does not name <c>k1</c> exactly.</summary>
    [Theory]
    [MemberData(nameof(Rows))]
    public async Task Should_RefuseTheToken_When_TheKeyIdNamesNoTrustedKey(string row, Route route)
    {
        await using var scenario = new TokenScenario();
        TokenChecker checker = await scenario.StartAsync(route);

        await checker.ShouldRefuseAsync(
            scenario.GoodToken().WithHeader("kid", s_rows[row]).SignedBy(scenario.K1),
            row);
    }
}
