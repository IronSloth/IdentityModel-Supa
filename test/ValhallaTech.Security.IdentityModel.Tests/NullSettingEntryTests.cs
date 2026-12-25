using System;
using System.Collections.Generic;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests that a null entry in a collection of the settings is an error that names the collection.</summary>
// A null-forgiving "!" in this class adds null on purpose, as an app without nullable checks can.
public class NullSettingEntryTests
{
    private const string Provider = "https://provider.test";

    /// <summary>Adds the null entry, by the name that the message must hold.</summary>
    private static readonly Dictionary<string, Action<TokenValidatorOptions>> s_nullEntries = new()
    {
        [nameof(TokenValidatorOptions.OutsideProviders)] = options => options.OutsideProviders.Add(null!),
        [nameof(TokenValidatorOptions.IssuerKeys)] = options => options.IssuerKeys.Add(null!),
        [nameof(OutsideProvider.Keys)] = options =>
            options.OutsideProviders.Add(new OutsideProvider(Provider, "RS256") { Keys = { null! } }),
    };

    /// <summary>One row for each collection.</summary>
    public static IEnumerable<TheoryDataRow<string>> Collections => TestRows.Named(s_nullEntries.Keys);

    /// <summary>The app does not start with such an entry, and its developer sees where it is.</summary>
    [Theory(DisplayName = "TokenValidator: names the collection that holds null for")]
    [MemberData(nameof(Collections))]
    public void Should_NameTheCollection_When_AnEntryIsNull(string collection)
    {
        var options = new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            IssuerKeys = { TestKeys.NewPublic("k1").ToJsonWebKey() },
        };
        Action act = () => _ = new TokenValidator(options);
        act.Should().NotThrow("the settings without the entry are the control");
        s_nullEntries[collection](options);

        act.Should().Throw<ArgumentException>().Which.Message.Should().MatchRegex($@"\b{collection}\b.*\bnull\b");
    }
}
