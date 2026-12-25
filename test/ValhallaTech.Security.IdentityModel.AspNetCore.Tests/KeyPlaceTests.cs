using System.Collections.Generic;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.Tests.Surface;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.AspNetCore.Tests;

/// <summary>Tests the types in which the AspNetCore package takes keys.</summary>
public class KeyPlaceTests
{
    private const string Collection = "System.Collections.Generic.ICollection";

    /// <summary>Every place that section 3.3.1 of the plan lists, also the one that is not built yet.</summary>
    private static readonly Dictionary<string, string> s_planned = new()
    {
        ["TokenAuthenticationOptions.IssuerKeys"] = $"{Collection}<Microsoft.IdentityModel.Tokens.JsonWebKey>",
        ["TokenAuthenticationOptions.DecryptionKeys"] = $"{Collection}<ValhallaTech.Security.IdentityModel.DecryptionKey>",
    };

    /// <summary>The package offers each key in exactly the type that the plan gives it, and in no other place.</summary>
    [Fact(DisplayName = "AC-14: the AspNetCore package takes each key in its planned type")]
    [Trait("AC", "AC-14")]
    public void Should_TakeKeysInPlannedTypes_When_MembersAreListed()
    {
        var surface = new PublicSurface(typeof(TokenAuthenticationOptions).Assembly);

        IReadOnlyDictionary<string, string> places = KeyPlaces.Find(surface, s_planned.Keys);

        places.Keys.Should().Contain("TokenAuthenticationOptions.IssuerKeys");
        places.Should().BeSubsetOf(s_planned);
    }
}
