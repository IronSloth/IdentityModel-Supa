namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>The two ways in which an app checks a token.</summary>
public enum Route
{
    /// <summary>Direct use of <c>TokenValidator</c>.</summary>
    Direct,

    /// <summary>A request to the test API.</summary>
    Api,
}
