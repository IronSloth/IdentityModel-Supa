using Microsoft.AspNetCore.Authentication;

namespace ValhallaTech.Security.IdentityModel.AspNetCore;

/// <summary>What the handler keeps for the life of the app. The app's code cannot reach it.</summary>
internal sealed class TokenSchemeOptions : AuthenticationSchemeOptions
{
    /// <summary>Checks the tokens.</summary>
    internal TokenValidator Validator { get; set; } = null!; // The one step sets it when the app starts.

    /// <summary>Checks the DPoP proofs, or null when the app did not turn DPoP on.</summary>
    internal DPoPProofStep? ProofStep { get; set; }

    /// <summary>The issuers whose keys could not be read.</summary>
    internal UnavailableIssuers UnavailableIssuers { get; } = new();
}
