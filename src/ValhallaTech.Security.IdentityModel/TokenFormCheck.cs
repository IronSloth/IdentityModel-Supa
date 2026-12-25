using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// The strict check of a token's form, before anything else reads the token. It needs no key and no settings.
/// </summary>
internal static class TokenFormCheck
{
    /// <summary>The longest token that is read, in characters.</summary>
    internal const int MaxTokenLength = 250_000;

    /// <summary>
    /// Takes a token apart when it has 3 or 5 parts of base64url characters only, at most <see cref="MaxTokenLength"/>
    /// characters, and a header that is one JSON object with no name twice and without <c>crit</c> and <c>zip</c>.
    /// </summary>
    /// <param name="token">The text to check. Any text is allowed.</param>
    /// <param name="form">The parts and the header, or null when the form is wrong.</param>
    /// <param name="error">What is wrong, without any text from the token, or null when the form is right.</param>
    /// <returns>Whether the form is right.</returns>
    internal static bool TryRead(
        string token,
        [NotNullWhen(true)] out TokenForm? form,
        [NotNullWhen(false)] out string? error)
    {
        form = null;
        error = string.Empty;
        return false;
    }
}

/// <summary>A token that passed <see cref="TokenFormCheck"/>. Nothing in it is trusted yet.</summary>
/// <param name="Parts">The 3 parts of a signed token or the 5 parts of an encrypted one, still encoded.</param>
/// <param name="Header">The decoded header, a JSON object.</param>
internal sealed record TokenForm(IReadOnlyList<string> Parts, JsonElement Header);
