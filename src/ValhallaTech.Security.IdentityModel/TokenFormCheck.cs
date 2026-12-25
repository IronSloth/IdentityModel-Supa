using System;
using System.Buffers;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Text.Json;

// The AspNetCore package compiles a copy of this file, and two types cannot share one full name.
#if ASPNETCORE_COPY
namespace ValhallaTech.Security.IdentityModel.AspNetCore;
#else
namespace ValhallaTech.Security.IdentityModel;
#endif

/// <summary>
/// The strict check of a token's form, before anything else reads the token. It needs no key and no settings.
/// </summary>
internal static class TokenFormCheck
{
    /// <summary>The longest token that is read, in characters.</summary>
    internal const int MaxTokenLength = 250_000;

    private static readonly SearchValues<char> s_allowedCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.");

    /// <summary>
    /// Takes a token apart when it has 3 or 5 parts of base64url characters only, at most <see cref="MaxTokenLength"/>
    /// characters, and a header that is one JSON object with no name twice and without <c>crit</c> and <c>zip</c>. The claims
    /// of a signed token must also be one JSON object with no name twice, and their times must be numbers.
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
        if (token.Length > MaxTokenLength)
        {
            error = "The token is too long.";
            return false;
        }

        if (token.AsSpan().ContainsAnyExcept(s_allowedCharacters))
        {
            error = "The token holds a character that is not allowed in the compact form.";
            return false;
        }

        if (token.AsSpan().Count('.') is not (2 or 4))
        {
            error = "The token does not have 3 or 5 parts.";
            return false;
        }

        string[] parts = token.Split('.');
        if (!TryReadPart(parts[0], out JsonElement header))
        {
            error = "The token's header is not one JSON object in which every name is there once.";
            return false;
        }

        if (header.TryGetProperty("crit", out _) || header.TryGetProperty("zip", out _))
        {
            error = "The token's header has crit or zip, which are not allowed.";
            return false;
        }

        // The other parts of an encrypted token are not JSON.
        if (parts.Length == 3)
        {
            if (!TryReadPart(parts[1], out JsonElement claims))
            {
                error = "The token's claims are not one JSON object in which every name is there once.";
                return false;
            }

            if (!IsNumberOrMissing(claims, "exp") || !IsNumberOrMissing(claims, "nbf") || !IsNumberOrMissing(claims, "iat"))
            {
                error = "The token's exp, nbf or iat is not a number.";
                return false;
            }
        }

        form = new TokenForm(parts, header);
        error = null;
        return true;
    }

    private static bool IsNumberOrMissing(JsonElement claims, string name) =>
        !claims.TryGetProperty(name, out JsonElement time) || time.ValueKind is JsonValueKind.Number;

    private static bool TryReadPart(string encoded, out JsonElement json)
    {
        try
        {
            return StrictJson.TryReadObject(Base64Url.DecodeFromChars(encoded), out json);
        }
        catch (FormatException)
        {
            json = default;
            return false;
        }
    }
}

/// <summary>A token that passed <see cref="TokenFormCheck"/>. Nothing in it is trusted yet.</summary>
/// <param name="Parts">The 3 parts of a signed token or the 5 parts of an encrypted one, still encoded.</param>
/// <param name="Header">The decoded header, a JSON object.</param>
internal sealed record TokenForm(IReadOnlyList<string> Parts, JsonElement Header);
