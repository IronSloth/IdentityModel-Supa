using System;
using System.Buffers;
using System.Buffers.Text;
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

    private static readonly SearchValues<char> s_allowedCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.");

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
        if (!TryReadHeader(parts[0], out JsonElement header))
        {
            error = "The token's header is not one JSON object in which every name is there once.";
            return false;
        }

        if (header.TryGetProperty("crit", out _) || header.TryGetProperty("zip", out _))
        {
            error = "The token's header has crit or zip, which are not allowed.";
            return false;
        }

        form = new TokenForm(parts, header);
        error = null;
        return true;
    }

    private static bool TryReadHeader(string encoded, out JsonElement header)
    {
        try
        {
            return StrictJson.TryReadObject(Base64Url.DecodeFromChars(encoded), out header);
        }
        catch (FormatException)
        {
            header = default;
            return false;
        }
    }
}

/// <summary>A token that passed <see cref="TokenFormCheck"/>. Nothing in it is trusted yet.</summary>
/// <param name="Parts">The 3 parts of a signed token or the 5 parts of an encrypted one, still encoded.</param>
/// <param name="Header">The decoded header, a JSON object.</param>
internal sealed record TokenForm(IReadOnlyList<string> Parts, JsonElement Header);
