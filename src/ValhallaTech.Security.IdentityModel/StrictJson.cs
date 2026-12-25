using System;
using System.Text.Json;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>Reads JSON from outside the app.</summary>
internal static class StrictJson
{
    private static readonly JsonDocumentOptions s_options = new() { AllowDuplicateProperties = false };

    /// <summary>Reads one JSON object. No object in it, at any depth, may have a name twice.</summary>
    /// <param name="utf8Json">The text. Any bytes are allowed.</param>
    /// <param name="json">The object, or an undefined value when the text is something else.</param>
    /// <returns>Whether the text is such an object.</returns>
    internal static bool TryReadObject(ReadOnlySpan<byte> utf8Json, out JsonElement json)
    {
        json = default;
        try
        {
            json = JsonElement.Parse(utf8Json, s_options);
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException)
        {
            // A name with half of a surrogate pair gives an InvalidOperationException.
            return false;
        }

        return json.ValueKind is JsonValueKind.Object;
    }

    /// <summary>Gives the text of a member, or null when the member is missing or is not text.</summary>
    /// <param name="json">A JSON object.</param>
    /// <param name="name">The member's name.</param>
    internal static string? ReadText(JsonElement json, string name)
    {
        if (!json.TryGetProperty(name, out JsonElement value) || value.ValueKind is not JsonValueKind.String)
        {
            return null;
        }

        try
        {
            return value.GetString();
        }
        catch (InvalidOperationException)
        {
            // Half of a surrogate pair is not text.
            return null;
        }
    }
}
