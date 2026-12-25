using System;
using System.Text.Json;

// The AspNetCore package compiles a copy of this file, and two types cannot share one full name.
#if ASPNETCORE_COPY
namespace ValhallaTech.Security.IdentityModel.AspNetCore;
#else
namespace ValhallaTech.Security.IdentityModel;
#endif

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
}
