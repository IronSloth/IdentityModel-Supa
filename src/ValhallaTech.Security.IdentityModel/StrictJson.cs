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

    /// <summary>Reads a member that must be of one kind.</summary>
    /// <param name="json">Any value. Only an object has members.</param>
    /// <param name="name">The name of the member.</param>
    /// <param name="kind">The kind that the member must have.</param>
    /// <param name="member">The member, or an undefined value when there is none of that kind.</param>
    /// <returns>Whether there is such a member.</returns>
    internal static bool TryReadMember(JsonElement json, string name, JsonValueKind kind, out JsonElement member)
    {
        if (json.ValueKind is JsonValueKind.Object && json.TryGetProperty(name, out member) && member.ValueKind == kind)
        {
            return true;
        }

        member = default;
        return false;
    }

    /// <summary>Reads a member that must be text, or gives null when there is no such member.</summary>
    internal static string? ReadText(JsonElement json, string name)
    {
        try
        {
            return TryReadMember(json, name, JsonValueKind.String, out JsonElement member) ? member.GetString() : null;
        }
        catch (InvalidOperationException)
        {
            // Half of a surrogate pair is not text.
            return null;
        }
    }
}
