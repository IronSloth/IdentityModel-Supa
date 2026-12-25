using System;
using System.Buffers.Text;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>Reads base64url from outside the app.</summary>
internal static class StrictBase64Url
{
    /// <summary>
    /// Decodes text that is written exactly as its bytes are encoded. Padding, white space, and unused bits that are not
    /// zero are refused, so no two texts stand for the same bytes.
    /// </summary>
    /// <param name="text">The text. Null, for a value that is missing, is refused.</param>
    /// <param name="bytes">The bytes, or none when the text is refused.</param>
    /// <returns>Whether the text is base64url.</returns>
    internal static bool TryDecode(string? text, out byte[] bytes)
    {
        bytes = [];
        if (text is null)
        {
            return false;
        }

        byte[] decoded;
        try
        {
            decoded = Base64Url.DecodeFromChars(text);
        }
        catch (FormatException)
        {
            return false;
        }

        if (Base64Url.EncodeToString(decoded) != text)
        {
            return false;
        }

        bytes = decoded;
        return true;
    }
}
