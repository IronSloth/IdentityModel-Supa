using System;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Unicode;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Escapes only what JSON itself needs, and throws a <see cref="JsonException"/> for text that is not valid Unicode. The
/// encoders of .NET write another character there instead. Every kind of value passes its text and its names through here.
/// </summary>
internal sealed class ValidTextEncoder : JavaScriptEncoder
{
    /// <inheritdoc/>
    public override int MaxOutputCharactersPerInputCharacter => UnsafeRelaxedJsonEscaping.MaxOutputCharactersPerInputCharacter;

    /// <inheritdoc/>
    public override unsafe int FindFirstCharacterToEncode(char* text, int textLength) =>
        Utf16.IsValid(new ReadOnlySpan<char>(text, textLength))
            ? UnsafeRelaxedJsonEscaping.FindFirstCharacterToEncode(text, textLength)
            : throw new JsonException("A text is not valid Unicode.");

    /// <inheritdoc/>
    public override unsafe bool TryEncodeUnicodeScalar(
        int unicodeScalar,
        char* buffer,
        int bufferLength,
        out int numberOfCharactersWritten) =>
        UnsafeRelaxedJsonEscaping.TryEncodeUnicodeScalar(unicodeScalar, buffer, bufferLength, out numberOfCharactersWritten);

    /// <inheritdoc/>
    public override bool WillEncode(int unicodeScalar) => UnsafeRelaxedJsonEscaping.WillEncode(unicodeScalar);
}
