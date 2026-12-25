using System.Threading;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Lets a test that is not asynchronous open a token.</summary>
internal static class EncryptedTokenReaderExtensions
{
    /// <summary>Opens a token, and waits for the answer.</summary>
    /// <param name="reader">The reader.</param>
    /// <param name="form">The token.</param>
    /// <param name="content">The text inside the token, or null when the token does not open.</param>
    /// <returns>Whether the token opened.</returns>
    internal static bool TryOpen(this EncryptedTokenReader reader, TokenForm form, out string? content)
    {
        content = reader.OpenAsync(form, CancellationToken.None).AsTask().GetAwaiter().GetResult();

        return content is not null;
    }
}
