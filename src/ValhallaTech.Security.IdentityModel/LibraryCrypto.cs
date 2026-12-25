using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>The crypto settings of every key that this library uses.</summary>
internal static class LibraryCrypto
{
    /// <summary>
    /// Makes the objects that sign and check signatures. It is the library's own, so the app's changes to
    /// <see cref="CryptoProviderFactory.Default"/> have no effect here.
    /// </summary>
    internal static readonly CryptoProviderFactory s_factory = new() { CacheSignatureProviders = true };
}
