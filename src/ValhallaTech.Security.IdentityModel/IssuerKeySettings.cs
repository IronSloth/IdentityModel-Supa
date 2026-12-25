using System;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>One key of an issuer, with the fixed settings that check a token with that key only.</summary>
/// <param name="key">The key.</param>
/// <param name="parameters">The settings.</param>
internal sealed class IssuerKeySettings(IssuerKey key, TokenValidationParameters parameters)
{
    /// <summary>Taken before any request uses the key, because a key object is not made for two threads at once.</summary>
    private readonly byte[] _thumbprint = key.Key.ComputeJwkThumbprint();

    /// <summary>The one algorithm of the key.</summary>
    internal string Algorithm => key.Algorithm;

    /// <summary>The settings.</summary>
    internal TokenValidationParameters Parameters => parameters;

    /// <summary>
    /// Whether a key that was read again is still this one. The thumbprint is enough, because it settles the algorithm too:
    /// the kind and the size of an EC or ML-DSA key name it, and an RSA key counts for the one algorithm that the app set
    /// for its outside provider.
    /// </summary>
    internal bool IsFor(IssuerKey other) =>
        ReferenceEquals(other, key) || _thumbprint.AsSpan().SequenceEqual(other.Key.ComputeJwkThumbprint());
}
