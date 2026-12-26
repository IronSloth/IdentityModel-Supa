using System;
using System.Collections.Generic;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Another issuer whose RSA-signed tokens the app accepts. Its keys count only for its own tokens, and only at 3072 bits
/// or more.
/// </summary>
/// <remarks>
/// Identify a user by <c>iss</c> together with <c>sub</c>, never by <c>sub</c> alone. Two issuers can use the same
/// <c>sub</c> for different users.
/// </remarks>
public sealed class OutsideProvider
{
    /// <summary>Names an outside provider and the one algorithm it signs with.</summary>
    /// <param name="issuer">
    /// The provider's issuer, exactly as its tokens write it in <c>iss</c>. Must not be null or blank.
    /// </param>
    /// <param name="algorithm"><c>RS256</c> or <c>PS256</c>. Must not be null.</param>
    /// <exception cref="ArgumentNullException"><paramref name="issuer"/> or <paramref name="algorithm"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="issuer"/> is blank, or <paramref name="algorithm"/> is not <c>RS256</c> or <c>PS256</c>. The
    /// message names the value.
    /// </exception>
    public OutsideProvider(string issuer, string algorithm)
    {
        ArgumentNullException.ThrowIfNull(issuer);
        ArgumentNullException.ThrowIfNull(algorithm);
        if (string.IsNullOrWhiteSpace(issuer))
        {
            throw new ArgumentException("The issuer must not be blank.", nameof(issuer));
        }

        if (!IsAllowed(algorithm))
        {
            throw new ArgumentException(
                $"'{algorithm}' is not allowed for an outside provider. Only RS256 and PS256 are.",
                nameof(algorithm));
        }

        Issuer = issuer;
        Algorithm = algorithm;
    }

    /// <summary>The provider's issuer. Never null.</summary>
    public string Issuer { get; }

    /// <summary>
    /// The one algorithm that counts for this provider, <c>RS256</c> or <c>PS256</c>. Never null. A key of the provider
    /// that names no <c>alg</c> counts for this one.
    /// </summary>
    public string Algorithm { get; }

    /// <summary>
    /// The exact <c>typ</c> of this provider's tokens, letter case included. Null, the default, means <c>at+jwt</c> or
    /// <c>application/at+jwt</c>. Empty text is refused.
    /// </summary>
    /// <remarks>
    /// Many issuers give <c>JWT</c> to every kind of token. With <c>JWT</c> here, other kinds of tokens with the same issuer
    /// and audience, such as ID tokens, are accepted too. So give the API an audience of its own, which no other kind of
    /// token has.
    /// </remarks>
    public string? TokenType { get; set; }

    /// <summary>
    /// The provider's public keys, when the app has them. Empty by default, and never null. When it holds a key, the
    /// provider is never contacted, and <see cref="MetadataAddress"/> must be null.
    /// </summary>
    /// <remarks>
    /// Keys that the app gives count until it builds a new validator without them, so withdrawing one is the app's task. The
    /// readme says how, under "Withdraw a key at once". Keys that are read from the provider count for at most 60 minutes
    /// after the last successful read, with at least 5 minutes between two reads.
    /// </remarks>
    public ICollection<JsonWebKey> Keys { get; } = [];

    /// <summary>
    /// The <c>https</c> address of the provider's metadata document. Null, the default, means the issuer followed by
    /// <c>/.well-known/openid-configuration</c>.
    /// </summary>
    public string? MetadataAddress { get; set; }

    /// <summary>Whether an outside provider may use the algorithm.</summary>
    internal static bool IsAllowed(string algorithm) =>
        algorithm is SecurityAlgorithms.RsaSha256 or SecurityAlgorithms.RsaSsaPssSha256;
}
