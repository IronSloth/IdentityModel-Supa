using System.Collections.Generic;
using System.Net.Http;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// The settings of a <see cref="TokenValidator"/>. It copies them when it is built. No setting turns off the check of the
/// signature, algorithm, issuer, audience, type or lifetime.
/// </summary>
public class TokenValidatorOptions
{
    /// <summary>
    /// The issuer that the app trusts, exactly as its tokens write it in <c>iss</c>. Required: null, the default, or blank
    /// text is refused.
    /// </summary>
    public string? Issuer { get; set; }

    /// <summary>
    /// The name of this API, exactly as tokens write it in <c>aud</c>. Required: null, the default, or blank text is
    /// refused.
    /// </summary>
    public string? Audience { get; set; }

    /// <summary>
    /// Accepts tokens that <see cref="Issuer"/> signed with <see cref="SigningAlgorithms.ES512"/>. Off by default.
    /// </summary>
    public bool AllowES512 { get; set; }

    /// <summary>
    /// Accepts tokens that <see cref="Issuer"/> signed with <see cref="SigningAlgorithms.MLDsa65"/> or
    /// <see cref="SigningAlgorithms.MLDsa87"/>, on a platform that supports ML-DSA. Off by default.
    /// </summary>
    public bool AllowMLDsa { get; set; }

    /// <summary>
    /// The exact <c>typ</c> of the tokens from <see cref="Issuer"/>, letter case included. Null, the default, means
    /// <c>at+jwt</c> or <c>application/at+jwt</c>. Empty text is refused.
    /// </summary>
    /// <remarks>
    /// Many issuers give <c>JWT</c> to every kind of token. With <c>JWT</c> here, other kinds of tokens with the same issuer
    /// and audience, such as ID tokens, are accepted too. So give the API an <see cref="Audience"/> of its own, which no
    /// other kind of token has.
    /// </remarks>
    public string? TokenType { get; set; }

    /// <summary>
    /// Other issuers whose RSA-signed tokens the app accepts. Empty by default, and never null. An issuer may be named
    /// only once.
    /// </summary>
    /// <remarks>
    /// Identify a user by <c>iss</c> together with <c>sub</c>, never by <c>sub</c> alone. Two issuers can use the same
    /// <c>sub</c> for different users.
    /// </remarks>
    public ICollection<OutsideProvider> OutsideProviders { get; } = [];

    /// <summary>
    /// The public keys of <see cref="Issuer"/>, when the app has them. Empty by default, and never null. When it holds a
    /// key, the issuer is never contacted, and <see cref="MetadataAddress"/> must be null.
    /// </summary>
    /// <remarks>
    /// <para>
    /// Keys that the app gives count until it builds a new validator without them, so withdrawing one is the app's task. The
    /// readme says how, under "Withdraw a key at once".
    /// </para>
    /// <para>
    /// Keys that are read from an issuer count for at most 60 minutes after the last successful read, with at least 5 minutes
    /// between two reads.
    /// </para>
    /// </remarks>
    public ICollection<JsonWebKey> IssuerKeys { get; } = [];

    /// <summary>
    /// The app's own keys that open encrypted tokens. Empty by default, and never null. While it is empty, every encrypted
    /// token is refused. No two keys may have the same key ID. The keys stay the app's to dispose.
    /// </summary>
    /// <remarks>
    /// <para>Signed tokens that are not encrypted are still accepted when this holds a key.</para>
    /// <para>
    /// To change a key, add the new one beside the old one and restart the app. Then switch the senders to the new key.
    /// Remove the old one after the last token made for it has ended.
    /// </para>
    /// <para>Decryption needs a key pair of its own. Never use the key pair of a signing key here.</para>
    /// </remarks>
    public ICollection<DecryptionKey> DecryptionKeys { get; } = [];

    /// <summary>
    /// The <c>https</c> address of the metadata document of <see cref="Issuer"/>. Null, the default, means the issuer
    /// followed by <c>/.well-known/openid-configuration</c>.
    /// </summary>
    public string? MetadataAddress { get; set; }

    /// <summary>
    /// The handler that sends the requests for issuer keys. Null, the default, means the library's own handler. It stays
    /// the app's to dispose.
    /// </summary>
    public HttpMessageHandler? BackchannelHttpHandler { get; set; }

    /// <summary>Whether the platform supports ML-DSA. Only tests set it.</summary>
    internal bool MLDsaIsSupported { get; set; } = MLDsa.IsSupported;
}
