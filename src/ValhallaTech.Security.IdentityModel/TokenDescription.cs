using System;
using System.Collections.Generic;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>What one new token says.</summary>
public sealed class TokenDescription
{
    /// <summary>
    /// The API that the token is for, written as <c>aud</c>. Required: null, the default, or blank text is refused.
    /// </summary>
    public string? Audience { get; set; }

    /// <summary>
    /// The user or client that the token is about, written as <c>sub</c>. Null, the default, leaves <c>sub</c> out.
    /// Empty or blank text is refused.
    /// </summary>
    public string? Subject { get; set; }

    /// <summary>
    /// How long the token lasts. Null, the default, means 10 minutes. Less than 1 second is refused, and a part of a
    /// second is cut off.
    /// </summary>
    public TimeSpan? Lifetime { get; set; }

    /// <summary>The token's type, written as <c>typ</c>. The default is <c>at+jwt</c>. Null or empty text is refused.</summary>
    /// <remarks>
    /// RFC 9068 requires <c>client_id</c>, <c>jti</c> and <c>sub</c> in a token of the type <c>at+jwt</c>. Set
    /// <see cref="Subject"/>, and add <c>client_id</c> and <c>jti</c> to <see cref="Claims"/>. The library does not add them.
    /// </remarks>
    public string TokenType { get; set; } = "at+jwt";

    /// <summary>
    /// More claims for the token, by name. Empty by default, and never null. <c>iss</c>, <c>aud</c>, <c>sub</c>,
    /// <c>iat</c> and <c>exp</c> are refused here, because other settings and the clock decide them. <c>nbf</c> must be a
    /// whole number of seconds that is not later than <c>exp</c>, and <c>jti</c> must be text that is not blank.
    /// A value is refused when a JSON object in it, at any depth, has the same name twice. The name of a claim, and a value
    /// that is a <see cref="string"/>, must be valid Unicode. Text deeper inside a value is written as .NET writes it.
    /// </summary>
    public IDictionary<string, object> Claims { get; } = new Dictionary<string, object>();
}
