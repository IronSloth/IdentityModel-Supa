using System;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>What every measured token says, whichever side makes it.</summary>
internal static class GoodToken
{
    /// <summary>The issuer.</summary>
    internal const string Issuer = "https://issuer.test";

    /// <summary>The API that the token is for.</summary>
    internal const string Audience = "https://api.test";

    /// <summary>The user.</summary>
    internal const string Subject = "user-1";

    /// <summary>The type of the token.</summary>
    internal const string TokenType = "at+jwt";

    /// <summary>The ID of the key that signs.</summary>
    internal const string SigningKeyId = "k1";

    /// <summary>The ID of the API's decryption key.</summary>
    internal const string DecryptionKeyId = "enc-1";

    /// <summary>The lifetime of a token that a side makes while it is measured.</summary>
    internal static readonly TimeSpan s_lifetime = TimeSpan.FromMinutes(10);

    /// <summary>The lifetime of a token that is checked again and again. It is valid during the whole run.</summary>
    internal static readonly TimeSpan s_longLifetime = TimeSpan.FromDays(1);
}
