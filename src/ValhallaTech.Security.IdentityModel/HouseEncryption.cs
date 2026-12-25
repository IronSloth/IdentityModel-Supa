namespace ValhallaTech.Security.IdentityModel;

/// <summary>The one way in which this library encrypts tokens, and the lengths in bytes that belong to it.</summary>
internal static class HouseEncryption
{
    /// <summary>The key wrap, written as <c>alg</c>.</summary>
    internal const string Algorithm = "ECDH-ES+A256KW";

    /// <summary>The encryption of the content, written as <c>enc</c>.</summary>
    internal const string ContentAlgorithm = "A256GCM";

    /// <summary>What is inside an encrypted token, written as <c>cty</c>.</summary>
    internal const string ContentType = "JWT";

    /// <summary>The length of the wrapping key and of the content key.</summary>
    internal const int KeyLength = 32;

    /// <summary>The length of a wrapped content key.</summary>
    internal const int WrappedKeyLength = KeyLength + 8;

    /// <summary>The length of the IV.</summary>
    internal const int IvLength = 12;

    /// <summary>The length of the tag. A shorter one never counts.</summary>
    internal const int TagLength = 16;
}
