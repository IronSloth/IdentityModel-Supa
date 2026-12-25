using System;
using System.Collections.Generic;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Opens encrypted tokens with the app's decryption keys. What it finds inside is not trusted yet. It must pass every check
/// of a signed token that arrives alone. Threads can share it.
/// </summary>
internal sealed class EncryptedTokenReader
{
    private readonly Dictionary<string, DecryptionKey> _keys = new(StringComparer.Ordinal);

    /// <summary>Takes the keys, by key ID.</summary>
    /// <param name="keys">The app's decryption keys. With none, no token opens.</param>
    /// <exception cref="ArgumentException">
    /// A key is null, or two keys have the same key ID. The message names the ID.
    /// </exception>
    internal EncryptedTokenReader(IEnumerable<DecryptionKey> keys)
    {
        foreach (DecryptionKey key in keys)
        {
            if (key is null)
            {
                throw new ArgumentException("A decryption key is null.", nameof(keys));
            }

            if (!_keys.TryAdd(key.KeyId, key))
            {
                throw new ArgumentException($"Two decryption keys have the key ID '{key.KeyId}'.", nameof(keys));
            }
        }
    }

    /// <summary>
    /// Gives the content key that a key wrap (RFC 3394) holds. When the wrap does not open, or holds a key of another
    /// length, the result is a new random key, so the check of the content fails as it does for any wrong key.
    /// </summary>
    /// <param name="wrappingKey">The derived key of 32 bytes.</param>
    /// <param name="wrappedKey">The token's second part, decoded. Any bytes are allowed.</param>
    /// <returns>A key of 32 bytes. The caller clears it after use.</returns>
    internal static byte[] UnwrapContentKey(ReadOnlySpan<byte> wrappingKey, ReadOnlySpan<byte> wrappedKey) =>
        UnwrapContentKey(wrappingKey, wrappedKey, out _);

    /// <summary>
    /// Opens a token whose header has <c>alg</c> <c>ECDH-ES+A256KW</c>, <c>enc</c> <c>A256GCM</c>, <c>cty</c> <c>JWT</c>,
    /// the <c>kid</c> of one of the keys and a good <c>epk</c>. The header is judged first, and a wrong one needs no key.
    /// There is one kind of failure, whatever its cause, and it is never an exception.
    /// </summary>
    /// <param name="form">A token of 5 parts that passed <see cref="TokenFormCheck"/>.</param>
    /// <param name="ct">Cancels the wait for the key's turn.</param>
    /// <returns>The text inside the token, or null when the token does not open.</returns>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled.</exception>
    internal async ValueTask<string?> OpenAsync(TokenForm form, CancellationToken ct)
    {
        JsonElement header = form.Header;
        if (StrictJson.ReadText(header, "alg") != HouseEncryption.Algorithm
            || StrictJson.ReadText(header, "enc") != HouseEncryption.ContentAlgorithm
            || StrictJson.ReadText(header, "cty") != HouseEncryption.ContentType
            || !header.TryGetProperty("epk", out JsonElement epk)
            || !P384Point.TryRead(epk, out ECPoint sender)
            || !TryReadParty(header, "apu", out byte[] partyUInfo)
            || !TryReadParty(header, "apv", out byte[] partyVInfo)
            || HasEqualParties(header)
            || StrictJson.ReadText(header, "kid") is not string keyId
            || !_keys.TryGetValue(keyId, out DecryptionKey? key)
            || !StrictBase64Url.TryDecode(form.Parts[1], out byte[] wrappedKey)
            || !StrictBase64Url.TryDecode(form.Parts[2], out byte[] iv)
            || iv.Length != HouseEncryption.IvLength
            || !StrictBase64Url.TryDecode(form.Parts[3], out byte[] encrypted)
            || !StrictBase64Url.TryDecode(form.Parts[4], out byte[] tag)
            || tag.Length != HouseEncryption.TagLength
            || await key.DeriveWrappingKeyAsync(sender, partyUInfo, partyVInfo, ct).ConfigureAwait(false)
                is not byte[] wrappingKey)
        {
            return null;
        }

        byte[] contentKey = [];
        byte[] decrypted = new byte[encrypted.Length];
        try
        {
            contentKey = UnwrapContentKey(wrappingKey, wrappedKey, out bool isUnwrapped);
            using var gcm = new AesGcm(contentKey, HouseEncryption.TagLength);
            try
            {
                gcm.Decrypt(iv, encrypted, tag, decrypted, Encoding.ASCII.GetBytes(form.Parts[0]));
            }
            catch (AuthenticationTagMismatchException)
            {
                UnwrapOnceMore(wrappingKey, isUnwrapped);
                return null;
            }

            return Encoding.UTF8.GetString(decrypted);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(wrappingKey);
            CryptographicOperations.ZeroMemory(contentKey);
            CryptographicOperations.ZeroMemory(decrypted);
        }
    }

    /// <summary>Reads <c>apu</c> or <c>apv</c>. A missing one gives no bytes, and one that is not base64url is refused.</summary>
    private static bool TryReadParty(JsonElement header, string name, out byte[] info)
    {
        info = [];
        return !header.TryGetProperty(name, out _) || StrictBase64Url.TryDecode(StrictJson.ReadText(header, name), out info);
    }

    /// <summary>
    /// Whether <c>apu</c> and <c>apv</c> are both there with one value. RFC 7518 section 4.6.2 requires that they are
    /// distinct. <see cref="TryReadParty"/> accepts only one text for each value, so the texts decide.
    /// </summary>
    private static bool HasEqualParties(JsonElement header) =>
        StrictJson.ReadText(header, "apu") is string partyU && partyU == StrictJson.ReadText(header, "apv");

    private static byte[] UnwrapContentKey(
        ReadOnlySpan<byte> wrappingKey,
        ReadOnlySpan<byte> wrappedKey,
        out bool isUnwrapped)
    {
        // Both random values are made for every token. One takes the place of a wrap that has another length.
        byte[] randomKey = RandomNumberGenerator.GetBytes(HouseEncryption.KeyLength);
        byte[] randomWrap = RandomNumberGenerator.GetBytes(HouseEncryption.WrappedKeyLength);
        byte[] contentKey = new byte[HouseEncryption.KeyLength];

        isUnwrapped = TryUnwrap(
            wrappingKey,
            wrappedKey.Length == HouseEncryption.WrappedKeyLength ? wrappedKey : randomWrap,
            contentKey);
        return isUnwrapped ? contentKey : randomKey;
    }

    /// <summary>
    /// Opens a second key wrap after the check of the content failed. Every failure then has one wrap that opens and one
    /// that does not, in either order, because the two take different times.
    /// </summary>
    private static void UnwrapOnceMore(ReadOnlySpan<byte> wrappingKey, bool isUnwrapped)
    {
        byte[] unused = new byte[HouseEncryption.KeyLength];
        using var aes = Aes.Create();
        aes.SetKey(wrappingKey);
        byte[] wrap = aes.EncryptKeyWrap(unused);
        wrap[0] ^= isUnwrapped ? (byte)1 : (byte)0;
        TryUnwrap(wrappingKey, wrap, unused);
    }

    /// <summary>Opens a key wrap of the right length. When it does not open, the destination holds only zeros.</summary>
    private static bool TryUnwrap(ReadOnlySpan<byte> wrappingKey, ReadOnlySpan<byte> wrappedKey, Span<byte> destination)
    {
        using var aes = Aes.Create();
        aes.SetKey(wrappingKey);
        try
        {
            return aes.TryDecryptKeyWrap(wrappedKey, destination, out _);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
