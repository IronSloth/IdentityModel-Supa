using System;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// Derives a key from a key agreement with the Concat KDF and SHA-256, as RFC 7518 says in section 4.6.2. One round is
/// enough for every key of up to 256 bits.
/// </summary>
internal static class ConcatKdf
{
    /// <summary>Agrees on a secret with the other side's key, and derives one key from it.</summary>
    /// <param name="ownKey">The own key with its private part. It is asked for exactly one key agreement.</param>
    /// <param name="otherKey">The other side's public key, already checked, on the same curve.</param>
    /// <param name="algorithm">The name that goes into the derivation, such as <c>ECDH-ES+A256KW</c>. ASCII only.</param>
    /// <param name="partyUInfo">The decoded <c>apu</c>, or nothing when the header has none.</param>
    /// <param name="partyVInfo">The decoded <c>apv</c>, or nothing when the header has none.</param>
    /// <param name="keyLength">The length of the derived key in bytes, from 1 to 32.</param>
    /// <returns>The derived key. The caller clears it after use.</returns>
    internal static byte[] DeriveKey(
        ECDiffieHellman ownKey,
        ECDiffieHellmanPublicKey otherKey,
        string algorithm,
        ReadOnlySpan<byte> partyUInfo,
        ReadOnlySpan<byte> partyVInfo,
        int keyLength)
    {
        byte[] otherInfo =
        [
            .. ToBytes(algorithm.Length), .. Encoding.ASCII.GetBytes(algorithm),
            .. ToBytes(partyUInfo.Length), .. partyUInfo,
            .. ToBytes(partyVInfo.Length), .. partyVInfo,
            .. ToBytes(keyLength * 8),
        ];

        // .NET hashes the round number, the secret and the rest. It never gives out the secret, and clears it itself.
        byte[] hash = ownKey.DeriveKeyFromHash(otherKey, HashAlgorithmName.SHA256, ToBytes(1), otherInfo);
        if (keyLength == hash.Length)
        {
            return hash;
        }

        byte[] key = hash[..keyLength];
        CryptographicOperations.ZeroMemory(hash);
        return key;
    }

    private static byte[] ToBytes(int number)
    {
        byte[] bytes = new byte[sizeof(int)];
        BinaryPrimitives.WriteInt32BigEndian(bytes, number);
        return bytes;
    }
}
