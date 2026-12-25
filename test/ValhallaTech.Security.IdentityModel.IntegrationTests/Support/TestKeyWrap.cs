using System;
using System.Buffers.Binary;
using System.Security.Cryptography;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>The AES key wrap of RFC 3394, for tests.</summary>
internal static class TestKeyWrap
{
    private const int Block = 8;
    private const ulong InitialValue = 0xA6A6A6A6A6A6A6A6;

    /// <summary>Wraps a key. The result is 8 bytes longer.</summary>
    public static byte[] Wrap(byte[] wrappingKey, byte[] key)
    {
        using var aes = Aes.Create();
        aes.Key = wrappingKey;
        byte[] result = [.. new byte[Block], .. key];
        int count = key.Length / Block;
        ulong check = InitialValue;
        for (int step = 1; step <= 6 * count; step++)
        {
            Span<byte> part = PartOf(result, step, count);
            byte[] output = aes.EncryptEcb([.. ToBytes(check), .. part], PaddingMode.None);
            check = BinaryPrimitives.ReadUInt64BigEndian(output) ^ (ulong)step;
            output.AsSpan(Block).CopyTo(part);
        }

        ToBytes(check).CopyTo(result, 0);

        return result;
    }

    /// <summary>Unwraps a key.</summary>
    /// <exception cref="CryptographicException">The wrap does not open with this key.</exception>
    public static byte[] Unwrap(byte[] wrappingKey, byte[] wrapped)
    {
        using var aes = Aes.Create();
        aes.Key = wrappingKey;
        byte[] result = [.. wrapped];
        int count = (wrapped.Length / Block) - 1;
        ulong check = BinaryPrimitives.ReadUInt64BigEndian(wrapped);
        for (int step = 6 * count; step > 0; step--)
        {
            Span<byte> part = PartOf(result, step, count);
            byte[] output = aes.DecryptEcb([.. ToBytes(check ^ (ulong)step), .. part], PaddingMode.None);
            check = BinaryPrimitives.ReadUInt64BigEndian(output);
            output.AsSpan(Block).CopyTo(part);
        }

        return check == InitialValue ? result[Block..] : throw new CryptographicException("The key wrap does not open.");
    }

    /// <summary>The part of the key that one step changes. The first 8 bytes belong to no step.</summary>
    private static Span<byte> PartOf(byte[] data, int step, int count) =>
        data.AsSpan((((step - 1) % count) + 1) * Block, Block);

    private static byte[] ToBytes(ulong value)
    {
        byte[] bytes = new byte[Block];
        BinaryPrimitives.WriteUInt64BigEndian(bytes, value);

        return bytes;
    }
}
