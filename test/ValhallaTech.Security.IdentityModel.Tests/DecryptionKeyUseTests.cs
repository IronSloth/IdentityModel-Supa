using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests how <see cref="DecryptionKey"/> treats the key object that the app gave it.</summary>
public class DecryptionKeyUseTests
{
    private const string Content = "the text inside";

    /// <summary>.NET does not promise that two threads can use one key object at once.</summary>
    [Fact(DisplayName = "DecryptionKey: uses one key object for one token at a time")]
    public async Task Should_NeverUseTheObjectTwiceAtOnce_When_ManyTokensAreOpened()
    {
        CancellationToken ct = TestContext.Current.CancellationToken;
        using var key = new WatchedKey();

        // Two keys of the library can share one object of the app.
        using var first = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        using var second = DecryptionKey.FromECDiffieHellman(key, "enc-2");
        var reader = new EncryptedTokenReader([first, second]);
        string[] tokens = [TestEncryption.Seal(key, "enc-1", Content), TestEncryption.Seal(key, "enc-2", Content)];
        int users = 0;
        int mostUsers = 0;
        key.Agree = agree =>
        {
            mostUsers = Math.Max(mostUsers, Interlocked.Increment(ref users));
            Thread.Sleep(5);
            byte[] result = agree();
            Interlocked.Decrement(ref users);

            return result;
        };
        using var start = new Barrier(8);

        string?[] contents = await Task.WhenAll(Enumerable.Range(0, 8).Select(index => Task.Factory.StartNew(
            () =>
            {
                start.SignalAndWait(ct);
                string? content = null;
                for (int round = 0; round < 5; round++)
                {
                    content = Open(reader, tokens[index % 2]);
                }

                return content;
            },
            ct,
            TaskCreationOptions.LongRunning,
            TaskScheduler.Default)));

        contents.Should().AllBe(Content);
        mostUsers.Should().Be(1);
    }

    /// <summary>The derived key holds only zeros when the answer is there, whatever the answer is.</summary>
    [Theory(DisplayName = "DecryptionKey: a derived key is cleared after")]
    [InlineData(0, Label = "a token that opens")]
    [InlineData(1, Label = "a token with a changed encrypted key")]
    [InlineData(4, Label = "a token with a changed tag")]
    public void Should_ClearTheDerivedKey_When_TheAnswerIsThere(int changedPart)
    {
        using var key = new WatchedKey();
        var derived = new ConcurrentQueue<byte[]>();
        bool wasFilled = true;
        key.Agree = agree =>
        {
            byte[] result = agree();
            wasFilled &= result.Any(value => value != 0);
            derived.Enqueue(result);

            return result;
        };
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        string[] parts = TestEncryption.Seal(key, "enc-1", Content).Split('.');
        if (changedPart > 0)
        {
            parts[changedPart] = (parts[changedPart][0] == 'A' ? 'B' : 'A') + parts[changedPart][1..];
        }

        string? content = Open(new EncryptedTokenReader([decryptionKey]), string.Join('.', parts));

        content.Should().Be(changedPart == 0 ? Content : null);
        wasFilled.Should().BeTrue();
        derived.Should().HaveCount(2, "taking the key and opening the token each need one agreement");
        derived.SelectMany(result => result).Should().OnlyContain(value => value == 0);
    }

    /// <summary>A key that cannot be used opens nothing. It is a refusal like any other, and not an exception.</summary>
    [Fact(DisplayName = "DecryptionKey: opens nothing after the app disposed its key object")]
    public void Should_OpenNothing_When_TheAppDisposedItsObject()
    {
        ECDiffieHellman key = TestEncryption.NewP384();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        string token = TestEncryption.Seal(key, "enc-1", Content);
        Open(reader, token).Should().Be(Content, "the key before it is disposed is the control");

        key.Dispose();

        Open(reader, token).Should().BeNull();
    }

    /// <summary>The same holds when the library's own key is disposed, and the app's object stays usable.</summary>
    [Fact(DisplayName = "DecryptionKey: opens nothing after it was disposed itself")]
    public async Task Should_OpenNothing_When_TheDecryptionKeyIsDisposed()
    {
        using ECDiffieHellman key = TestEncryption.NewP384();
        var fromObject = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var fromJwk = DecryptionKey.FromJsonWebKey(TestEncryption.Private(key, "enc-2").ToJsonWebKey());
        var reader = new EncryptedTokenReader([fromObject, fromJwk]);
        string[] tokens = [TestEncryption.Seal(key, "enc-1", Content), TestEncryption.Seal(key, "enc-2", Content)];
        tokens.Select(token => Open(reader, token)).Should().AllBe(Content);

        fromObject.Dispose();
        fromJwk.Dispose();

        tokens.Select(token => Open(reader, token)).Should().AllBe(null);
        foreach (DecryptionKey disposed in new[] { fromObject, fromJwk })
        {
            Func<Task> export = async () => await disposed.ExportPrivateJwkAsync(TestContext.Current.CancellationToken);
            await export.Should().ThrowAsync<ObjectDisposedException>();
        }
    }

    /// <summary>A key object can be of any class, so it can throw anything.</summary>
    [Fact(DisplayName = "DecryptionKey: opens nothing when the key object throws")]
    public void Should_OpenNothing_When_TheObjectThrows()
    {
        using var key = new WatchedKey();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        string token = TestEncryption.Seal(key, "enc-1", Content);
        Open(reader, token).Should().Be(Content);
        key.Agree = _ => throw new TimeoutException("The key is somewhere else.");

        Open(reader, token).Should().BeNull();
    }

    /// <summary>Only the caller can cancel a check. A cancellation inside the key object is an error like any other.</summary>
    [Fact(DisplayName = "DecryptionKey: opens nothing when the key object throws a cancellation of its own")]
    public void Should_OpenNothing_When_TheObjectThrowsACancellation()
    {
        using var key = new WatchedKey();
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");
        var reader = new EncryptedTokenReader([decryptionKey]);
        string token = TestEncryption.Seal(key, "enc-1", Content);
        Open(reader, token).Should().Be(Content);
        key.Agree = _ => throw new OperationCanceledException("The key's own wait ended.");

        Open(reader, token).Should().BeNull();
    }

    /// <summary>Some keys never leave the place that holds them.</summary>
    [Fact(DisplayName = "DecryptionKey: says so when the key object does not give out its private part")]
    public async Task Should_ThrowNotSupported_When_ThePrivatePartCannotBeExported()
    {
        using var key = new WatchedKey { IsExportable = false };
        using var decryptionKey = DecryptionKey.FromECDiffieHellman(key, "enc-1");

        Func<Task> act = async () => await decryptionKey.ExportPrivateJwkAsync(TestContext.Current.CancellationToken);

        await act.Should().ThrowAsync<NotSupportedException>().WithMessage("*enc-1*");
    }

    /// <summary>A canceled export gives nothing.</summary>
    [Fact(DisplayName = "DecryptionKey: exports nothing when it was canceled")]
    public async Task Should_ThrowOperationCanceled_When_TheExportIsCanceled()
    {
        using var key = DecryptionKey.Generate();
        var canceled = new CancellationToken(canceled: true);
        Func<Task> publicExport = async () => await key.ExportPublicJwkAsync(canceled);
        Func<Task> privateExport = async () => await key.ExportPrivateJwkAsync(canceled);

        await publicExport.Should().ThrowAsync<OperationCanceledException>();
        await privateExport.Should().ThrowAsync<OperationCanceledException>();
    }

    private static string? Open(EncryptedTokenReader reader, string token)
    {
        TokenFormCheck.TryRead(token, out TokenForm? form, out _).Should().BeTrue("the token has the right form");
        reader.TryOpen(form!, out string? content); // Not null when the form is right.

        return content;
    }
}
