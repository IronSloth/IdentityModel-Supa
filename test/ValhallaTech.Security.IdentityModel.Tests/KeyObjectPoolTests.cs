using System;
using System.Collections.Concurrent;
using System.Linq;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using Moq;
using Moq.Protected;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests how a <see cref="DecryptionKey"/> shares its key objects between callers, and when it lets them go.</summary>
public sealed class KeyObjectPoolTests : IDisposable
{
    private const string Content = "the text inside";

    /// <summary>Long enough for a slow machine. A test that passes never waits for it.</summary>
    private static readonly TimeSpan s_limit = TimeSpan.FromSeconds(30);

    private readonly ManualResetEventSlim _isInUse = new();
    private readonly ManualResetEventSlim _mayFinish = new();
    private readonly WatchedKey _appKey = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>
    /// As many callers as there are processors use the key at once, each with an object of its own. One more has to wait.
    /// After the key is disposed, every object is disposed as soon as nobody uses it, and the one who waited gets none.
    /// </summary>
    [Theory(DisplayName = "KeyObjectPool: works side by side and frees every object of")]
    [InlineData(false, Label = "a generated key")]
    [InlineData(true, Label = "an imported key")]
    public async Task Should_UseAndFreeEveryObject_When_TheKeyIsTheLibrarys(bool isImported)
    {
        using DecryptionKey key = isImported
            ? DecryptionKey.FromJsonWebKey(TestEncryption.Private(_appKey, "enc-1").ToJsonWebKey())
            : DecryptionKey.Generate();
        KeyObjectPool pool = ObjectsOf(key);
        var objects = new ConcurrentBag<ECDiffieHellman>();
        using var allInUse = new CountdownEvent(Environment.ProcessorCount);
        Task[] users = [.. Enumerable.Range(0, Environment.ProcessorCount).Select(_ => OnOwnThread(() => pool.Use(own =>
        {
            objects.Add(own);
            allInUse.Signal();

            return _mayFinish.Wait(s_limit);
        })))];
        allInUse.Wait(s_limit, Ct).Should().BeTrue("every caller has an object at the same time");
        Task<bool> oneMore = pool.UseAsync(_ => true, Ct).AsTask();
        oneMore.IsCompleted.Should().BeFalse("no object is left");

        key.Dispose();

        objects.Should().OnlyHaveUniqueItems().And.AllSatisfy(own => IsDisposed(own).Should().BeFalse("it is in use"));
        _mayFinish.Set();
        await Task.WhenAll(users).WaitAsync(s_limit, Ct);
        objects.Should().AllSatisfy(own => IsDisposed(own).Should().BeTrue());
        await oneMore.Awaiting(task => task.WaitAsync(s_limit, Ct)).Should().ThrowAsync<ObjectDisposedException>();
    }

    /// <summary>A key that nobody uses is freed at once.</summary>
    [Fact(DisplayName = "KeyObjectPool: frees every idle object when it is disposed")]
    public void Should_FreeEveryObject_When_NobodyUsesTheKey()
    {
        ECDiffieHellman key = TestEncryption.NewP384();
        var pool = KeyObjectPool.WithCopiesOf(key);
        IsDisposed(key).Should().BeFalse();

        pool.Dispose();

        IsDisposed(key).Should().BeTrue();
    }

    /// <summary>The private part that was exported to copy the key does not stay in memory.</summary>
    [Fact(DisplayName = "KeyObjectPool: clears the private part after the key is copied")]
    public void Should_ClearThePrivatePart_When_TheKeyIsCopied()
    {
        using ECDiffieHellman real = TestEncryption.NewP384();
        ECParameters exported = real.ExportParameters(includePrivateParameters: true);
        var key = new Mock<ECDiffieHellman>();
        key.Setup(own => own.ExportParameters(true)).Returns(exported);
        exported.D.Should().Contain(value => value != 0);

        KeyObjectPool.WithCopiesOf(key.Object).Dispose();

        exported.D.Should().OnlyContain(value => value == 0);
    }

    /// <summary>The pool owns the key from the call on, so a key that cannot be copied is freed at once.</summary>
    [Theory(DisplayName = "KeyObjectPool: frees the key at once when it cannot be copied because")]
    [InlineData(false, Label = "it does not give out its private part")]
    [InlineData(true, Label = "its parts make no key")]
    public void Should_FreeTheKey_When_ItCannotBeCopied(bool isExported)
    {
        Assert.SkipWhen(isExported && Environment.ProcessorCount == 1, "One processor needs no copy.");
        using ECDiffieHellman real = TestEncryption.NewP384();
        ECParameters exported = real.ExportParameters(includePrivateParameters: true);
        exported.Q.Y = exported.Q.X;
        var key = new Mock<ECDiffieHellman>();
        key.Setup(own => own.ExportParameters(true))
            .Returns(() => isExported ? exported : throw new CryptographicException("This key stays where it is."));

        Action act = () => KeyObjectPool.WithCopiesOf(key.Object);

        act.Should().Throw<CryptographicException>();
        key.Protected().Verify("Dispose", Times.Once(), ItExpr.IsAny<bool>());
    }

    /// <summary>
    /// The call returns while the key is in use, so the wait holds no thread. The two keys share one object, so the second
    /// has to wait for the first.
    /// </summary>
    [Fact(DisplayName = "KeyObjectPool: a token waits without a thread while another key uses the same object")]
    public async Task Should_WaitWithoutAThread_When_TheAppsObjectIsInUse()
    {
        using var first = DecryptionKey.FromECDiffieHellman(_appKey, "enc-1");
        using var second = DecryptionKey.FromECDiffieHellman(_appKey, "enc-2");
        var reader = new EncryptedTokenReader([first, second]);
        Task<string?> user = StartUse(reader);

        Task<string?> waiting = await StartOpening(reader, "enc-2", Ct);

        waiting.IsCompleted.Should().BeFalse();
        _mayFinish.Set();
        (await user.WaitAsync(s_limit, Ct)).Should().Be(Content);
        (await waiting.WaitAsync(s_limit, Ct)).Should().Be(Content);
    }

    /// <summary>A caller that gives up gets the cancellation and not a refusal, and it takes no turn from the others.</summary>
    [Fact(DisplayName = "KeyObjectPool: a caller that waits for the app's object can cancel")]
    public async Task Should_ThrowOperationCanceled_When_TheWaitIsCanceled()
    {
        using var key = DecryptionKey.FromECDiffieHellman(_appKey, "enc-1");
        var reader = new EncryptedTokenReader([key]);
        var validator = new TokenValidator(new TokenValidatorOptions
        {
            Issuer = TestToken.Issuer,
            Audience = TestToken.Audience,
            DecryptionKeys = { key },
        });
        using var canceled = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        string token = TestEncryption.Seal(_appKey, "enc-1", Content);
        Task<string?> user = StartUse(reader);
        Task check = await OnOwnThread(() => (Task)validator.CheckAsync(token, canceled.Token)).WaitAsync(s_limit, Ct);
        Task export = await OnOwnThread(() => (Task)key.ExportPrivateJwkAsync(canceled.Token).AsTask()).WaitAsync(s_limit, Ct);
        check.IsCompleted.Should().BeFalse();
        export.IsCompleted.Should().BeFalse();

        await canceled.CancelAsync();

        await check.Awaiting(task => task.WaitAsync(s_limit, Ct)).Should().ThrowAsync<OperationCanceledException>();
        await export.Awaiting(task => task.WaitAsync(s_limit, Ct)).Should().ThrowAsync<OperationCanceledException>();
        _mayFinish.Set();
        (await user.WaitAsync(s_limit, Ct)).Should().Be(Content);
        (await (await StartOpening(reader, "enc-1", Ct)).WaitAsync(s_limit, Ct)).Should().Be(Content);
    }

    /// <summary>The one who uses the object finishes, the one who waits opens nothing, and the object stays the app's.</summary>
    [Fact(DisplayName = "KeyObjectPool: a token that waits opens nothing when the key is disposed")]
    public async Task Should_OpenNothing_When_TheKeyIsDisposedDuringTheWait()
    {
        using var key = DecryptionKey.FromECDiffieHellman(_appKey, "enc-1");
        var reader = new EncryptedTokenReader([key]);
        Task<string?> user = StartUse(reader);
        Task<string?> waiting = await StartOpening(reader, "enc-1", Ct);

        key.Dispose();
        _mayFinish.Set();

        (await user.WaitAsync(s_limit, Ct)).Should().Be(Content);
        (await waiting.WaitAsync(s_limit, Ct)).Should().BeNull();
        IsDisposed(_appKey).Should().BeFalse();
    }

    /// <summary>A key object that throws once does not stop the tokens after it.</summary>
    [Fact(DisplayName = "KeyObjectPool: the next token has its turn after the key object threw")]
    public async Task Should_OpenTheNextToken_When_TheObjectThrewBefore()
    {
        using var key = DecryptionKey.FromECDiffieHellman(_appKey, "enc-1");
        var reader = new EncryptedTokenReader([key]);
        _appKey.Agree = _ => throw new TimeoutException("The key is somewhere else.");
        (await (await StartOpening(reader, "enc-1", Ct)).WaitAsync(s_limit, Ct)).Should().BeNull();
        _appKey.Agree = agree => agree();

        string? content = await (await StartOpening(reader, "enc-1", Ct)).WaitAsync(s_limit, Ct);

        content.Should().Be(Content);
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        _mayFinish.Set();
        _appKey.Dispose();
        _isInUse.Dispose();
        _mayFinish.Dispose();
    }

    [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_objects")]
    private static extern ref KeyObjectPool ObjectsOf(DecryptionKey key);

    private static bool IsDisposed(ECDiffieHellman key)
    {
        try
        {
            key.ExportParameters(includePrivateParameters: false);

            return false;
        }
        catch (ObjectDisposedException)
        {
            return true;
        }
    }

    private static Task<TResult> OnOwnThread<TResult>(Func<TResult> run) =>
        Task.Factory.StartNew(run, Ct, TaskCreationOptions.LongRunning, TaskScheduler.Default);

    /// <summary>Starts to open a token. The outer task ends when the call returns, and the inner one with the answer.</summary>
    private Task<Task<string?>> StartOpening(EncryptedTokenReader reader, string keyId, CancellationToken ct)
    {
        TokenFormCheck.TryRead(TestEncryption.Seal(_appKey, keyId, Content), out TokenForm? form, out _).Should().BeTrue();

        // Not null when the form is right.
        return OnOwnThread(() => reader.OpenAsync(form!, ct).AsTask()).WaitAsync(s_limit, Ct);
    }

    /// <summary>Opens a token of the first key, which keeps the app's object in use until the test lets it finish.</summary>
    private Task<string?> StartUse(EncryptedTokenReader reader)
    {
        _appKey.Agree = agree =>
        {
            _isInUse.Set();
            _mayFinish.Wait(s_limit);

            return agree();
        };
        Task<string?> user = StartOpening(reader, "enc-1", Ct).Unwrap();
        _isInUse.Wait(s_limit, Ct).Should().BeTrue();

        return user;
    }
}
