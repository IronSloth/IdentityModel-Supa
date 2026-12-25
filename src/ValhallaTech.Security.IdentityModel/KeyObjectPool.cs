using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace ValhallaTech.Security.IdentityModel;

/// <summary>
/// The key objects of one private key. .NET does not promise that two threads can use one object at once, so each object
/// has one user at a time. A caller that finds every object in use waits for its turn, and holds no thread while it waits.
/// </summary>
internal sealed class KeyObjectPool : IDisposable
{
    /// <summary>
    /// The turns of each key object of the app. They belong to the object, because the app can make more than one
    /// <see cref="DecryptionKey"/> from it.
    /// </summary>
    private static readonly ConditionalWeakTable<ECDiffieHellman, SemaphoreSlim> s_turnsOfAppKeys = [];

    /// <summary>The objects that nobody uses now. It is also the lock, which is never held during a key agreement.</summary>
    private readonly Stack<ECDiffieHellman> _idle;
    private readonly SemaphoreSlim _turns;
    private readonly bool _isOwned;
    private bool _isDisposed;

    private KeyObjectPool(ECDiffieHellman[] keys, SemaphoreSlim turns, bool isOwned)
    {
        _idle = new Stack<ECDiffieHellman>(keys);
        _turns = turns;
        _isOwned = isOwned;
    }

    /// <summary>Holds a key object of the app. It is never copied, and it stays the app's to dispose.</summary>
    /// <param name="key">The key object. Every pool that holds it shares its turns.</param>
    internal static KeyObjectPool OfApp(ECDiffieHellman key) =>
        new([key], s_turnsOfAppKeys.GetValue(key, static _ => new SemaphoreSlim(1)), isOwned: false);

    /// <summary>Holds a key of the library, with copies of it, so that there is one object for each processor.</summary>
    /// <param name="key">The key with its private part. It is disposed with the pool, or at once when this fails.</param>
    /// <exception cref="CryptographicException">The key cannot be copied.</exception>
    internal static KeyObjectPool WithCopiesOf(ECDiffieHellman key)
    {
        var keys = new ECDiffieHellman[Environment.ProcessorCount];
        keys[0] = key;
        ECParameters parameters = default;
        try
        {
            parameters = key.ExportParameters(includePrivateParameters: true);
            for (int i = 1; i < keys.Length; i++)
            {
                keys[i] = ECDiffieHellman.Create(parameters);
            }
        }
        catch
        {
            foreach (ECDiffieHellman? made in keys)
            {
                made?.Dispose(); // Null for each copy that was not made.
            }

            throw;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
        }

        return new KeyObjectPool(keys, new SemaphoreSlim(keys.Length), isOwned: true);
    }

    /// <summary>Uses one of the objects. The thread waits for its turn, so this is only for making a key.</summary>
    /// <param name="use">What to do with the object. It must not keep it.</param>
    /// <exception cref="ObjectDisposedException">The pool is disposed.</exception>
    internal TResult Use<TResult>(Func<ECDiffieHellman, TResult> use)
    {
        _turns.Wait();
        return UseInTurn(use);
    }

    /// <summary>Uses one of the objects. No thread is held during the wait for a turn.</summary>
    /// <param name="use">What to do with the object. It must not keep it.</param>
    /// <param name="ct">Cancels the wait.</param>
    /// <exception cref="ObjectDisposedException">The pool is disposed.</exception>
    /// <exception cref="OperationCanceledException"><paramref name="ct"/> was canceled before the turn came.</exception>
    internal async ValueTask<TResult> UseAsync<TResult>(Func<ECDiffieHellman, TResult> use, CancellationToken ct)
    {
        await _turns.WaitAsync(ct).ConfigureAwait(false);
        return UseInTurn(use);
    }

    /// <summary>
    /// Lets go of the objects, and disposes those of the library. One that is in use follows when its user is done. Nobody
    /// gets an object after this.
    /// </summary>
    public void Dispose()
    {
        lock (_idle)
        {
            _isDisposed = true;
            while (_idle.TryPop(out ECDiffieHellman? key))
            {
                LetGo(key);
            }
        }
    }

    private TResult UseInTurn<TResult>(Func<ECDiffieHellman, TResult> use)
    {
        try
        {
            ECDiffieHellman key = Take();
            try
            {
                return use(key);
            }
            finally
            {
                GiveBack(key);
            }
        }
        finally
        {
            _turns.Release();
        }
    }

    /// <summary>There are as many turns as objects, so one is idle until the pool is disposed.</summary>
    private ECDiffieHellman Take()
    {
        lock (_idle)
        {
            ObjectDisposedException.ThrowIf(!_idle.TryPop(out ECDiffieHellman? key), typeof(DecryptionKey));
            return key;
        }
    }

    private void GiveBack(ECDiffieHellman key)
    {
        lock (_idle)
        {
            if (_isDisposed)
            {
                LetGo(key);
            }
            else
            {
                _idle.Push(key);
            }
        }
    }

    private void LetGo(ECDiffieHellman key)
    {
        if (_isOwned)
        {
            key.Dispose();
        }
    }
}
