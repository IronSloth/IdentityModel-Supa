using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Benchmarks;

/// <summary>
/// The 14 operations of the speed report. The release checks read their names, so a name never changes alone.
/// </summary>
internal static class OperationCatalog
{
    /// <summary>The name of the operation that needs a new proof for each run.</summary>
    internal const string ProofOperation = "check DPoP proof";

    private static readonly Dictionary<string, Operation> s_ready = [];

    /// <summary>What a benchmark holds before its setup. It fails when it runs.</summary>
    internal static Operation Unset { get; } = new(ThrowUnset, ThrowUnset);

    /// <summary>Every operation, in the order of the report.</summary>
    internal static IReadOnlyList<OperationInfo> All { get; } =
    [
        .. new[] { SigningAlgorithms.ES384, SigningAlgorithms.ES512, SigningAlgorithms.MLDsa65, SigningAlgorithms.MLDsa87 }
            .SelectMany(DescribeHouseAlgorithm),
        new("check RS256", true, () => CheckRsaAsync(SecurityAlgorithms.RsaSha256)),
        new("check PS256", true, () => CheckRsaAsync(SecurityAlgorithms.RsaSsaPssSha256)),
        new("open and check encrypted", MicrosoftSide.OpensEncryptedTokens, OpenEncryptedAsync)
        {
            Note = MicrosoftSide.OpensEncryptedTokens
                ? string.Empty
                : "Microsoft.IdentityModel cannot open A256GCM tokens on this system, so nothing is compared.",
        },
        new("make encrypted", false, MakeEncryptedAsync),
        new("sign through OpenBao", false, SignThroughOpenBaoAsync)
        {
            Note = "A stand-in for OpenBao answers at once.",
        },
        new(ProofOperation, false, CheckProofAsync)
        {
            Note = "The whole sign-in of a request: its token and its proof.",
        },
    ];

    /// <summary>
    /// Sets up every operation that this system supports, and shows that each one does its work. The operations stay in
    /// memory, so every benchmark of this process uses the same keys and tokens.
    /// </summary>
    /// <exception cref="InvalidOperationException">An operation does not do its work, or the sides differ.</exception>
    internal static async Task SetUpAsync()
    {
        foreach (OperationInfo info in All.Where(info => info.IsSupported))
        {
            Operation operation = await info.CreateAsync().ConfigureAwait(false);
            await operation.ProveAsync().ConfigureAwait(false);
            s_ready.Add(info.Name, operation);
        }
    }

    /// <summary>Gives an operation that <see cref="SetUpAsync"/> has set up.</summary>
    /// <param name="name">The name of the operation.</param>
    internal static Operation Get(string name) => s_ready[name];

    private static Task ThrowUnset() => throw new InvalidOperationException("The benchmark was not set up.");

    private static IEnumerable<OperationInfo> DescribeHouseAlgorithm(string algorithm)
    {
        bool isSupported = algorithm is SigningAlgorithms.ES384 or SigningAlgorithms.ES512 || MLDsa.IsSupported;

        yield return new($"make {algorithm}", true, () => MakeAsync(algorithm)) { IsSupported = isSupported };
        yield return new($"check {algorithm}", true, () => CheckAsync(algorithm)) { IsSupported = isSupported };
    }

    private static Task<Operation> MakeAsync(string algorithm)
    {
        var key = new SharedKey(algorithm);

        return Task.FromResult(new Operation(
            key.MakeWithLibraryAsync,
            async () => SameResult.OfMaking(
                await key.MakeWithLibraryAsync().ConfigureAwait(false),
                await key.MakeWithMicrosoftAsync().ConfigureAwait(false)))
        {
            RunMicrosoft = key.MakeWithMicrosoftAsync,
        });
    }

    private static async Task<Operation> CheckAsync(string algorithm)
    {
        var key = new SharedKey(algorithm);
        JsonWebKey publicPart = await key.ReadPublicPartAsync().ConfigureAwait(false);

        return NewCheck(
            LibrarySide.NewValidator(publicPart),
            MicrosoftSide.NewParameters(publicPart, algorithm),
            await key.Creator.CreateSignedAsync(LibrarySide.Describe(GoodToken.s_longLifetime)).ConfigureAwait(false));
    }

    /// <summary>The library makes no RSA-signed tokens, so Microsoft.IdentityModel makes this one.</summary>
    private static Task<Operation> CheckRsaAsync(string algorithm)
    {
        var key = new RsaSecurityKey(RSA.Create(3072)) { KeyId = GoodToken.SigningKeyId };
        JsonWebKey publicPart = JsonWebKeyConverter.ConvertFromRSASecurityKey(
            new RsaSecurityKey(key.Rsa.ExportParameters(includePrivateParameters: false)) { KeyId = key.KeyId });

        return Task.FromResult(NewCheck(
            LibrarySide.NewValidatorForProvider(publicPart, algorithm),
            MicrosoftSide.NewParameters(publicPart, algorithm),
            MicrosoftSide.Make(new SigningCredentials(key, algorithm), GoodToken.s_longLifetime)));
    }

    private static async Task<Operation> OpenEncryptedAsync()
    {
        EncryptionPair pair = await EncryptionPair.CreateAsync().ConfigureAwait(false);
        string token = await pair.MakeAsync(GoodToken.s_longLifetime).ConfigureAwait(false);

        return new Operation(() => LibrarySide.CheckAsync(pair.Validator, token), () => pair.ProveAsync(token))
        {
            RunMicrosoft = () => MicrosoftSide.CheckAsync(pair.Parameters, token),
        };
    }

    private static async Task<Operation> MakeEncryptedAsync()
    {
        EncryptionPair pair = await EncryptionPair.CreateAsync().ConfigureAwait(false);

        return new Operation(
            () => pair.MakeAsync(GoodToken.s_lifetime),
            async () => await pair
                .ProveAsync(await pair.MakeAsync(GoodToken.s_lifetime).ConfigureAwait(false))
                .ConfigureAwait(false));
    }

    /// <summary>
    /// The signature of the stand-in is not one of this token, so the proof compares what the token says with a token of a
    /// local key that has the same key ID.
    /// </summary>
    private static async Task<Operation> SignThroughOpenBaoAsync()
    {
        OpenBaoSigningKey key = new StandInOpenBao().NewSigningKey();
        TokenCreator creator = LibrarySide.NewCreator(key);
        string keyId = new JsonWebKey(await key.ExportPublicJwkAsync().ConfigureAwait(false)).Kid;
        TokenCreator local = LibrarySide.NewCreator(
            SigningKey.FromECDsa(ECDsa.Create(ECCurve.NamedCurves.nistP384), keyId: keyId));
        Func<TokenCreator, Task<string>> makeAsync =
            maker => maker.CreateSignedAsync(LibrarySide.Describe(GoodToken.s_lifetime));

        return new Operation(
            () => makeAsync(creator),
            async () => SameResult.OfMaking(
                await makeAsync(creator).ConfigureAwait(false),
                await makeAsync(local).ConfigureAwait(false)));
    }

    private static async Task<Operation> CheckProofAsync()
    {
        DPoPRequests requests = await DPoPRequests.CreateAsync().ConfigureAwait(false);

        return new Operation(requests.SignInAsync, requests.ProveAsync) { Prepare = requests.MakeProofs };
    }

    private static Operation NewCheck(TokenValidator validator, TokenValidationParameters parameters, string token) => new(
        () => LibrarySide.CheckAsync(validator, token),
        () => SameResult.OfCheckingAsync(validator, parameters, token))
    {
        RunMicrosoft = () => MicrosoftSide.CheckAsync(parameters, token),
    };
}
