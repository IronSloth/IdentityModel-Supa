using System;
using System.Collections.Generic;
using System.Linq;
using System.Linq.Expressions;
using System.Reflection;
using System.Threading.Tasks;
using Microsoft.IdentityModel.Tokens;
using Moq;

namespace ValhallaTech.Security.IdentityModel.Tests.Surface;

/// <summary>
/// Calls public constructors and methods with null for one parameter at a time, and with good values for the others. The
/// test projects of both packages compile this file.
/// </summary>
/// <param name="samples">Good values for the types that this class cannot make by itself.</param>
/// <param name="typeArgument">The type to use for the type parameter of a generic class.</param>
internal sealed class NullArguments(IReadOnlyDictionary<Type, Func<object>> samples, Type typeArgument) : IDisposable
{
    private readonly List<IDisposable> _made = [];

    /// <summary>Disposes every value that a call needed.</summary>
    public void Dispose() => _made.ForEach(value => value.Dispose());

    /// <summary>
    /// Calls every public constructor and method once for each parameter that does not allow null. Members without a body
    /// cannot be called, so they are left out.
    /// </summary>
    /// <returns>One line for each call that did not end in the right error.</returns>
    internal async Task<IReadOnlyList<string>> FindMistakesAsync(IEnumerable<MemberInfo> members)
    {
        var context = new NullabilityInfoContext();
        var mistakes = new List<string>();
        foreach (MethodBase method in members.OfType<MethodBase>().Where(method => method.IsPublic && !method.IsAbstract))
        {
            foreach (ParameterInfo parameter in method.GetParameters().Where(item => ForbidsNull(item, context)))
            {
                string outcome = await CallWithNullAsync(method, parameter);
                string expected = method.Name.StartsWith("Try", StringComparison.Ordinal)
                    ? "returned False"
                    : $"{nameof(ArgumentNullException)} for {parameter.Name}";
                if (outcome != expected)
                {
                    mistakes.Add($"{PublicSurface.NameOf(method)} with null for {parameter.Name}: {outcome}");
                }
            }
        }

        return mistakes;
    }

    private static bool ForbidsNull(ParameterInfo parameter, NullabilityInfoContext context) =>
        !parameter.IsOut
        && !parameter.ParameterType.IsValueType
        && context.Create(parameter).WriteState != NullabilityState.Nullable;

    private async Task<string> CallWithNullAsync(MethodBase method, ParameterInfo parameter)
    {
        MethodBase callable = Close(method);
        object? target = callable is ConstructorInfo || callable.IsStatic ? null : MakeSample(callable.DeclaringType!);
        object?[] arguments =
            [.. callable.GetParameters().Select(item => item.Position == parameter.Position ? null : ArgumentFor(item))];

        try
        {
            object? result = callable is ConstructorInfo constructor
                ? constructor.Invoke(BindingFlags.DoNotWrapExceptions, binder: null, arguments, culture: null)
                : callable.Invoke(target, BindingFlags.DoNotWrapExceptions, binder: null, arguments, culture: null);
            return $"returned {await WaitForAsync(result) ?? "null"}";
        }
        catch (ArgumentNullException error)
        {
            return $"{nameof(ArgumentNullException)} for {error.ParamName}";
        }
        catch (Exception error)
        {
            // Any other error is a mistake of the member under test, and the caller reports it.
            return error.GetType().Name;
        }
    }

    /// <summary>Gives a member of a generic class a real type to work with.</summary>
    private MethodBase Close(MethodBase method)
    {
        // Every method in this list has a declaring type.
        Type type = method.DeclaringType!;
        return type.IsGenericTypeDefinition
            ? MethodBase.GetMethodFromHandle(method.MethodHandle, type.MakeGenericType(typeArgument).TypeHandle)!
            : method;
    }

    private static async Task<object?> WaitForAsync(object? result)
    {
        // A ValueTask of any type gives a Task.
        if ((result as Task ?? result?.GetType().GetMethod("AsTask")?.Invoke(result, null)) is not Task task)
        {
            return result;
        }

        await task;
        return task.GetType().GetProperty("Result")?.GetValue(task);
    }

    private object? ArgumentFor(ParameterInfo parameter)
    {
        if (parameter.HasDefaultValue && (parameter.DefaultValue is not null || !parameter.ParameterType.IsValueType))
        {
            return parameter.DefaultValue;
        }

        if (parameter.ParameterType == typeof(string))
        {
            return parameter.Name == "algorithm" ? "RS256" : "text";
        }

        return MakeSample(parameter.ParameterType);
    }

    private object MakeSample(Type type)
    {
        object sample = samples.TryGetValue(type, out Func<object>? make) ? make() : MakeUnknown(type);
        if (sample is IDisposable disposable)
        {
            _made.Add(disposable);
        }

        return sample;
    }

    /// <summary>
    /// Makes a value through a static method of the type, such as <c>Generate</c>, or through its shortest constructor. A
    /// type with neither gets a mock.
    /// </summary>
    private object MakeUnknown(Type type)
    {
        if (type.IsValueType)
        {
            return Activator.CreateInstance(type)!;
        }

        if (type.IsSubclassOf(typeof(Delegate)))
        {
            MethodInfo invoke = type.GetMethod("Invoke")!;
            IEnumerable<ParameterExpression> parameters =
                invoke.GetParameters().Select(parameter => Expression.Parameter(parameter.ParameterType));
            return Expression.Lambda(type, Expression.Default(invoke.ReturnType), parameters).Compile();
        }

        // A JSON Web Key is the last choice, because each type needs another kind of it.
        MethodBase? maker = type.GetMethods(BindingFlags.Public | BindingFlags.Static)
            .Where(method => method.ReturnType == type && !method.IsSpecialName)
            .Concat<MethodBase>(type.IsAbstract ? [] : type.GetConstructors())
            .OrderBy(method => method.GetParameters().Any(parameter => parameter.ParameterType == typeof(JsonWebKey)))
            .ThenBy(method => method.GetParameters().Length)
            .FirstOrDefault();
        if (maker is not null)
        {
            object?[] arguments = [.. maker.GetParameters().Select(ArgumentFor)];
            return maker is ConstructorInfo constructor ? constructor.Invoke(arguments) : maker.Invoke(null, arguments)!;
        }

        return ((Mock)Activator.CreateInstance(typeof(Mock<>).MakeGenericType(type))!).Object;
    }
}
