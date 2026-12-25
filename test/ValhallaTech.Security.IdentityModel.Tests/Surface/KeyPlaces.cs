using System;
using System.Collections.Generic;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.IdentityModel.Tokens;

namespace ValhallaTech.Security.IdentityModel.Tests.Surface;

/// <summary>
/// Lists the public properties and parameters of one package that hold a key, each with its exact type. The test projects
/// of both packages compile this file.
/// </summary>
internal static class KeyPlaces
{
    /// <summary>The kinds of key that .NET, Microsoft.IdentityModel and this library have.</summary>
    private static readonly Type[] s_keyTypes =
    [
        typeof(AsymmetricAlgorithm),
        typeof(ECDiffieHellmanPublicKey),
        typeof(MLDsa),
        typeof(SecurityKey),
        typeof(TokenKey),
    ];

    /// <summary>
    /// Lists every place whose type is or holds a key, and every place that the caller names, whatever its type is.
    /// </summary>
    /// <param name="surface">The package's public surface.</param>
    /// <param name="named">Places that must hold a key, such as <c>SigningKey.FromMLDsa: key</c>.</param>
    /// <returns>Each place with the full name of its type.</returns>
    internal static IReadOnlyDictionary<string, string> Find(PublicSurface surface, ICollection<string> named) =>
        surface.Members.Concat(surface.InheritedProperties)
            .SelectMany(PlacesOf)
            .Where(place => named.Contains(place.Name) || HoldsKey(place.Type))
            .ToDictionary(place => place.Name, place => FullNameOf(place.Type));

    private static IEnumerable<(string Name, Type Type)> PlacesOf(MemberInfo member) => member switch
    {
        PropertyInfo property => [($"{property.ReflectedType?.Name}.{property.Name}", property.PropertyType)],
        MethodBase method => method.GetParameters()
            .Select(parameter => ($"{method.DeclaringType?.Name}.{method.Name}: {parameter.Name}", parameter.ParameterType)),
        _ => [],
    };

    /// <summary>A public type of the library whose name ends in "Key" is a key too.</summary>
    private static bool HoldsKey(Type type) =>
        s_keyTypes.Any(type.IsAssignableTo)
        || (type.Assembly == typeof(TokenKey).Assembly && type.Name.EndsWith("Key", StringComparison.Ordinal))
        || (type.GetElementType() is Type element && HoldsKey(element))
        || type.GetGenericArguments().Any(HoldsKey);

    private static string FullNameOf(Type type) => type.IsGenericType
        ? $"{type.Namespace}.{type.Name.Split('`')[0]}<{string.Join(", ", type.GetGenericArguments().Select(FullNameOf))}>"
        : $"{type.Namespace}.{type.Name}";
}
