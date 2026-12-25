using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.CompilerServices;
using System.Security;
using System.Text;

namespace ValhallaTech.Security.IdentityModel.Tests.Surface;

/// <summary>
/// Lists what an app can see of one package: its public types, the public and protected members that they declare, and the
/// properties that they inherit from other assemblies. The test projects of both packages compile this file.
/// </summary>
internal sealed class PublicSurface
{
    private const BindingFlags All =
        BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static;

    /// <summary>
    /// What text and bytes consist of, and the types that hold them without saying so in an element or a type argument.
    /// </summary>
    private static readonly Type[] s_textAndBytes =
    [
        typeof(char),
        typeof(byte),
        typeof(string),
        typeof(IEnumerable<char>),
        typeof(IEnumerable<byte>),
        typeof(IEnumerable<string>),
        typeof(StringBuilder),
        typeof(SecureString),
        typeof(Stream),
        typeof(TextReader),
    ];

    /// <summary>Lists the package's surface.</summary>
    /// <param name="assembly">The package's assembly, with its XML documentation file beside it.</param>
    internal PublicSurface(Assembly assembly)
    {
        Documentation = new XmlDocumentation(assembly);
        Types = assembly.GetExportedTypes();
        Members = [.. Types.SelectMany(type => IsDelegate(type) ? [type] : MembersOf(type))];
        InheritedProperties =
        [
            .. Types.Where(type => !IsDelegate(type))
                .SelectMany(type => type.GetProperties(All | BindingFlags.FlattenHierarchy))
                .Where(property => property.Module.Assembly != assembly && IsVisible(property)),
        ];
    }

    /// <summary>The descriptions of the package.</summary>
    internal XmlDocumentation Documentation { get; }

    /// <summary>The public types.</summary>
    internal IReadOnlyList<Type> Types { get; }

    /// <summary>
    /// The public and protected members that the source declares, and the public delegates. Accessors are left out, because
    /// their property or event is listed.
    /// </summary>
    internal IReadOnlyList<MemberInfo> Members { get; }

    /// <summary>
    /// The public and protected properties that a type of the package inherits from a class outside it. Those from a class
    /// of the package itself are members of that class.
    /// </summary>
    internal IReadOnlyList<PropertyInfo> InheritedProperties { get; }

    /// <summary>
    /// Writes a member with the types of its parameters, such as <c>SigningKey.FromMLDsa(MLDsa key, String keyId)</c>. A
    /// constructor has the name of its type. An inherited property also has the class that it comes from, such as
    /// <c>TokenAuthenticationOptions.Issuer (from TokenValidatorOptions)</c>.
    /// </summary>
    internal static string NameOf(MemberInfo member) => member switch
    {
        Type type => $"{TypeName(type)}({ParametersOf(InvokeOf(type))})",
        ConstructorInfo constructor => $"{TypeName(member.DeclaringType)}({ParametersOf(constructor)})",
        MethodInfo method => $"{TypeName(member.DeclaringType)}.{method.Name}({ParametersOf(method)})",
        _ when member.ReflectedType != member.DeclaringType =>
            $"{TypeName(member.ReflectedType)}.{member.Name} (from {TypeName(member.DeclaringType)})",
        _ => $"{TypeName(member.DeclaringType)}.{member.Name}",
    };

    /// <summary>
    /// Writes the names of all members and inherited properties. An override is left out, because it adds nothing that an
    /// app could not already use. A property that replaces one from outside the package stays in the list.
    /// </summary>
    internal IEnumerable<string> MemberNames() =>
        Members.Where(member => !IsOverride(member)).Concat(InheritedProperties).Select(NameOf);

    /// <summary>
    /// Lists every place where the package takes text or raw bytes: parameters, what an app's delegate returns, properties
    /// that can be set, and collections that can be filled. A parameter follows its member, such as
    /// <c>SigningKey.FromMLDsa(MLDsa key, String keyId): keyId</c>.
    /// </summary>
    internal IEnumerable<string> PlacesThatTakeTextOrBytes()
    {
        foreach (MemberInfo member in Members.Concat(InheritedProperties))
        {
            if ((member is Type type ? InvokeOf(type) : member) is MethodBase method)
            {
                foreach (ParameterInfo parameter in method.GetParameters().Where(item => HoldsTextOrBytes(item.ParameterType)))
                {
                    yield return $"{NameOf(member)}: {parameter.Name}";
                }

                if (member is Type && method is MethodInfo invoke && HoldsTextOrBytes(invoke.ReturnType))
                {
                    yield return $"{NameOf(member)}: return value";
                }
            }
            else if (member is PropertyInfo property && CanTakeValues(property) && HoldsTextOrBytes(property.PropertyType))
            {
                yield return NameOf(member);
            }
            else if (member is FieldInfo { IsLiteral: false } field && HoldsTextOrBytes(field.FieldType))
            {
                yield return NameOf(member);
            }
        }
    }

    /// <summary>Lists the members in which the compiler recorded nothing about null for some type.</summary>
    internal IEnumerable<string> MembersWithUnknownNulls()
    {
        var context = new NullabilityInfoContext();
        return Members.Where(member => NullabilityOf(member, context).Any(HasUnknownNulls)).Select(NameOf);
    }

    private static IEnumerable<NullabilityInfo> NullabilityOf(MemberInfo member, NullabilityInfoContext context) =>
        member switch
        {
            Type type => NullabilityOf(InvokeOf(type), context),
            MethodInfo method when method.ReturnType != typeof(void) =>
                [context.Create(method.ReturnParameter), .. method.GetParameters().Select(context.Create)],
            MethodBase method => method.GetParameters().Select(context.Create),
            PropertyInfo property => [context.Create(property)],
            FieldInfo field => [context.Create(field)],
            EventInfo item => [context.Create(item)],
            _ => [],
        };

    private static bool HasUnknownNulls(NullabilityInfo info) =>
        (!info.Type.IsValueType && info.ReadState == NullabilityState.Unknown && info.WriteState == NullabilityState.Unknown)
        || (info.ElementType is not null && HasUnknownNulls(info.ElementType))
        || info.GenericTypeArguments.Any(HasUnknownNulls);

    private static bool HoldsTextOrBytes(Type type) =>
        s_textAndBytes.Any(type.IsAssignableTo)
        || (type.HasElementType && type.GetElementType() is Type element && HoldsTextOrBytes(element))
        || (type.IsGenericType && type.GetGenericArguments().Any(HoldsTextOrBytes));

    private static bool CanTakeValues(PropertyInfo property) =>
        (property.SetMethod is MethodInfo setter && IsVisible(setter))
        || (property.PropertyType != typeof(string)
            && property.PropertyType.IsAssignableTo(typeof(System.Collections.IEnumerable)));

    private static bool IsOverride(MemberInfo member) => member switch
    {
        MethodInfo method => method.GetBaseDefinition() != method,
        PropertyInfo property => property.GetAccessors(nonPublic: true)
            .Any(accessor => IsOverride(accessor) && accessor.GetBaseDefinition().Module == accessor.Module),
        _ => false,
    };

    private static bool IsDelegate(Type type) => type.IsSubclassOf(typeof(Delegate));

    /// <summary>Gives the method that says what a delegate takes and returns. Every delegate has it.</summary>
    private static MethodInfo InvokeOf(Type type) => type.GetMethod(nameof(Action.Invoke))!;

    private static string ParametersOf(MethodBase method) => string.Join(
        ", ",
        method.GetParameters().Select(parameter => $"{TypeName(parameter.ParameterType)} {parameter.Name}"));

    /// <summary>Writes a type without its namespace, such as <c>IEnumerable&lt;TokenKey&gt;</c>.</summary>
    private static string TypeName(Type? type)
    {
        if (type?.GetElementType() is Type element)
        {
            // What follows the name of the element is "[]" for an array and "&" for a reference.
            return TypeName(element) + type.Name[element.Name.Length..];
        }

        return type is { IsGenericType: true }
            ? $"{type.Name.Split('`')[0]}<{string.Join(", ", type.GetGenericArguments().Select(TypeName))}>"
            : type?.Name ?? string.Empty;
    }

    private static bool IsVisible(MethodBase method) => method.IsPublic || method.IsFamily || method.IsFamilyOrAssembly;

    private static bool IsVisible(PropertyInfo property) => property.GetAccessors(nonPublic: true).Any(IsVisible);

    private IEnumerable<MemberInfo> MembersOf(Type type) =>
        type.GetMembers(All | BindingFlags.DeclaredOnly).Where(IsVisibleInSource);

    private bool IsVisibleInSource(MemberInfo member) => member switch
    {
        ConstructorInfo constructor => !constructor.IsStatic && IsVisible(constructor) && IsDeclaredInSource(constructor),
        MethodInfo method => IsVisible(method)
            && !method.IsDefined(typeof(CompilerGeneratedAttribute))
            && (!method.IsSpecialName || method.Name.StartsWith("op_", StringComparison.Ordinal)),
        PropertyInfo property => IsVisible(property),
        EventInfo item => item.AddMethod is MethodInfo adder && IsVisible(adder),
        FieldInfo field => !field.IsSpecialName && (field.IsPublic || field.IsFamily || field.IsFamilyOrAssembly),
        _ => false,
    };

    /// <summary>
    /// Tells a constructor in the source from the one that the compiler adds to a class without any. The compiler's own
    /// has no parameters and no entry in the documentation file. A constructor in the source always has an entry, because
    /// the build fails on a public or protected member without one (CS1591).
    /// </summary>
    private bool IsDeclaredInSource(ConstructorInfo constructor) =>
        constructor.GetParameters().Length > 0 || Documentation.HasEntry(constructor);
}
