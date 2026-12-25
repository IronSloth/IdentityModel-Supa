using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Xml.Linq;

namespace ValhallaTech.Security.IdentityModel.Tests.Surface;

/// <summary>
/// The XML documentation file of one assembly. The test projects of both packages compile this file.
/// </summary>
internal sealed class XmlDocumentation
{
    private readonly Assembly _assembly;
    private readonly Dictionary<string, XElement> _entries;

    /// <summary>Reads the file that the build puts beside the assembly.</summary>
    internal XmlDocumentation(Assembly assembly)
    {
        _assembly = assembly;
        _entries = XDocument.Load(Path.ChangeExtension(assembly.Location, ".xml"))
            .Descendants("member")
            .ToDictionary(entry => entry.Attribute("name")?.Value ?? string.Empty);
    }

    /// <summary>Whether the file says anything about the member.</summary>
    internal bool HasEntry(MemberInfo member) => _entries.ContainsKey(IdOf(member));

    /// <summary>Whether the type or member has a summary, its own or an inherited one.</summary>
    internal bool IsDescribed(MemberInfo member)
    {
        if (!_entries.TryGetValue(IdOf(member), out XElement? entry))
        {
            return false;
        }

        if (entry.Element("summary") is XElement summary)
        {
            return summary.HasElements || !string.IsNullOrWhiteSpace(summary.Value);
        }

        return entry.Element("inheritdoc") is not null && OriginalsOf(member).Any(IsDescribedWhereItIsDeclared);
    }

    /// <summary>
    /// A member of another package has its description in that package, which this test does not judge.
    /// </summary>
    private bool IsDescribedWhereItIsDeclared(MemberInfo original) =>
        original.Module.Assembly != _assembly || IsDescribed(original);

    /// <summary>Lists what the type or member can inherit a description from.</summary>
    private static IEnumerable<MemberInfo> OriginalsOf(MemberInfo member) => member switch
    {
        Type type => [.. type.BaseType is Type baseType ? [baseType] : Type.EmptyTypes, .. type.GetInterfaces()],
        MethodInfo method when method.GetBaseDefinition() is MethodInfo original && original != method => [original],
        MethodInfo method => InterfaceMethodsOf(method),
        PropertyInfo property => property.GetAccessors(nonPublic: true)
            .SelectMany(OriginalsOf)
            .SelectMany(accessor => accessor.DeclaringType?.GetProperties() ?? [])
            .Where(original => original.Name == property.Name),
        _ => [],
    };

    private static IEnumerable<MethodInfo> InterfaceMethodsOf(MethodInfo method)
    {
        if (method.DeclaringType is not { IsInterface: false } type)
        {
            yield break;
        }

        foreach (InterfaceMapping map in type.GetInterfaces().Select(type.GetInterfaceMap))
        {
            int index = Array.IndexOf(map.TargetMethods, method);
            if (index >= 0)
            {
                yield return map.InterfaceMethods[index];
            }
        }
    }

    /// <summary>Writes the ID that the compiler gives a type or member in the file.</summary>
    private static string IdOf(MemberInfo member)
    {
        string owner = member.DeclaringType is null ? string.Empty : NameOf(member.DeclaringType);
        return member switch
        {
            Type type => $"T:{NameOf(type)}",
            ConstructorInfo constructor => $"M:{owner}.#ctor{ParametersOf(constructor)}",
            MethodInfo { IsGenericMethod: true } method =>
                $"M:{owner}.{method.Name}``{method.GetGenericArguments().Length}{ParametersOf(method)}",
            MethodInfo method => $"M:{owner}.{method.Name}{ParametersOf(method)}",
            PropertyInfo property => $"P:{owner}.{property.Name}",
            EventInfo item => $"E:{owner}.{item.Name}",
            _ => $"F:{owner}.{member.Name}",
        };
    }

    private static string ParametersOf(MethodBase method)
    {
        ParameterInfo[] parameters = method.GetParameters();
        return parameters.Length == 0
            ? string.Empty
            : $"({string.Join(',', parameters.Select(parameter => NameInSignature(parameter.ParameterType)))})";
    }

    private static string NameInSignature(Type type)
    {
        if (type.GetElementType() is Type element)
        {
            return NameInSignature(element) + (type.IsByRef ? "@" : "[]");
        }

        if (type.IsGenericParameter)
        {
            return (type.DeclaringMethod is null ? "`" : "``") + type.GenericParameterPosition;
        }

        if (!type.IsGenericType)
        {
            return NameOf(type);
        }

        string arguments = string.Join(',', type.GetGenericArguments().Select(NameInSignature));
        return $"{NameOf(type.GetGenericTypeDefinition()).Split('`')[0]}{{{arguments}}}";
    }

    private static string NameOf(Type type) => (type.FullName ?? $"{type.Namespace}.{type.Name}").Replace('+', '.');
}
