using System;
using System.Reflection;
using AwesomeAssertions;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.Tests;

/// <summary>Tests of the core package's assembly as a whole.</summary>
public class PackageAssemblyTests
{
    /// <summary>The assembly that ships in the package is built on .NET 11, the only version it supports.</summary>
    [Fact]
    public void Should_ReferenceNet11_When_CoreAssemblyIsLoaded()
    {
        var assembly = Assembly.Load("ValhallaTech.Security.IdentityModel");

        AssemblyName[] references = assembly.GetReferencedAssemblies();

        references.Should().ContainSingle(reference => reference.Name == "System.Runtime")
            .Which.Version.Should().Be(new Version(11, 0, 0, 0));
    }
}
