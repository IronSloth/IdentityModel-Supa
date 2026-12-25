using System;
using System.Diagnostics;
using System.Threading;
using System.Threading.Tasks;
using AwesomeAssertions;
using ValhallaTech.Security.IdentityModel.IntegrationTests.Support;
using Xunit;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests;

/// <summary>Runs the Node helper's own checks as part of this test run.</summary>
public class InteropHelperTests
{
    /// <summary>The checks in <c>test/interop</c> pass, and cover enough of the helper.</summary>
    [Fact]
    public async Task Should_ExitWithZero_When_TheNodeHelperChecksItself()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(3));
        using Process checks = NodeHelper.StartNode("node_modules/vitest/vitest.mjs", "run", "--coverage");
        try
        {
            checks.StandardInput.Close();
            string output = await checks.StandardOutput.ReadToEndAsync(timeout.Token);
            await checks.WaitForExitAsync(timeout.Token);

            checks.ExitCode.Should().Be(0, "the checks printed: {0}", output);
        }
        finally
        {
            checks.Kill(entireProcessTree: true);
        }
    }
}
