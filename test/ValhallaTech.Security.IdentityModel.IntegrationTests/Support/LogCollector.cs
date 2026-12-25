using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Linq;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace ValhallaTech.Security.IdentityModel.IntegrationTests.Support;

/// <summary>One log event.</summary>
/// <param name="Category">The logger's category.</param>
/// <param name="Level">The level.</param>
/// <param name="Text">The message, every value of the event, and the exception.</param>
internal sealed record LogEvent(string Category, LogLevel Level, string Text);

/// <summary>Collects every log event of an app, at every level.</summary>
internal sealed class LogCollector : ILoggerProvider
{
    private readonly ConcurrentQueue<LogEvent> _events = new();

    /// <summary>The events so far.</summary>
    public IReadOnlyCollection<LogEvent> Events => _events;

    /// <summary>The events so far that the AspNetCore package wrote.</summary>
    public IEnumerable<LogEvent> PackageEvents => _events.Where(
        entry => entry.Category.StartsWith("ValhallaTech.Security.IdentityModel.AspNetCore.", StringComparison.Ordinal));

    /// <summary>Makes an app send its log here.</summary>
    public void AddTo(IServiceCollection services) =>
        services.AddLogging(logging => logging.SetMinimumLevel(LogLevel.Trace).AddProvider(this));

    /// <inheritdoc/>
    public ILogger CreateLogger(string categoryName) => new Logger(categoryName, _events);

    /// <inheritdoc/>
    public void Dispose()
    {
        // Nothing to release.
    }

    private sealed class Logger(string category, ConcurrentQueue<LogEvent> events) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            string values = state is IEnumerable<KeyValuePair<string, object?>> pairs ? string.Join(' ', pairs) : string.Empty;
            events.Enqueue(new LogEvent(category, logLevel, $"{formatter(state, exception)} {values} {exception}"));
        }
    }
}
