using Microsoft.Extensions.Options;
using SqlServer.ReadOnly.Infrastructure.Configuration;

namespace SqlServer.ReadOnly.Infrastructure.Concurrency;

/// <summary>
/// Bounds how many database tool invocations may execute concurrently, so a burst of
/// requests from the MCP client cannot open an unbounded number of SQL connections.
/// </summary>
public sealed class RequestThrottle(IOptions<ServerRootOptions> options) : IDisposable
{
    private readonly SemaphoreSlim _semaphore = new(Math.Max(1, options.Value.MaxConcurrentRequests));

    public async Task<IDisposable> AcquireAsync(CancellationToken cancellationToken)
    {
        await _semaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
        return new Release(_semaphore);
    }

    public void Dispose() => _semaphore.Dispose();

    private sealed class Release(SemaphoreSlim semaphore) : IDisposable
    {
        private bool _disposed;

        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            semaphore.Release();
        }
    }
}
