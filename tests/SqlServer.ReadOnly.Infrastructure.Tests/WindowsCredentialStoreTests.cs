using SqlServer.ReadOnly.Infrastructure.Credentials;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Exercises the real Windows Credential Manager API using a disposable, uniquely-named test
/// key — never a real environment's credential key. Cleans up after itself.
/// </summary>
public class WindowsCredentialStoreTests : IDisposable
{
    private readonly string _testKey = $"test-{Guid.NewGuid():N}";
    private readonly WindowsCredentialStore _store = new();

    [Fact]
    public void TryRead_ReturnsNull_WhenNothingProvisioned()
    {
        Assert.Null(_store.TryRead(_testKey));
    }

    [Fact]
    public void WriteThenRead_RoundTripsFakeCredential()
    {
        _store.Write(_testKey, "synthetic-test-user", "synthetic-test-password-not-real");

        var result = _store.TryRead(_testKey);

        Assert.NotNull(result);
        Assert.Equal("synthetic-test-user", result.Value.UserName);
        Assert.Equal("synthetic-test-password-not-real", result.Value.Password);
    }

    [Theory]
    [InlineData("p@ss;w0rd=with&special'chars\"!<>")]
    [InlineData("unicode-pässwörd-日本語-🔒")]
    [InlineData("")]
    public void WriteThenRead_RoundTripsPasswordsWithSpecialCharacters(string password)
    {
        _store.Write(_testKey, "synthetic-test-user", password);

        var result = _store.TryRead(_testKey);

        Assert.NotNull(result);
        Assert.Equal(password, result.Value.Password);
    }

    [Fact]
    public void Delete_RemovesCredential()
    {
        _store.Write(_testKey, "synthetic-test-user", "synthetic-test-password-not-real");

        var deleted = _store.Delete(_testKey);

        Assert.True(deleted);
        Assert.Null(_store.TryRead(_testKey));
    }

    public void Dispose() => _store.Delete(_testKey);
}
