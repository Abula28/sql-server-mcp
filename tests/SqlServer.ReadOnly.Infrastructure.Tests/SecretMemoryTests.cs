using SqlServer.ReadOnly.Infrastructure.Credentials;
using Xunit;

namespace SqlServer.ReadOnly.Infrastructure.Tests;

/// <summary>
/// Regression test for a Medium finding: the Setup utility's original cleanup code
/// (`password = new string('\0', password.Length);`) looked like it wiped the secret but
/// actually just abandoned the original string reference — the real plaintext stayed on the
/// heap untouched. SecretMemory.Zero fixes this by overwriting the EXISTING string's backing
/// buffer in place, which this test proves by observing mutation through the same reference.
/// </summary>
public class SecretMemoryTests
{
    [Fact]
    public void Zero_String_OverwritesExistingCharactersInPlace()
    {
        var secret = new string(['S', 'e', 'c', 'r', 'e', 't', '1', '!']);

        SecretMemory.Zero(secret);

        Assert.All(secret, c => Assert.Equal('\0', c));
    }

    [Fact]
    public void Zero_String_NullOrEmpty_DoesNotThrow()
    {
        SecretMemory.Zero((string?)null);
        SecretMemory.Zero(string.Empty);
    }

    [Fact]
    public void Zero_ByteArray_OverwritesAllBytes()
    {
        var bytes = new byte[] { 1, 2, 3, 4, 5 };

        SecretMemory.Zero(bytes);

        Assert.All(bytes, b => Assert.Equal(0, b));
    }

    [Fact]
    public void Zero_CharArray_OverwritesAllChars()
    {
        var chars = "password".ToCharArray();

        SecretMemory.Zero(chars);

        Assert.All(chars, c => Assert.Equal('\0', c));
    }

    [Fact]
    public void NaiveReassignment_DoesNotActuallyClearTheOriginalString()
    {
        // Documents exactly the bug that was fixed: reassigning a local variable to a new
        // string never touches the original plaintext. This test keeps a second reference to
        // the original string (something the buggy production code did not do, since it only
        // had the one variable) purely to prove the original instance is untouched by the
        // naive "clear" pattern.
        var original = new string(['P', 'a', 's', 's', 'w', 'o', 'r', 'd']);
        var stillReferenced = original;

        // This is the exact anti-pattern previously used in Setup/Program.cs.
#pragma warning disable IDE0059
        original = new string('\0', original.Length);
#pragma warning restore IDE0059

        Assert.Equal("Password", stillReferenced);
    }
}
