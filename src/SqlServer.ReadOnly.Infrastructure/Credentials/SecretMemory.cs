namespace SqlServer.ReadOnly.Infrastructure.Credentials;

/// <summary>
/// Best-effort in-place wiping of secret material held in managed memory. .NET strings are
/// normally immutable, so a naive "clear a password string" attempt (reassigning the
/// variable to a new string, or calling <c>string.Empty</c>) does nothing to the original
/// plaintext — it just abandons the reference while the real bytes sit on the heap until GC.
/// This type uses `fixed` to pin the string's existing backing buffer and overwrite it in
/// place, which actually destroys the plaintext immediately. It is still best-effort: the
/// GC can have already relocated/copied the string before this call (e.g. during a prior
/// collection), string interning could mean other references exist, and nothing here
/// prevents the OS from having paged the memory to disk earlier. Treat this as raising the
/// bar, not eliminating the risk — see docs/SECURITY.md.
/// </summary>
public static class SecretMemory
{
    public static unsafe void Zero(string? secret)
    {
        if (string.IsNullOrEmpty(secret))
        {
            return;
        }

        fixed (char* p = secret)
        {
            for (var i = 0; i < secret.Length; i++)
            {
                p[i] = '\0';
            }
        }
    }

    public static void Zero(byte[]? bytes)
    {
        if (bytes is null)
        {
            return;
        }

        Array.Clear(bytes, 0, bytes.Length);
    }

    public static void Zero(char[]? chars)
    {
        if (chars is null)
        {
            return;
        }

        Array.Clear(chars, 0, chars.Length);
    }
}
