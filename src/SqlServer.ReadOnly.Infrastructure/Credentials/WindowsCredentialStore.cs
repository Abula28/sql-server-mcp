using System.Runtime.InteropServices;
using SqlServer.ReadOnly.Core.Security;

namespace SqlServer.ReadOnly.Infrastructure.Credentials;

/// <summary>
/// Thin P/Invoke wrapper over the Windows Credential Manager (wincred.h). Secrets are
/// encrypted at rest by Windows under the current user's profile (DPAPI) and are never
/// written to disk, environment variables, or configuration files by this application.
/// Both the MCP server (read-only) and the Setup utility (read/write) use this type; the
/// Setup utility is the only one that ever writes.
/// </summary>
public sealed class WindowsCredentialStore
{
    private const int CRED_TYPE_GENERIC = 1;
    private const int CRED_PERSIST_LOCAL_MACHINE = 2;
    private const int ERROR_NOT_FOUND = 1168;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CREDENTIAL
    {
        public int Flags;
        public int Type;
        public string TargetName;
        public string? Comment;
        public long LastWritten;
        public int CredentialBlobSize;
        public IntPtr CredentialBlob;
        public int Persist;
        public int AttributeCount;
        public IntPtr Attributes;
        public string? TargetAlias;
        public string? UserName;
    }

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredReadW(string target, int type, int reservedFlag, out IntPtr credentialPtr);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredWriteW(ref CREDENTIAL credential, int flags);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CredDeleteW(string target, int type, int flags);

    [DllImport("advapi32.dll")]
    private static extern void CredFree(IntPtr buffer);

    private static string TargetFor(string credentialKey) => $"SqlServer.ReadOnly.Mcp:{credentialKey}";

    /// <summary>
    /// Reads a previously provisioned credential. Returns null if nothing is provisioned
    /// under this key (ERROR_NOT_FOUND) — callers must treat that as "not configured", never
    /// substitute a default. Throws <see cref="CredentialStoreAccessException"/> (carrying
    /// only the Win32 error code, never a message) if the read failed for any OTHER reason —
    /// e.g. the credential subsystem itself rejected the call — which is a distinct failure
    /// mode from "nothing is there" and should be diagnosed differently.
    /// </summary>
    public (string UserName, string Password)? TryRead(string credentialKey)
    {
        var target = TargetFor(credentialKey);
        if (!CredReadW(target, CRED_TYPE_GENERIC, 0, out var ptr))
        {
            var error = Marshal.GetLastWin32Error();
            if (error == ERROR_NOT_FOUND)
            {
                return null;
            }

            throw new CredentialStoreAccessException(error);
        }

        byte[]? passwordBytes = null;
        try
        {
            var cred = Marshal.PtrToStructure<CREDENTIAL>(ptr);
            passwordBytes = new byte[cred.CredentialBlobSize];
            if (cred.CredentialBlobSize > 0 && cred.CredentialBlob != IntPtr.Zero)
            {
                Marshal.Copy(cred.CredentialBlob, passwordBytes, 0, cred.CredentialBlobSize);
            }

            var password = System.Text.Encoding.Unicode.GetString(passwordBytes);
            var userName = cred.UserName ?? string.Empty;
            return (userName, password);
        }
        finally
        {
            // CredFree releases Windows' own copy of the blob; this clears OUR managed copy
            // of it (passwordBytes) so there isn't an extra, unnecessary plaintext copy
            // sitting on the managed heap beyond the returned string itself.
            if (passwordBytes is not null)
            {
                Array.Clear(passwordBytes, 0, passwordBytes.Length);
            }

            CredFree(ptr);
        }
    }

    /// <summary>
    /// Writes (or overwrites) a credential. Only ever called by the manual Setup utility —
    /// the MCP server process never calls this method.
    /// </summary>
    public void Write(string credentialKey, string userName, string password)
    {
        var target = TargetFor(credentialKey);
        var passwordBytes = System.Text.Encoding.Unicode.GetBytes(password);
        var blobPtr = Marshal.AllocHGlobal(passwordBytes.Length);
        try
        {
            Marshal.Copy(passwordBytes, 0, blobPtr, passwordBytes.Length);

            var cred = new CREDENTIAL
            {
                Flags = 0,
                Type = CRED_TYPE_GENERIC,
                TargetName = target,
                Comment = "SqlServer.ReadOnly.Mcp managed credential",
                CredentialBlobSize = passwordBytes.Length,
                CredentialBlob = blobPtr,
                Persist = CRED_PERSIST_LOCAL_MACHINE,
                UserName = userName,
            };

            if (!CredWriteW(ref cred, 0))
            {
                throw new InvalidOperationException($"Failed to write credential to Windows Credential Manager (Win32 error {Marshal.GetLastWin32Error()}).");
            }
        }
        finally
        {
            // Zero the unmanaged buffer BEFORE freeing it. FreeHGlobal alone just marks the
            // block free for reuse — it does not clear its contents, so the plaintext
            // password would otherwise sit in the process heap until some unrelated
            // allocation happens to overwrite it.
            for (var i = 0; i < passwordBytes.Length; i++)
            {
                Marshal.WriteByte(blobPtr, i, 0);
            }

            Marshal.FreeHGlobal(blobPtr);
            Array.Clear(passwordBytes, 0, passwordBytes.Length);
        }
    }

    public bool Delete(string credentialKey)
        => CredDeleteW(TargetFor(credentialKey), CRED_TYPE_GENERIC, 0);
}
