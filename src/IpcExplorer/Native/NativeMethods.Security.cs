using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace IpcExplorer.Native;

/// <summary>Seguridad de ficheros/recursos y pruebas de named pipes (advapi32 / kernel32).</summary>
internal static partial class NativeMethods
{
    public const int SE_FILE_OBJECT = 1;
    public const int OWNER_SECURITY_INFORMATION = 0x1;
    public const int GROUP_SECURITY_INFORMATION = 0x2;
    public const int DACL_SECURITY_INFORMATION = 0x4;
    public const int SDDL_REVISION_1 = 1;

    public const uint FILE_READ_ATTRIBUTES = 0x0080;
    public const uint SYNCHRONIZE = 0x00100000;
    public const uint FILE_SHARE_READ = 1;
    public const uint FILE_SHARE_WRITE = 2;
    public const uint OPEN_EXISTING = 3;

    /// <summary>GetNamedSecurityInfoW: SD de un fichero o carpeta (local o UNC) por su ruta.</summary>
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int GetNamedSecurityInfoW(string objectName, int objectType, int securityInfo,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr securityDescriptor);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(IntPtr securityDescriptor,
        int revision, int securityInformation, out IntPtr stringSecurityDescriptor, out uint length);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor,
        int revision, out IntPtr securityDescriptor, out uint size);

    [DllImport("kernel32.dll")]
    public static extern IntPtr LocalFree(IntPtr mem);

    /// <summary>
    /// WaitNamedPipeW: comprueba si un pipe tiene una instancia esperando cliente SIN conectarse.
    /// Devuelve false con ERROR_FILE_NOT_FOUND (no existe) o ERROR_SEM_TIMEOUT (todas ocupadas).
    /// </summary>
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static extern bool WaitNamedPipeW(string name, uint timeout);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern SafeFileHandle CreateFileW(string fileName, uint desiredAccess, uint shareMode,
        IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    /// <summary>Convierte un SD binario en SDDL; null si falla.</summary>
    public static string? SdToSddl(IntPtr sd)
    {
        if (sd == IntPtr.Zero) return null;
        if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, SDDL_REVISION_1,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                out IntPtr str, out _))
            return null;
        try { return Marshal.PtrToStringUni(str); }
        finally { LocalFree(str); }
    }
}
