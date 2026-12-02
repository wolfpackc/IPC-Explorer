using System.Runtime.InteropServices;

namespace IpcExplorer.Native;

/// <summary>
/// Runtime RPC (rpcrt4). RpcMgmtEpEltInq* consulta el endpoint mapper (epmapper, en RpcSs):
/// la tabla que traduce "interfaz RPC (UUID)" a "dónde escucha" (puerto ALPC ncalrpc,
/// pipe ncacn_np o puerto TCP ncacn_ip_tcp).
/// </summary>
internal static partial class NativeMethods
{
    public const int RPC_C_EP_ALL_ELTS = 0;
    public const int RPC_C_VERS_ALL = 1;
    public const int RPC_X_NO_MORE_ENTRIES = 1772;
    public const int RPC_S_OK = 0;

    [StructLayout(LayoutKind.Sequential)]
    public struct RPC_IF_ID
    {
        public Guid Uuid;
        public ushort VersMajor;
        public ushort VersMinor;
    }

    /// <summary>EpBinding = IntPtr.Zero → mapa de endpoints del equipo local.</summary>
    [DllImport("rpcrt4.dll")]
    public static extern int RpcMgmtEpEltInqBegin(IntPtr epBinding, int inquiryType, IntPtr ifId, int versOption,
        IntPtr objectUuid, out IntPtr inquiryContext);

    [DllImport("rpcrt4.dll", CharSet = CharSet.Unicode)]
    public static extern int RpcMgmtEpEltInqNextW(IntPtr inquiryContext, out RPC_IF_ID ifId, out IntPtr binding,
        out Guid objectUuid, out IntPtr annotation);

    [DllImport("rpcrt4.dll")]
    public static extern int RpcMgmtEpEltInqDone(ref IntPtr inquiryContext);

    [DllImport("rpcrt4.dll", CharSet = CharSet.Unicode)]
    public static extern int RpcBindingToStringBindingW(IntPtr binding, out IntPtr stringBinding);

    [DllImport("rpcrt4.dll", CharSet = CharSet.Unicode)]
    public static extern int RpcStringFreeW(ref IntPtr str);

    [DllImport("rpcrt4.dll")]
    public static extern int RpcBindingFree(ref IntPtr binding);
}
