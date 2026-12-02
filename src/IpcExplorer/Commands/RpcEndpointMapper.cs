using System.Runtime.InteropServices;
using static IpcExplorer.Native.NativeMethods;

namespace IpcExplorer.Commands;

/// <summary>
/// Consulta el endpoint mapper local (servicio RpcSs). Cada entrada dice: "la interfaz RPC con
/// este UUID escucha en este endpoint". Así se descubre, por ejemplo, que srvsvc está en
/// \pipe\srvsvc o que lsass publica un puerto ALPC "LRPC-…" en \RPC Control.
/// </summary>
public static class RpcEndpointMapper
{
    public sealed record Endpoint(Guid Interface, string Version, string Protocol, string Address, string Endpoint_,
        string Annotation, string KnownName);

    /// <summary>Interfaces conocidas (MS-RPCE y protocolos de Windows documentados).</summary>
    public static readonly IReadOnlyDictionary<Guid, string> Known = new Dictionary<Guid, string>
    {
        [new Guid("4b324fc8-1670-01d3-1278-5a47bf6ee188")] = "srvsvc · servicio Servidor (MS-SRVS)",
        [new Guid("6bffd098-a112-3610-9833-46c3f87e345a")] = "wkssvc · Estación de trabajo (MS-WKST)",
        [new Guid("12345778-1234-abcd-ef00-0123456789ab")] = "lsarpc · LSA (MS-LSAD)",
        [new Guid("12345778-1234-abcd-ef00-0123456789ac")] = "samr · SAM (MS-SAMR)",
        [new Guid("12345678-1234-abcd-ef00-01234567cffb")] = "netlogon (MS-NRPC)",
        [new Guid("12345678-1234-abcd-ef00-0123456789ab")] = "spoolss · cola de impresión (MS-RPRN)",
        [new Guid("367abb81-9844-35f1-ad32-98f038001003")] = "svcctl · Service Control Manager (MS-SCMR)",
        [new Guid("338cd001-2244-31f1-aaaa-900038001003")] = "winreg · Registro remoto (MS-RRP)",
        [new Guid("82273fdc-e32a-18c3-3f78-827929dc23ea")] = "eventlog (MS-EVEN)",
        [new Guid("f6beaff7-1e19-4fbb-9f8f-b89e2018337c")] = "eventlog6 (MS-EVEN6)",
        [new Guid("86d35949-83c9-4044-b424-db363231fd0c")] = "ITaskSchedulerService (MS-TSCH)",
        [new Guid("1ff70682-0a51-30e8-076d-740be8cee98b")] = "atsvc · tareas programadas (MS-TSCH)",
        [new Guid("e1af8308-5d1f-11c9-91a4-08002b14a0fa")] = "epmapper · endpoint mapper",
        [new Guid("99fcfec4-5260-101b-bbcb-00aa0021347a")] = "IObjectExporter · DCOM (MS-DCOM)",
        [new Guid("4d9f4ab8-7d1c-11cf-861e-0020af6e7c57")] = "IActivation · DCOM",
        [new Guid("c681d488-d850-11d0-8c52-00c04fd90f7e")] = "efsrpc · EFS (MS-EFSR)",
        [new Guid("df1941c5-fe89-4e79-bf10-463657acf44d")] = "efsrpc · EFS (MS-EFSR)",
        [new Guid("e3514235-4b06-11d1-ab04-00c04fc2dcd2")] = "drsuapi · replicación AD (MS-DRSR)",
        [new Guid("3919286a-b10c-11d0-9ba8-00c04fd92ef5")] = "dssetup (MS-DSSP)",
        [new Guid("6b5bdd1e-528c-422c-af8c-a4079be4fe48")] = "Firewall remoto (MS-FASP)",
        [new Guid("894de0c0-0d55-11d3-a322-00c04fa321a1")] = "InitShutdown (MS-RSP)",
        [new Guid("d95afe70-a6d5-4259-822e-2c84da1ddb0d")] = "WindowsShutdown (MS-RSP)",
        [new Guid("76f03f96-cdfd-44fc-a22c-64950a001209")] = "IRemoteWinspool (MS-PAR)",
        [new Guid("50abc2a4-574d-40b3-9d66-ee4fd5fba076")] = "DNS Server (MS-DNSP)",
        [new Guid("4fc742e0-4a10-11cf-8273-00aa004ae673")] = "netdfs · DFS (MS-DFSNM)",
        [new Guid("8a885d04-1ceb-11c9-9fe8-08002b104860")] = "Sintaxis NDR (transfer syntax)",
    };

    public static List<Endpoint> Enumerate()
    {
        var list = new List<Endpoint>();
        // EpBinding = null → consulta el mapa de endpoints de este equipo.
        int rc = RpcMgmtEpEltInqBegin(IntPtr.Zero, RPC_C_EP_ALL_ELTS, IntPtr.Zero, RPC_C_VERS_ALL, IntPtr.Zero, out IntPtr ctx);
        if (rc != RPC_S_OK) throw new InvalidOperationException($"RpcMgmtEpEltInqBegin devolvió {rc}");
        try
        {
            while (true)
            {
                rc = RpcMgmtEpEltInqNextW(ctx, out var ifId, out IntPtr binding, out _, out IntPtr annotation);
                if (rc == RPC_X_NO_MORE_ENTRIES) break;
                if (rc != RPC_S_OK) throw new InvalidOperationException($"RpcMgmtEpEltInqNext devolvió {rc}");

                string bindingText = "";
                if (binding != IntPtr.Zero)
                {
                    if (RpcBindingToStringBindingW(binding, out IntPtr str) == RPC_S_OK)
                    {
                        bindingText = Marshal.PtrToStringUni(str) ?? "";
                        RpcStringFreeW(ref str);
                    }
                    RpcBindingFree(ref binding);
                }
                string note = "";
                if (annotation != IntPtr.Zero)
                {
                    note = Marshal.PtrToStringUni(annotation) ?? "";
                    RpcStringFreeW(ref annotation);
                }

                // Formato de string binding: protseq:address[endpoint,opciones]
                string protocol = bindingText, address = "", endpoint = "";
                int colon = bindingText.IndexOf(':');
                if (colon > 0)
                {
                    protocol = bindingText[..colon];
                    string rest = bindingText[(colon + 1)..];
                    int bracket = rest.IndexOf('[');
                    address = bracket >= 0 ? rest[..bracket] : rest;
                    if (bracket >= 0) endpoint = rest[(bracket + 1)..].TrimEnd(']').Split(',')[0];
                }

                list.Add(new Endpoint(ifId.Uuid, $"{ifId.VersMajor}.{ifId.VersMinor}", protocol, address, endpoint, note,
                    Known.TryGetValue(ifId.Uuid, out var known) ? known : ""));
            }
        }
        finally { RpcMgmtEpEltInqDone(ref ctx); }
        return list;
    }

    public static string ProtocolText(string protseq) => protseq switch
    {
        "ncalrpc" => "ALPC local",
        "ncacn_np" => "Named pipe (SMB)",
        "ncacn_ip_tcp" => "TCP",
        "ncacn_http" => "RPC sobre HTTP",
        "ncadg_ip_udp" => "UDP",
        "ncacn_hvsocket" => "Hyper-V socket",
        _ => protseq,
    };
}
