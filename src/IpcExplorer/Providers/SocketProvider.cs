using System.Net;
using System.Runtime.InteropServices;
using IpcExplorer.Core;
using IpcExplorer.Native;

namespace IpcExplorer.Providers;

/// <summary>
/// Pestaña 3 — sockets TCP y UDP (IPv4 e IPv6) con el proceso dueño.
/// API: GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL) y GetExtendedUdpTable(UDP_TABLE_OWNER_PID)
/// de iphlpapi.dll. Leen las tablas del controlador TCP/IP; no abren ningún socket.
/// </summary>
public sealed class SocketProvider : IIpcProvider
{
    public string Title => "Sockets";
    public bool HasTree => false;

    public IReadOnlyList<ColumnDef> Columns { get; } = new[]
    {
        new ColumnDef("Protocolo", 80),
        new ColumnDef("Local", 260),
        new ColumnDef("Remoto", 260),
        new ColumnDef("Estado", 110),
        new ColumnDef("PID", 60),
        new ColumnDef("Proceso", 200),
    };

    public sealed record SocketEntry(string Protocol, IPAddress LocalAddress, int LocalPort,
        IPAddress? RemoteAddress, int RemotePort, string State, int Pid);

    private static readonly string[] TcpStates =
    {
        "?", "CLOSED", "LISTEN", "SYN_SENT", "SYN_RCVD", "ESTABLISHED", "FIN_WAIT1",
        "FIN_WAIT2", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "TIME_WAIT", "DELETE_TCB",
    };

    public ProviderSnapshot Collect(CancellationToken ct)
    {
        var snap = new ProviderSnapshot();
        var all = ReadAll();
        int listen = 0;
        foreach (var s in all)
        {
            if (s.State == "LISTEN") listen++;
            string local = Format(s.LocalAddress, s.LocalPort);
            string remote = s.RemoteAddress is null || s.State == "LISTEN" ? "*" : Format(s.RemoteAddress, s.RemotePort);
            string proc = SystemContext.ProcessName(s.Pid);
            string key = $"{s.Protocol}|{local}|{remote}|{s.Pid}";
            snap.Rows.Add(new IpcRow(key, s.Protocol, local, remote, s.State, s.Pid.ToString(), proc)
            {
                Detail =
                    $"SOCKET {s.Protocol}\n{new string('─', 70)}\n" +
                    $"  Local   : {local}\n  Remoto  : {remote}\n  Estado  : {s.State}\n" +
                    $"  Dueño   : PID {s.Pid}  {proc}\n\n" +
                    "  Fuente  : " + (s.Protocol.StartsWith("TCP") ? "GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)" : "GetExtendedUdpTable(UDP_TABLE_OWNER_PID)") + "\n" +
                    "  Nota    : el PID es el del proceso que creó el socket; si el handle se heredó o\n" +
                    "            duplicó, quien lo usa ahora puede ser otro proceso.\n",
            });
        }
        snap.Status = $"{all.Count} endpoints · {listen} TCP en escucha";
        return snap;
    }

    private static string Format(IPAddress addr, int port) =>
        addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6 ? $"[{addr}]:{port}" : $"{addr}:{port}";

    /// <summary>Lee las cuatro tablas (TCPv4, TCPv6, UDPv4, UDPv6).</summary>
    public static List<SocketEntry> ReadAll()
    {
        var list = new List<SocketEntry>();
        ReadTable(true, NativeMethods.AF_INET, list);
        ReadTable(true, NativeMethods.AF_INET6, list);
        ReadTable(false, NativeMethods.AF_INET, list);
        ReadTable(false, NativeMethods.AF_INET6, list);
        return list;
    }

    /// <summary>El puerto llega en orden de red dentro de un DWORD: los dos primeros bytes son el puerto big-endian.</summary>
    private static int Port(IntPtr p, int offset) =>
        (Marshal.ReadByte(p, offset) << 8) | Marshal.ReadByte(p, offset + 1);

    private static IPAddress Addr(IntPtr p, int offset, int length, uint scope = 0)
    {
        var bytes = new byte[length];
        Marshal.Copy(p + offset, bytes, 0, length);
        return length == 16 ? new IPAddress(bytes, scope) : new IPAddress(bytes);
    }

    private static void ReadTable(bool tcp, int family, List<SocketEntry> output)
    {
        int size = 0;
        int cls = tcp ? NativeMethods.TCP_TABLE_OWNER_PID_ALL : NativeMethods.UDP_TABLE_OWNER_PID;

        // Patrón estándar: primera llamada con tamaño 0 para conocer el búfer necesario.
        // Se reintenta porque la tabla puede crecer entre las dos llamadas.
        for (int attempt = 0; attempt < 4; attempt++)
        {
            IntPtr buffer = size > 0 ? Marshal.AllocHGlobal(size) : IntPtr.Zero;
            try
            {
                int rc = tcp
                    ? NativeMethods.GetExtendedTcpTable(buffer, ref size, false, family, cls, 0)
                    : NativeMethods.GetExtendedUdpTable(buffer, ref size, false, family, cls, 0);
                if (rc == NativeMethods.ERROR_INSUFFICIENT_BUFFER) { size += 4096; continue; }
                if (rc != 0 || buffer == IntPtr.Zero) return;

                // Todas las tablas empiezan con DWORD dwNumEntries seguido de las filas.
                int count = Marshal.ReadInt32(buffer);
                IntPtr row = buffer + 4;
                bool v6 = family == NativeMethods.AF_INET6;
                string proto = (tcp ? "TCP" : "UDP") + (v6 ? "v6" : "v4");

                for (int i = 0; i < count; i++)
                {
                    if (tcp && !v6)
                    {
                        // MIB_TCPROW_OWNER_PID (24 bytes): state, localAddr, localPort, remoteAddr, remotePort, pid
                        int st = Marshal.ReadInt32(row, 0);
                        output.Add(new SocketEntry(proto, Addr(row, 4, 4), Port(row, 8), Addr(row, 12, 4), Port(row, 16),
                            StateName(st), Marshal.ReadInt32(row, 20)));
                        row += 24;
                    }
                    else if (tcp)
                    {
                        // MIB_TCP6ROW_OWNER_PID (56 bytes): localAddr[16], localScope, localPort,
                        // remoteAddr[16], remoteScope, remotePort, state, pid
                        int st = Marshal.ReadInt32(row, 48);
                        output.Add(new SocketEntry(proto,
                            Addr(row, 0, 16, (uint)Marshal.ReadInt32(row, 16)), Port(row, 20),
                            Addr(row, 24, 16, (uint)Marshal.ReadInt32(row, 40)), Port(row, 44),
                            StateName(st), Marshal.ReadInt32(row, 52)));
                        row += 56;
                    }
                    else if (!v6)
                    {
                        // MIB_UDPROW_OWNER_PID (12 bytes): localAddr, localPort, pid
                        output.Add(new SocketEntry(proto, Addr(row, 0, 4), Port(row, 4), null, 0, "—", Marshal.ReadInt32(row, 8)));
                        row += 12;
                    }
                    else
                    {
                        // MIB_UDP6ROW_OWNER_PID (28 bytes): localAddr[16], localScope, localPort, pid
                        output.Add(new SocketEntry(proto, Addr(row, 0, 16, (uint)Marshal.ReadInt32(row, 16)), Port(row, 20),
                            null, 0, "—", Marshal.ReadInt32(row, 24)));
                        row += 28;
                    }
                }
                return;
            }
            finally
            {
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            }
        }
    }

    private static string StateName(int state) => state > 0 && state < TcpStates.Length ? TcpStates[state] : "?";
}
