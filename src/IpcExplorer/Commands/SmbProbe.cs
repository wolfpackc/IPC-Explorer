using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace IpcExplorer.Commands;

/// <summary>
/// Pruebas de protocolo SMB construidas a mano, byte a byte, contra ESTE equipo
/// (127.0.0.1 o ::1). Solo se envía el primer mensaje de la conversación (NEGOTIATE) y se
/// lee la respuesta: no hay autenticación ni se abre ningún recurso. Es lo mismo que hacen
/// "nmap --script smb-protocols" o las comprobaciones de SMB1 de los escáneres de parches.
///
/// Transporte (SMB directo sobre TCP 445, MS-SMB2 §2.1): cada mensaje va precedido de 4 bytes:
///   0x00 + longitud de 24 bits en big-endian.
/// </summary>
public static class SmbProbe
{
    public sealed class Smb2Result
    {
        public bool Responded { get; set; }
        public string Error { get; set; } = "";
        public ushort Dialect { get; set; }
        public ushort SecurityMode { get; set; }
        public uint Capabilities { get; set; }
        public Guid ServerGuid { get; set; }
        public uint MaxTransact { get; set; }
        public uint MaxRead { get; set; }
        public uint MaxWrite { get; set; }
        public DateTime? SystemTime { get; set; }
        public int SecurityBlobLength { get; set; }
        public List<string> Contexts { get; } = new();
        public uint NtStatus { get; set; }
        public byte[] Request { get; set; } = Array.Empty<byte>();
        public byte[] Response { get; set; } = Array.Empty<byte>();
    }

    public sealed class Smb1Result
    {
        public bool Accepted { get; set; }
        public string Verdict { get; set; } = "";
        public byte SecurityMode { get; set; }
        public uint Capabilities { get; set; }
        public byte[] Request { get; set; } = Array.Empty<byte>();
        public byte[] Response { get; set; } = Array.Empty<byte>();
    }

    private static readonly ushort[] OfferedDialects = { 0x0202, 0x0210, 0x0300, 0x0302, 0x0311 };

    public static string DialectName(ushort d) => d switch
    {
        0x0202 => "SMB 2.0.2", 0x0210 => "SMB 2.1", 0x0300 => "SMB 3.0", 0x0302 => "SMB 3.0.2",
        0x0311 => "SMB 3.1.1", 0x02FF => "SMB 2.??? (comodín)", _ => $"0x{d:X4}",
    };

    private static IPAddress Target(string target) =>
        target == "::1" ? IPAddress.IPv6Loopback : IPAddress.Loopback;   // solo loopback: nunca otro equipo

    // ---------------------------------------------------------------------------------------
    //  SMB2/3 NEGOTIATE (MS-SMB2 §2.2.3)
    // ---------------------------------------------------------------------------------------

    public static byte[] BuildSmb2Negotiate()
    {
        var msg = new List<byte>();

        // --- Cabecera SMB2 síncrona, 64 bytes (MS-SMB2 §2.2.1.2) ---
        msg.AddRange(new byte[] { 0xFE, (byte)'S', (byte)'M', (byte)'B' }); // ProtocolId
        msg.AddRange(U16(64));                 // StructureSize
        msg.AddRange(U16(0));                  // CreditCharge
        msg.AddRange(U32(0));                  // Status
        msg.AddRange(U16(0x0000));             // Command = NEGOTIATE
        msg.AddRange(U16(1));                  // CreditRequest
        msg.AddRange(U32(0));                  // Flags
        msg.AddRange(U32(0));                  // NextCommand
        msg.AddRange(U64(0));                  // MessageId
        msg.AddRange(U32(0));                  // Reserved (ProcessId)
        msg.AddRange(U32(0));                  // TreeId
        msg.AddRange(U64(0));                  // SessionId
        msg.AddRange(new byte[16]);            // Signature

        // --- Cuerpo NEGOTIATE (36 bytes fijos + dialectos + contextos) ---
        msg.AddRange(U16(36));                             // StructureSize
        msg.AddRange(U16((ushort)OfferedDialects.Length)); // DialectCount
        msg.AddRange(U16(0x0001));                         // SecurityMode: firma habilitada
        msg.AddRange(U16(0));                              // Reserved
        msg.AddRange(U32(0x7F));                           // Capabilities: DFS, LEASING, LARGE_MTU, MULTI_CHANNEL, PERSISTENT, DIR_LEASING, ENCRYPTION
        msg.AddRange(Guid.NewGuid().ToByteArray());        // ClientGuid
        int contextOffsetPos = msg.Count;
        msg.AddRange(U32(0));                              // NegotiateContextOffset (se rellena después)
        msg.AddRange(U16(3));                              // NegotiateContextCount
        msg.AddRange(U16(0));                              // Reserved2
        foreach (var d in OfferedDialects) msg.AddRange(U16(d));

        // Al ofrecer 3.1.1 hay que enviar contextos, alineados a 8 bytes desde la cabecera SMB2.
        Pad8(msg);
        WriteU32(msg, contextOffsetPos, (uint)msg.Count);

        // Contexto 1: SMB2_PREAUTH_INTEGRITY_CAPABILITIES (obligatorio en 3.1.1)
        var salt = RandomNumberGenerator.GetBytes(32);
        var preauth = new List<byte>();
        preauth.AddRange(U16(1));        // HashAlgorithmCount
        preauth.AddRange(U16(32));       // SaltLength
        preauth.AddRange(U16(0x0001));   // SHA-512
        preauth.AddRange(salt);
        AddContext(msg, 0x0001, preauth);

        // Contexto 2: SMB2_ENCRYPTION_CAPABILITIES
        var enc = new List<byte>();
        enc.AddRange(U16(4));
        enc.AddRange(U16(0x0004));       // AES-256-GCM
        enc.AddRange(U16(0x0003));       // AES-256-CCM
        enc.AddRange(U16(0x0002));       // AES-128-GCM
        enc.AddRange(U16(0x0001));       // AES-128-CCM
        Pad8(msg);
        AddContext(msg, 0x0002, enc);

        // Contexto 3: SMB2_SIGNING_CAPABILITIES
        var sign = new List<byte>();
        sign.AddRange(U16(3));
        sign.AddRange(U16(0x0002));      // AES-GMAC
        sign.AddRange(U16(0x0001));      // AES-CMAC
        sign.AddRange(U16(0x0000));      // HMAC-SHA256
        Pad8(msg);
        AddContext(msg, 0x0008, sign);

        return Frame(msg);
    }

    public static Smb2Result NegotiateSmb2(string target, CancellationToken ct)
    {
        var result = new Smb2Result { Request = BuildSmb2Negotiate() };
        try
        {
            byte[] response = Exchange(Target(target), result.Request, ct);
            result.Response = response;
            ParseSmb2(response, result);
        }
        catch (Exception ex) { result.Error = ex.Message; }
        return result;
    }

    private static void ParseSmb2(byte[] r, Smb2Result result)
    {
        if (r.Length < 64 + 64 || r[0] != 0xFE || r[1] != 'S' || r[2] != 'M' || r[3] != 'B')
        {
            result.Error = "La respuesta no es un mensaje SMB2.";
            return;
        }
        result.Responded = true;
        result.NtStatus = BinaryPrimitives.ReadUInt32LittleEndian(r.AsSpan(8));
        if (result.NtStatus != 0) { result.Error = $"El servidor respondió NTSTATUS 0x{result.NtStatus:X8}"; return; }

        var b = r.AsSpan(64);  // cuerpo NEGOTIATE response (MS-SMB2 §2.2.4)
        result.SecurityMode = BinaryPrimitives.ReadUInt16LittleEndian(b[2..]);
        result.Dialect = BinaryPrimitives.ReadUInt16LittleEndian(b[4..]);
        ushort contextCount = BinaryPrimitives.ReadUInt16LittleEndian(b[6..]);
        result.ServerGuid = new Guid(b.Slice(8, 16));
        result.Capabilities = BinaryPrimitives.ReadUInt32LittleEndian(b[24..]);
        result.MaxTransact = BinaryPrimitives.ReadUInt32LittleEndian(b[28..]);
        result.MaxRead = BinaryPrimitives.ReadUInt32LittleEndian(b[32..]);
        result.MaxWrite = BinaryPrimitives.ReadUInt32LittleEndian(b[36..]);
        long ft = BinaryPrimitives.ReadInt64LittleEndian(b[40..]);
        if (ft > 0) result.SystemTime = DateTime.FromFileTimeUtc(ft).ToLocalTime();
        result.SecurityBlobLength = BinaryPrimitives.ReadUInt16LittleEndian(b[58..]);
        uint contextOffset = BinaryPrimitives.ReadUInt32LittleEndian(b[60..]);

        if (result.Dialect == 0x0311 && contextCount > 0 && contextOffset < r.Length)
        {
            int pos = (int)contextOffset;
            for (int i = 0; i < contextCount && pos + 8 <= r.Length; i++)
            {
                ushort type = BinaryPrimitives.ReadUInt16LittleEndian(r.AsSpan(pos));
                ushort len = BinaryPrimitives.ReadUInt16LittleEndian(r.AsSpan(pos + 2));
                var data = r.AsSpan(pos + 8, Math.Min(len, r.Length - pos - 8));
                result.Contexts.Add(DescribeContext(type, data));
                pos = (pos + 8 + len + 7) & ~7;
            }
        }
    }

    private static string DescribeContext(ushort type, ReadOnlySpan<byte> data)
    {
        byte[] d = data.ToArray();   // las funciones locales no pueden capturar spans
        ushort First(int offset) => d.Length >= offset + 2 ? BinaryPrimitives.ReadUInt16LittleEndian(d.AsSpan(offset)) : (ushort)0xFFFF;
        return type switch
        {
            0x0001 => $"Integridad previa a la autenticación: {(First(4) == 1 ? "SHA-512" : $"0x{First(4):X}")}",
            0x0002 => "Cifrado elegido: " + (First(2) switch
            {
                0 => "ninguno común", 1 => "AES-128-CCM", 2 => "AES-128-GCM", 3 => "AES-256-CCM", 4 => "AES-256-GCM", var x => $"0x{x:X}",
            }),
            0x0003 => "Compresión negociada",
            0x0007 => "Capacidades de transporte",
            0x0008 => "Firma elegida: " + (First(2) switch { 0 => "HMAC-SHA256", 1 => "AES-CMAC", 2 => "AES-GMAC", var x => $"0x{x:X}" }),
            _ => $"Contexto 0x{type:X4} ({d.Length} bytes)",
        };
    }

    // ---------------------------------------------------------------------------------------
    //  SMB1 NEGOTIATE (MS-CIFS §2.2.4.52) ofreciendo SOLO "NT LM 0.12"
    // ---------------------------------------------------------------------------------------

    public static byte[] BuildSmb1Negotiate()
    {
        var msg = new List<byte>();
        msg.AddRange(new byte[] { 0xFF, (byte)'S', (byte)'M', (byte)'B' }); // Protocol
        msg.Add(0x72);                     // Command = SMB_COM_NEGOTIATE
        msg.AddRange(U32(0));              // Status
        msg.Add(0x18);                     // Flags: CASE_INSENSITIVE | CANONICALIZED_PATHS
        msg.AddRange(U16(0xC001));         // Flags2: UNICODE | NT_STATUS | LONG_NAMES
        msg.AddRange(U16(0));              // PIDHigh
        msg.AddRange(new byte[8]);         // SecurityFeatures
        msg.AddRange(U16(0));              // Reserved
        msg.AddRange(U16(0xFFFF));         // TID
        msg.AddRange(U16(0xFEFF));         // PIDLow
        msg.AddRange(U16(0));              // UID
        msg.AddRange(U16(0));              // MID
        msg.Add(0);                        // WordCount = 0
        byte[] dialect = Encoding.ASCII.GetBytes("\x02NT LM 0.12\0");
        msg.AddRange(U16((ushort)dialect.Length));   // ByteCount
        msg.AddRange(dialect);
        return Frame(msg);
    }

    public static Smb1Result NegotiateSmb1(string target, CancellationToken ct)
    {
        var result = new Smb1Result { Request = BuildSmb1Negotiate() };
        try
        {
            byte[] r = Exchange(Target(target), result.Request, ct);
            result.Response = r;
            if (r.Length >= 37 && r[0] == 0xFF && r[1] == 'S' && r[4] == 0x72)
            {
                uint status = BinaryPrimitives.ReadUInt32LittleEndian(r.AsSpan(5));
                ushort dialectIndex = BinaryPrimitives.ReadUInt16LittleEndian(r.AsSpan(33));
                if (status == 0 && dialectIndex == 0)
                {
                    result.Accepted = true;
                    result.SecurityMode = r[35];
                    if (r.Length >= 56) result.Capabilities = BinaryPrimitives.ReadUInt32LittleEndian(r.AsSpan(52));
                    result.Verdict = "El servidor ha aceptado el dialecto SMB1 \"NT LM 0.12\": SMB1 ESTÁ HABILITADO.";
                }
                else result.Verdict = $"El servidor respondió en SMB1 pero rechazó el dialecto (estado 0x{status:X8}, índice {dialectIndex}).";
            }
            else if (r.Length >= 4 && r[0] == 0xFE)
                result.Verdict = "El servidor contestó con SMB2: no acepta SMB1.";
            else
                result.Verdict = "Respuesta no reconocida.";
        }
        catch (InvalidDataException ex) { result.Verdict = "Respuesta no válida: " + ex.Message; }
        catch (IOException) { result.Verdict = "El servidor cerró la conexión sin responder: SMB1 está deshabilitado (comportamiento normal)."; }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionReset)
        { result.Verdict = "El servidor reinició la conexión: SMB1 está deshabilitado (comportamiento normal)."; }
        catch (Exception ex) { result.Verdict = "No se pudo completar la prueba: " + ex.Message; }
        return result;
    }

    // ---------------------------------------------------------------------------------------

    /// <summary>Conecta a [target]:445, envía un mensaje enmarcado y lee una respuesta completa.</summary>
    private static byte[] Exchange(IPAddress target, byte[] request, CancellationToken ct)
    {
        using var client = new TcpClient(target.AddressFamily);
        var connect = client.ConnectAsync(target, 445, ct).AsTask();
        if (!connect.Wait(3000, ct)) throw new TimeoutException("No hay respuesta en el puerto 445 (¿servicio Servidor detenido?)");
        connect.GetAwaiter().GetResult();

        using var stream = client.GetStream();
        stream.ReadTimeout = 5000;
        stream.WriteTimeout = 5000;
        stream.Write(request);

        byte[] header = ReadExactly(stream, 4);
        int length = (header[1] << 16) | (header[2] << 8) | header[3];
        if (length <= 0 || length > 1 << 20) throw new InvalidDataException($"Longitud de trama no válida: {length}");
        return ReadExactly(stream, length);
    }

    private static byte[] ReadExactly(NetworkStream s, int count)
    {
        var buffer = new byte[count];
        int read = 0;
        while (read < count)
        {
            int n = s.Read(buffer, read, count - read);
            if (n == 0) throw new IOException("Conexión cerrada por el servidor");
            read += n;
        }
        return buffer;
    }

    private static byte[] Frame(List<byte> smb)
    {
        var framed = new byte[smb.Count + 4];
        framed[0] = 0;
        framed[1] = (byte)(smb.Count >> 16);
        framed[2] = (byte)(smb.Count >> 8);
        framed[3] = (byte)smb.Count;
        smb.CopyTo(framed, 4);
        return framed;
    }

    private static void AddContext(List<byte> msg, ushort type, List<byte> data)
    {
        msg.AddRange(U16(type));
        msg.AddRange(U16((ushort)data.Count));
        msg.AddRange(U32(0));
        msg.AddRange(data);
    }

    private static void Pad8(List<byte> msg)
    {
        while (msg.Count % 8 != 0) msg.Add(0);
    }

    private static void WriteU32(List<byte> msg, int pos, uint value)
    {
        var bytes = U32(value);
        for (int i = 0; i < 4; i++) msg[pos + i] = bytes[i];
    }

    private static byte[] U16(ushort v) { var b = new byte[2]; BinaryPrimitives.WriteUInt16LittleEndian(b, v); return b; }
    private static byte[] U32(uint v) { var b = new byte[4]; BinaryPrimitives.WriteUInt32LittleEndian(b, v); return b; }
    private static byte[] U64(ulong v) { var b = new byte[8]; BinaryPrimitives.WriteUInt64LittleEndian(b, v); return b; }

    /// <summary>Volcado hexadecimal clásico (16 bytes por línea) para enseñar el paquete.</summary>
    public static string HexDump(byte[] data, int max = 512)
    {
        var sb = new StringBuilder();
        int n = Math.Min(data.Length, max);
        for (int i = 0; i < n; i += 16)
        {
            sb.Append(i.ToString("X4")).Append("  ");
            for (int j = 0; j < 16; j++)
                sb.Append(i + j < n ? data[i + j].ToString("X2") + " " : "   ");
            sb.Append(' ');
            for (int j = 0; j < 16 && i + j < n; j++)
            {
                byte c = data[i + j];
                sb.Append(c >= 32 && c < 127 ? (char)c : '.');
            }
            sb.AppendLine();
        }
        if (data.Length > max) sb.AppendLine($"… ({data.Length - max} bytes más)");
        return sb.ToString();
    }
}
