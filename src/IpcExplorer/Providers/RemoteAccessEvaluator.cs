using System.Text;
using IpcExplorer.Core;
using NtApiDotNet;

namespace IpcExplorer.Providers;

/// <summary>
/// Análisis ESTÁTICO de si un named pipe sería alcanzable por SMB (\\equipo\IPC$\pipe).
/// No se envía ni un solo paquete: se reproduce sobre el papel la decisión que tomarían
/// srv2.sys (política de sesión nula) y el SRM (SeAccessCheck del DACL del pipe contra el
/// token que LSASS construiría para un inicio de sesión de red).
/// </summary>
public static class RemoteAccessEvaluator
{
    public sealed record Result(Verdict Verdict, string Short, string Long);

    // SIDs conocidos que aparecen (o no) en un token de inicio de sesión de red.
    private const string Everyone = "S-1-1-0";
    private const string Network = "S-1-5-2";            // lo lleva TODO token creado por un logon de red
    private const string Anonymous = "S-1-5-7";
    private const string AuthUsers = "S-1-5-11";
    private const string BuiltinUsers = "S-1-5-32-545";
    private const string BuiltinAdmins = "S-1-5-32-544";

    private const uint FileReadData = 0x1, FileWriteData = 0x2;

    /// <summary>GENERIC_* -> derechos específicos de fichero (el GenericMapping del tipo File).</summary>
    private static uint MapGeneric(uint mask)
    {
        if ((mask & 0x80000000) != 0) mask |= 0x00120089;  // GENERIC_READ    -> FILE_GENERIC_READ
        if ((mask & 0x40000000) != 0) mask |= 0x00120116;  // GENERIC_WRITE   -> FILE_GENERIC_WRITE
        if ((mask & 0x20000000) != 0) mask |= 0x001200A0;  // GENERIC_EXECUTE -> FILE_GENERIC_EXECUTE
        if ((mask & 0x10000000) != 0) mask |= 0x001F01FF;  // GENERIC_ALL     -> FILE_ALL_ACCESS
        return mask & 0x0FFFFFFF;
    }

    /// <summary>
    /// Mini SeAccessCheck: recorre el DACL en orden; por cada bit pedido gana el primer ACE
    /// (permitir o denegar) cuyo SID esté en el token hipotético.
    /// </summary>
    private static (bool Granted, string Why) AccessCheck(SecurityDescriptor sd, HashSet<string> tokenSids, uint desired)
    {
        if (sd.Dacl is null || sd.Dacl.NullAcl)
            return (true, "DACL nula: acceso total para cualquiera");

        uint remaining = desired;
        foreach (var ace in sd.Dacl)
        {
            if (ace.IsInheritOnly) continue;
            if (ace.Type != AceType.Allowed && ace.Type != AceType.Denied) continue;
            string sid = ace.Sid.ToString();
            if (!tokenSids.Contains(sid)) continue;

            uint mask = MapGeneric(ace.Mask.Access);
            if (ace.Type == AceType.Denied)
            {
                if ((mask & remaining) != 0)
                    return (false, $"ACE de denegación para {SystemContext.SidName(ace.Sid)} ({sid}), máscara 0x{ace.Mask.Access:X}");
            }
            else
            {
                remaining &= ~mask;
                if (remaining == 0)
                    return (true, $"ACE de permiso para {SystemContext.SidName(ace.Sid)} ({sid}), máscara 0x{ace.Mask.Access:X}");
            }
        }
        return (false, "ningún ACE del DACL concede acceso a los SID de un token de red (solo a identidades locales)");
    }

    /// <summary>Lectura O escritura de datos: cualquiera de las dos basta para hablar con el servidor del pipe.</summary>
    private static (bool Granted, string Why) AnyDataAccess(SecurityDescriptor sd, HashSet<string> sids)
    {
        var read = AccessCheck(sd, sids, FileReadData);
        if (read.Granted) return read;
        var write = AccessCheck(sd, sids, FileWriteData);
        return write.Granted ? write : read;
    }

    public static Result Evaluate(string pipeName, SecurityDescriptor? sd, SmbPolicy policy)
    {
        var sb = new StringBuilder();

        // 1) Sin servicio Servidor no existe IPC$: nada es alcanzable por SMB.
        if (!policy.ServiceRunning)
        {
            string why = $"el servicio LanmanServer está {policy.ServiceState}: no hay servidor SMB que publique IPC$";
            return new Result(Verdict.Denied, "DENEGADO · " + why, "  Veredicto: DENEGADO\n  Motivo   : " + why + "\n");
        }

        // 2) Sin DACL legible no se puede razonar: se dice, no se inventa.
        if (sd is null)
        {
            string why = "no se pudo leer el DACL del pipe (" + SystemContext.Denied + " o sin instancia libre)";
            return new Result(Verdict.Unknown, "DESCONOCIDO · " + why, "  Veredicto: DESCONOCIDO\n  Motivo   : " + why + "\n");
        }

        // 3) Perfiles de token de red hipotéticos.
        var anonSids = new HashSet<string> { Anonymous, Network };
        if (policy.EveryoneIncludesAnonymous) anonSids.Add(Everyone);
        var userSids = new HashSet<string> { Everyone, AuthUsers, Network, BuiltinUsers };
        var adminSids = new HashSet<string>(userSids) { BuiltinAdmins };

        bool listed = policy.NullSessionPipes.Any(p => string.Equals(p, pipeName, StringComparison.OrdinalIgnoreCase));
        var anonDacl = AnyDataAccess(sd, anonSids);
        var user = AnyDataAccess(sd, userSids);
        var admin = AnyDataAccess(sd, adminSids);

        // La sesión nula tiene una puerta extra en el propio servidor SMB, anterior al DACL.
        bool anonGate = listed || !policy.RestrictNullSessAccess;
        bool anonOk = anonGate && anonDacl.Granted;
        string anonWhy = !anonGate
            ? "RestrictNullSessAccess=1 y el pipe no figura en NullSessionPipes"
            : !anonDacl.Granted
                ? (listed ? "figura en NullSessionPipes, pero " : "RestrictNullSessAccess=0, pero ") + anonDacl.Why
                : (listed ? "figura en NullSessionPipes y " : "RestrictNullSessAccess=0 y ") + anonDacl.Why;

        sb.AppendLine($"  Sesión nula (ANONYMOUS LOGON)   : {(anonOk ? "PERMITIDO" : "DENEGADO")} — {anonWhy}");
        sb.AppendLine($"  Usuario autenticado de red      : {(user.Granted ? "PERMITIDO" : "DENEGADO")} — {user.Why}");
        sb.AppendLine($"  Administrador local por red     : {(admin.Granted ? "PERMITIDO" : "DENEGADO")} — {admin.Why}");
        sb.AppendLine();
        sb.AppendLine("  Límites de este análisis (léelos antes de fiarte del color):");
        sb.AppendLine("   · PIPE_REJECT_REMOTE_CLIENTS es un flag interno de NPFS que no se puede consultar");
        sb.AppendLine("     desde modo usuario; un pipe creado con él rechaza clientes SMB aunque el DACL permita.");
        sb.AppendLine("   · No se consulta el firewall ni se prueba la conexión: es lectura de configuración local.");
        sb.AppendLine("   · Con cuentas locales, el filtrado de token remoto de UAC (LocalAccountTokenFilterPolicy)");
        sb.AppendLine("     puede quitar BUILTIN\\Administrators del token de red.");
        sb.AppendLine("   · No se evalúan ACE condicionales/de objeto ni la etiqueta de integridad.");

        var who = new List<string>();
        if (anonOk) who.Add("sesión nula");
        if (user.Granted) who.Add("usuario autenticado");
        if (admin.Granted) who.Add("administrador");

        if (who.Count > 0)
        {
            string s = "PERMITIDO · " + string.Join(", ", who);
            return new Result(Verdict.Allowed, s, "  Veredicto: " + s + "\n" + sb);
        }

        // Denegado para todos: el motivo exacto es el del perfil más privilegiado.
        string reason = admin.Why;
        return new Result(Verdict.Denied, "DENEGADO · " + reason, "  Veredicto: DENEGADO\n  Motivo   : " + reason + "\n" + sb);
    }
}
