using System.Text;
using IpcExplorer.Core;
using NtApiDotNet;

namespace IpcExplorer.Commands;

/// <summary>
/// Token de acceso de este proceso. API: NtOpenProcessToken + NtQueryInformationToken
/// (TokenUser, TokenGroups, TokenPrivileges, TokenIntegrityLevel, TokenElevation...).
/// Es la "identidad" que el SRM compara con cada DACL al abrir pipes, puertos o ficheros.
/// </summary>
public static class TokenReport
{
    public static CommandResult Build()
    {
        using var token = NtToken.OpenProcessToken();
        var sb = new StringBuilder();
        sb.AppendLine($"Usuario          : {SystemContext.SidName(token.User.Sid)}  [{token.User.Sid}]");
        sb.AppendLine($"Integridad       : {token.IntegrityLevel}");
        sb.AppendLine($"Elevado          : {(token.Elevated ? "sí" : "no")}  (tipo de elevación: {token.ElevationType})");
        sb.AppendLine($"Tipo de token    : {token.TokenType}");
        sb.AppendLine($"Sesión           : {token.SessionId}");
        sb.AppendLine($"Logon LUID       : {token.AuthenticationId}");
        sb.AppendLine($"AppContainer     : {(token.AppContainer ? "sí" : "no")}   Sandbox: {(token.IsSandbox ? "sí" : "no")}");
        sb.AppendLine();
        sb.AppendLine("Un cliente que llega por SMB NO usa este token: LSASS crea uno nuevo de tipo red (logon tipo 3),");
        sb.AppendLine("con el SID NETWORK (S-1-5-2) y, para cuentas locales administradoras, filtrado por UAC salvo que");
        sb.AppendLine("LocalAccountTokenFilterPolicy=1.");

        var result = CommandResult.Ok($"{SystemContext.SidName(token.User.Sid)} · integridad {token.IntegrityLevel} · " +
                                      $"{token.Groups.Length} grupos · {token.Privileges.Length} privilegios", sb.ToString())
            .Table("Clase", "Nombre", "SID / LUID", "Estado");
        foreach (var g in token.Groups)
        {
            string state = g.DenyOnly ? "solo denegar" : g.Enabled ? "habilitado" : "deshabilitado";
            if ((g.Attributes & GroupAttributes.Integrity) != 0) state = "etiqueta de integridad";
            if ((g.Attributes & GroupAttributes.LogonId) == GroupAttributes.LogonId) state += " · SID de inicio de sesión";
            result.Add("Grupo", SystemContext.SidName(g.Sid), g.Sid.ToString(), state);
        }
        foreach (var p in token.Privileges)
        {
            string state = (p.Attributes & PrivilegeAttributes.Enabled) != 0 ? "habilitado" : "deshabilitado";
            result.Add("Privilegio", p.Name, p.Luid.ToString(), state);
        }
        return result;
    }

    /// <summary>SIDs bien conocidos relevantes para SMB/IPC, resueltos por LSA (LookupAccountSid).</summary>
    public static readonly (string Sid, string Meaning)[] WellKnown =
    {
        ("S-1-1-0", "Todos"),
        ("S-1-5-7", "Inicio de sesión anónimo (sesión nula)"),
        ("S-1-5-2", "NETWORK: cualquier token creado por un inicio de sesión de red"),
        ("S-1-5-4", "INTERACTIVE: sesiones locales"),
        ("S-1-5-11", "Usuarios autentificados"),
        ("S-1-5-18", "SYSTEM"),
        ("S-1-5-19", "LOCAL SERVICE"),
        ("S-1-5-20", "NETWORK SERVICE"),
        ("S-1-5-32-544", "Administradores (BUILTIN)"),
        ("S-1-5-32-545", "Usuarios (BUILTIN)"),
        ("S-1-5-32-546", "Invitados (BUILTIN)"),
        ("S-1-5-32-555", "Usuarios de escritorio remoto"),
        ("S-1-5-113", "Cuenta local"),
        ("S-1-5-114", "Cuenta local y miembro de Administradores"),
        ("S-1-16-4096", "Integridad baja"),
        ("S-1-16-8192", "Integridad media"),
        ("S-1-16-12288", "Integridad alta"),
        ("S-1-16-16384", "Integridad de sistema"),
    };
}
