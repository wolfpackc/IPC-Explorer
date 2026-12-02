using System.Text;
using NtApiDotNet;

namespace IpcExplorer.Core;

/// <summary>
/// Convierte un security descriptor en texto legible.
/// El SD se obtiene siempre con NtQuerySecurityObject (OWNER | GROUP | DACL | LABEL), que es
/// exactamente la estructura que el Security Reference Monitor (SeAccessCheck) evalúa
/// cuando alguien intenta abrir o conectarse al objeto.
/// </summary>
public static class SecurityFormatter
{
    /// <summary>Información que pedimos: nunca la SACL (exigiría SeSecurityPrivilege).</summary>
    public const SecurityInformation Wanted =
        SecurityInformation.Owner | SecurityInformation.Group | SecurityInformation.Dacl | SecurityInformation.Label;

    /// <summary>Nombre de los bits de una máscara según el tipo de objeto (AlpcAccessRights, FileAccessRights...).</summary>
    public static string MaskToString(uint mask, Type accessEnum)
    {
        try { return $"0x{mask:X8} [{Enum.ToObject(accessEnum, mask)}]"; }
        catch { return $"0x{mask:X8}"; }
    }

    private static string AceKind(Ace ace) =>
        ace.IsAllowedAce ? "PERMITIR" : ace.IsDeniedAce ? "DENEGAR" : ace.Type.ToString();

    /// <summary>Resumen de una línea para la rejilla.</summary>
    public static string Summary(SecurityDescriptor? sd)
    {
        if (sd is null) return SystemContext.Denied;
        if (sd.Dacl is null) return "sin DACL (acceso total)";
        if (sd.Dacl.NullAcl) return "DACL nula (acceso total)";
        if (sd.Dacl.Count == 0) return "DACL vacía (nadie salvo el propietario)";
        var parts = sd.Dacl.Select(a =>
            $"{(a.IsDeniedAce ? "D" : a.IsAllowedAce ? "A" : "?")}:{SystemContext.SidName(a.Sid)}(0x{a.Mask.Access:X})");
        return string.Join("  ", parts);
    }

    /// <summary>Volcado completo: propietario, grupo, etiqueta de integridad, cada ACE y el SDDL.</summary>
    public static string Describe(SecurityDescriptor? sd, Type accessEnum)
    {
        if (sd is null)
            return "  Security descriptor: " + SystemContext.Denied +
                   " (hace falta READ_CONTROL sobre el objeto o poder duplicar el handle del dueño)\n";

        var sb = new StringBuilder();
        sb.AppendLine($"  Propietario : {SystemContext.SidName(sd.Owner?.Sid)}  [{sd.Owner?.Sid}]");
        sb.AppendLine($"  Grupo       : {SystemContext.SidName(sd.Group?.Sid)}  [{sd.Group?.Sid}]");

        var label = sd.MandatoryLabel;
        if (label is not null)
            sb.AppendLine($"  Integridad  : {SystemContext.SidName(label.Sid)}  [{label.Sid}]  política 0x{label.Mask.Access:X}");

        if (sd.Dacl is null)
            sb.AppendLine("  DACL        : ausente -> el SRM concede acceso total a cualquiera");
        else if (sd.Dacl.NullAcl)
            sb.AppendLine("  DACL        : NULL -> el SRM concede acceso total a cualquiera");
        else
        {
            sb.AppendLine($"  DACL        : {sd.Dacl.Count} ACE (se evalúan en este orden)");
            int i = 0;
            foreach (var ace in sd.Dacl)
            {
                sb.AppendLine($"    [{i++}] {AceKind(ace),-8} {SystemContext.SidName(ace.Sid)}");
                sb.AppendLine($"         SID     : {ace.Sid}");
                sb.AppendLine($"         Máscara : {MaskToString(ace.Mask.Access, accessEnum)}");
                if (ace.Flags != AceFlags.None)
                    sb.AppendLine($"         Flags   : {ace.Flags}");
            }
        }

        try { sb.AppendLine($"  SDDL        : {sd.ToSddl()}"); } catch { }
        return sb.ToString();
    }
}
