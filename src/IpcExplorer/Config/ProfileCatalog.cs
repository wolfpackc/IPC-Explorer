namespace IpcExplorer.Config;

/// <summary>Un perfil es un conjunto de valores objetivo que se aplican de una vez.</summary>
public sealed record ProfileDefinition(string Id, string Name, string Summary, string Details, Risk Risk,
    string? Warning, IReadOnlyList<(string Id, string Value)> Targets);

/// <summary>
/// Perfiles de rol: convertir el equipo en servidor, en cliente, en ambos o en ninguno,
/// además de un perfil de endurecimiento y otro de "valores predeterminados de Windows".
/// </summary>
public static class ProfileCatalog
{
    private const string Auto = "2", Manual = "3", Disabled = "4";
    private const string Run = ServiceStateSetting.Running, Stop = ServiceStateSetting.Stopped;

    public static IReadOnlyList<ProfileDefinition> All { get; } = Build();

    private static List<ProfileDefinition> Build() => new()
    {
        new ProfileDefinition("both", "Cliente + servidor",
            "Comparte recursos y accede a los de otros. El comportamiento normal de Windows.",
            "Servidor y Estación de trabajo en automático y en ejecución. Firewall: compartir archivos permitido en " +
            "redes de dominio y privadas, bloqueado en públicas.",
            Risk.None, null, new[]
            {
                ("svc.LanmanServer.start", Auto), ("svc.LanmanServer.state", Run),
                ("svc.LanmanWorkstation.start", Auto), ("svc.LanmanWorkstation.state", Run),
                ("fw.fps.Domain", "true"), ("fw.fps.Private", "true"), ("fw.fps.Public", "false"),
            }),

        new ProfileDefinition("client", "Solo cliente",
            "Accede a recursos de otros equipos, pero no comparte nada.",
            "Servidor deshabilitado y detenido (desaparecen IPC$, C$ y ADMIN$). Estación de trabajo en marcha. " +
            "Firewall: compartir archivos bloqueado en todos los perfiles. Es la configuración recomendada para un portátil.",
            Risk.Medium, Warnings.ServerOff, new[]
            {
                ("svc.LanmanWorkstation.start", Auto), ("svc.LanmanWorkstation.state", Run),
                ("svc.LanmanServer.start", Disabled), ("svc.LanmanServer.state", Stop),
                ("fw.fps.Domain", "false"), ("fw.fps.Private", "false"), ("fw.fps.Public", "false"),
            }),

        new ProfileDefinition("server", "Solo servidor",
            "Comparte recursos pero no se conecta a los de otros.",
            "Servidor en automático y en marcha; Estación de trabajo deshabilitada y detenida. Firewall: compartir archivos " +
            "permitido en dominio y privada. Poco habitual: en un dominio rompe Netlogon y las directivas.",
            Risk.High, Warnings.WorkstationOff, new[]
            {
                ("svc.LanmanServer.start", Auto), ("svc.LanmanServer.state", Run),
                ("fw.fps.Domain", "true"), ("fw.fps.Private", "true"), ("fw.fps.Public", "false"),
                ("svc.LanmanWorkstation.start", Disabled), ("svc.LanmanWorkstation.state", Stop),
            }),

        new ProfileDefinition("isolated", "Aislado (SMB deshabilitado)",
            "Ni comparte ni accede: SMB y NetBIOS apagados.",
            "Servidor y Estación de trabajo deshabilitados y detenidos, NetBIOS sobre TCP/IP deshabilitado, LmHosts " +
            "deshabilitado y firewall de compartición y detección de redes bloqueado en todos los perfiles.",
            Risk.Critical, Warnings.ServerOff + "\n\n" + Warnings.WorkstationOff, new[]
            {
                ("fw.fps.Domain", "false"), ("fw.fps.Private", "false"), ("fw.fps.Public", "false"),
                ("fw.nd.Domain", "false"), ("fw.nd.Private", "false"), ("fw.nd.Public", "false"),
                ("netbt.NetbiosOptions", "2"),
                ("svc.LmHosts.start", Disabled), ("svc.LmHosts.state", Stop),
                ("svc.LanmanServer.start", Disabled), ("svc.LanmanServer.state", Stop),
                ("svc.LanmanWorkstation.start", Disabled), ("svc.LanmanWorkstation.state", Stop),
            }),

        new ProfileDefinition("hardened", "Endurecido",
            "Mantiene SMB, pero con la configuración más segura razonable.",
            "SMB1 desactivado y desinstalado, firma obligatoria en cliente y servidor, sin invitados, sin sesión nula, " +
            "solo NTLMv2, sin hash LM, filtrado UAC remoto, auditoría de SMB1, Registro remoto deshabilitado y NetBIOS " +
            "deshabilitado. Puede dejar fuera dispositivos antiguos.",
            Risk.Medium, "Dispositivos antiguos (NAS, impresoras, Windows XP/2003) pueden dejar de conectarse.", new[]
            {
                ("feat.SMB1Protocol", "false"),
                ("srv.EnableSMB1Protocol", "false"),
                ("drv.mrxsmb10", "false"),
                ("srv.RequireSecuritySignature", "true"),
                ("cli.RequireSecuritySignature", "true"),
                ("cli.EnableInsecureGuestLogons", "false"),
                ("srv.RejectUnencryptedAccess", "true"),
                ("srv.AuditSmb1Access", "true"),
                ("reg.RestrictNullSessAccess", "true"),
                ("reg.NullSessionPipes", ""),
                ("reg.NullSessionShares", ""),
                ("lsa.RestrictAnonymous", "1"),
                ("lsa.RestrictAnonymousSAM", "true"),
                ("lsa.EveryoneIncludesAnonymous", "false"),
                ("lsa.LmCompatibilityLevel", "5"),
                ("lsa.NoLMHash", "true"),
                ("lsa.LimitBlankPasswordUse", "true"),
                ("uac.LocalAccountTokenFilterPolicy", "false"),
                ("netbt.NetbiosOptions", "2"),
                ("svc.RemoteRegistry.start", Disabled), ("svc.RemoteRegistry.state", Stop),
                ("fw.fps.Public", "false"), ("fw.nd.Public", "false"),
            }),
    };

    /// <summary>Perfil generado: todos los ajustes con valor predeterminado conocido vuelven a él.</summary>
    public static ProfileDefinition WindowsDefaults()
    {
        var targets = SettingsCatalog.All
            .Where(s => s.DefaultValue is not null)
            .Select(s => (s.Id, s.DefaultValue!))
            .ToList();
        // Servicios básicos a su estado normal.
        targets.AddRange(new[]
        {
            ("svc.LanmanServer.start", Auto), ("svc.LanmanServer.state", Run),
            ("svc.LanmanWorkstation.start", Auto), ("svc.LanmanWorkstation.state", Run),
            ("svc.LmHosts.start", Manual),
        });
        return new ProfileDefinition("defaults", "Valores predeterminados de Windows",
            "Devuelve cada ajuste con predeterminado conocido a su valor de fábrica.",
            "Solo toca los ajustes cuyo predeterminado no depende de la versión de Windows. Los que dependen de la " +
            "versión (firma obligatoria en 24H2, dialectos, cifrados) no se modifican.",
            Risk.Low, null, targets);
    }
}
