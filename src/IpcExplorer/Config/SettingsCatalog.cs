using IpcExplorer.Visualization;
using Microsoft.Win32;

namespace IpcExplorer.Config;

/// <summary>
/// Catálogo declarativo de todo lo configurable en la pila SMB/IPC de Windows.
/// Para añadir un ajuste: crea una entrada con el backend adecuado; la interfaz, el motor
/// de aplicación, las copias de seguridad y la exportación lo recogen automáticamente.
/// </summary>
public static class SettingsCatalog
{
    // Categorías (el prefijo decide en qué pestaña aparece cada una).
    public const string RoleServices = "Rol · Servicios SMB";
    public const string RolePipes = "Rol · Servicios que exponen pipes por red";
    public const string RoleDiscovery = "Rol · Detección de red";
    public const string RoleDrivers = "Rol · Controladores del kernel";
    public const string ProtoServer = "Protocolos · Servidor";
    public const string ProtoClient = "Protocolos · Cliente";
    public const string ProtoFeatures = "Protocolos · Características de Windows";
    public const string Signing = "Firma y cifrado";
    public const string Auth = "Autenticación (NTLM / LM)";
    public const string AnonymousCat = "Acceso anónimo y sesión nula";
    public const string AdminShares = "Recursos administrativos y acceso de administradores";
    public const string Visibility = "Visibilidad y red";
    public const string FirewallCat = "Firewall";
    public const string Audit = "Auditoría";
    public const string Performance = "Rendimiento y caché";

    private const string LanmanServerParams = @"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters";
    private const string Lsa = @"SYSTEM\CurrentControlSet\Control\Lsa";
    private const string Msv = @"SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0";
    private const string PoliciesSystem = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string WorkstationPolicy = @"SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation";

    private static IReadOnlyList<SettingOption> OnOff(string on = "Habilitado", string off = "Deshabilitado",
        Risk onRisk = Risk.None, Risk offRisk = Risk.None, string? onWarning = null, string? offWarning = null) => new[]
    {
        new SettingOption("true", on, onRisk, onWarning),
        new SettingOption("false", off, offRisk, offWarning),
    };

    private static readonly IReadOnlyList<SettingOption> Dialects = new[]
    {
        new SettingOption("None", "Sin restricción"),
        new SettingOption("SMB202", "SMB 2.0.2"),
        new SettingOption("SMB210", "SMB 2.1"),
        new SettingOption("SMB300", "SMB 3.0"),
        new SettingOption("SMB302", "SMB 3.0.2"),
        new SettingOption("SMB311", "SMB 3.1.1"),
    };

    private static List<SettingDefinition>? _all;
    public static IReadOnlyList<SettingDefinition> All => _all ??= Build();

    public static SettingDefinition? Find(string id) => All.FirstOrDefault(s => s.Id == id);

    private static List<SettingDefinition> Build()
    {
        var list = new List<SettingDefinition>();

        // ---------------------------------------------------------------------------------
        // ROL: servicios que deciden si el equipo es servidor y/o cliente SMB
        // ---------------------------------------------------------------------------------
        AddService(list, "LanmanServer", "Servidor (LanmanServer)", RoleServices, Nodes.SmbServer,
            "Convierte el equipo en servidor SMB. Publica los recursos compartidos, IPC$ y los recursos administrativos " +
            "(C$, ADMIN$), y aloja la interfaz RPC srvsvc. Sin él, srv2.sys no atiende peticiones.",
            Warnings.ServerOff, Risk.High);
        AddService(list, "LanmanWorkstation", "Estación de trabajo (LanmanWorkstation)", RoleServices, Nodes.SmbClient,
            "Cliente SMB (redirector): lo usa el equipo para abrir \\\\servidor\\recurso y unidades de red. También lo " +
            "necesitan Netlogon, las directivas de grupo y el inicio de sesión de dominio.",
            Warnings.WorkstationOff, Risk.High);
        AddService(list, "LmHosts", "Aplicación auxiliar NetBIOS sobre TCP/IP (LmHosts)", RoleServices, Nodes.Tcpip,
            "Resolución de nombres NetBIOS y lectura del archivo LMHOSTS. Solo hace falta en redes que aún usan " +
            "nombres NetBIOS o SMB sobre el puerto 139.", null, Risk.Low);
        AddService(list, "Browser", "Explorador de equipos (Browser)", RoleServices, Nodes.SmbServer,
            "Mantiene la lista de equipos de la red (\"Entorno de red\" clásico). Solo existe si está instalado SMB1, " +
            "porque el protocolo de exploración funciona sobre SMB1 y mailslots.", null, Risk.Low);

        AddService(list, "Spooler", "Cola de impresión (Spooler)", RolePipes, Nodes.Pipes,
            "Además de imprimir, expone \\pipe\\spoolss por IPC$ (MS-RPRN). Es la superficie de PrintNightmare " +
            "(CVE-2021-34527) y de la coerción de autenticación \"PrinterBug\". En equipos que no imprimen se suele deshabilitar.",
            "Dejarás de poder imprimir en este equipo.", Risk.Medium);
        AddService(list, "RemoteRegistry", "Registro remoto (RemoteRegistry)", RolePipes, Nodes.Pipes,
            "Expone \\pipe\\winreg por IPC$: permite leer y modificar el registro de este equipo desde la red " +
            "(con permisos). Muchas herramientas de administración y de reconocimiento lo usan.", null, Risk.Low);

        AddService(list, "FDResPub", "Publicación de recurso de detección de función (FDResPub)", RoleDiscovery, Nodes.Tcpip,
            "Anuncia este equipo y sus recursos en la red (WS-Discovery) para que aparezca en la carpeta \"Red\" del Explorador.",
            null, Risk.Low);
        AddService(list, "fdPHost", "Host de proveedor de detección de función (fdPHost)", RoleDiscovery, Nodes.Tcpip,
            "Aloja los proveedores de detección de red (WS-Discovery, SSDP) que usa el Explorador para encontrar equipos.",
            null, Risk.Low);
        AddService(list, "SSDPSRV", "Detección SSDP (SSDPSRV)", RoleDiscovery, Nodes.Tcpip,
            "Descubre dispositivos UPnP (UDP 1900) como impresoras, NAS o televisores.", null, Risk.Low);

        AddDriver(list, "srv2", "Driver del servidor SMB 2/3 (srv2.sys)", Nodes.SmbServer,
            "El servidor SMB real, en modo kernel. LanmanServer lo carga al arrancar. Si se deshabilita, el servicio Servidor no podrá iniciarse.");
        AddDriver(list, "srvnet", "Capa de red del servidor (srvnet.sys)", Nodes.Tcpip,
            "Escucha en los puertos 445/139 y entrega las conexiones a srv2. Compartido por los componentes del servidor SMB.");
        AddDriver(list, "mrxsmb", "Mini-redirector SMB (mrxsmb.sys)", Nodes.SmbClient,
            "Núcleo del cliente SMB en el kernel, sobre RDBSS. Deshabilitarlo deja sin acceso a cualquier recurso de red SMB.");
        AddDriver(list, "bowser", "Driver del explorador NetBIOS (bowser.sys)", Nodes.SmbClient,
            "Soporte de mailslots y del protocolo de exploración NetBIOS. LanmanWorkstation depende de él por defecto.");

        // ---------------------------------------------------------------------------------
        // PROTOCOLOS
        // ---------------------------------------------------------------------------------
        // Caso especial: al activar instala la característica SMB1Protocol-Server con DISM (reinicio)
        // y pone EnableSMB1Protocol=$true; al desactivar baja el parámetro. Así no da el error
        // "El servicio especificado no existe" cuando la característica está desinstalada.
        list.Add(new Smb1ServerSetting
        {
            Id = "srv.EnableSMB1Protocol", Category = ProtoServer, Name = "Servidor SMB 1.0 (CIFS)",
            Description = "Acepta conexiones de clientes que solo hablan SMB1 (dialecto \"NT LM 0.12\").",
            Impact = "Habilitarlo instala la caracteristica \"Servidor SMB 1.0/CIFS\" (DISM, requiere reinicio) y expone " +
                     "este equipo a la familia de vulnerabilidades de SMB1 (EternalBlue). Desactivarlo baja el parametro al instante.",
            Options = OnOff(onRisk: Risk.Critical, onWarning: Warnings.Smb1),
            DefaultValue = "false", Effect = ApplyEffect.Reboot,
        });
        list.Add(new SmbConfigSetting(true, "EnableSMB2Protocol")
        {
            Id = "srv.EnableSMB2Protocol", Category = ProtoServer, Name = "Servidor SMB 2.x / 3.x",
            Description = "Habilita los dialectos 2.0.2 a 3.1.1 del servidor (los usa cualquier Windows desde Vista).",
            Impact = "Desactivarlo desactiva SMB2 y SMB3 a la vez.",
            Options = OnOff(offRisk: Risk.High, offWarning: Warnings.Smb2Off),
            DefaultValue = "true",
        });
        list.Add(new SmbConfigSetting(true, "Smb2DialectMin")
        {
            Id = "srv.Smb2DialectMin", Category = ProtoServer, Name = "Dialecto mínimo del servidor",
            Description = "Rechaza clientes que no lleguen a este dialecto. Permite, por ejemplo, exigir SMB 3.x y dejar " +
                          "fuera SMB 2.x sin tocar el resto. (Windows 11 24H2 / Server 2025 o posterior.)",
            Kind = SettingKind.Choice, Options = Dialects, Map = SmbConfigSetting.DialectMap,
        });
        list.Add(new SmbConfigSetting(true, "Smb2DialectMax")
        {
            Id = "srv.Smb2DialectMax", Category = ProtoServer, Name = "Dialecto máximo del servidor",
            Description = "Limita el dialecto más alto que negocia el servidor (útil para pruebas de compatibilidad). " +
                          "(Windows 11 24H2 / Server 2025 o posterior.)",
            Kind = SettingKind.Choice, Options = Dialects, Map = SmbConfigSetting.DialectMap,
        });
        list.Add(new SmbConfigSetting(true, "EnableSMBQUIC")
        {
            Id = "srv.EnableSMBQUIC", Category = ProtoServer, Name = "SMB sobre QUIC (servidor)",
            Description = "Permite SMB 3.1.1 sobre QUIC (UDP 443, TLS 1.3) sin VPN. Disponible en Windows Server 2022 Azure Edition y Server 2025.",
            Options = OnOff(),
        });
        list.Add(new SmbConfigSetting(true, "DisableCompression")
        {
            Id = "srv.DisableCompression", Category = ProtoServer, Name = "Desactivar compresión SMB (servidor)",
            Description = "Impide que el servidor comprima tráfico SMB 3.1.1 aunque el cliente lo pida.",
            Options = OnOff("Compresión desactivada", "Compresión permitida"), DefaultValue = "false",
        });

        list.Add(new SmbConfigSetting(false, "Smb2DialectMin")
        {
            Id = "cli.Smb2DialectMin", Category = ProtoClient, Name = "Dialecto mínimo del cliente",
            Description = "El cliente no se conectará a servidores que no lleguen a este dialecto. (Windows 11 24H2 o posterior.)",
            Kind = SettingKind.Choice, Options = Dialects, Map = SmbConfigSetting.DialectMap, Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(false, "Smb2DialectMax")
        {
            Id = "cli.Smb2DialectMax", Category = ProtoClient, Name = "Dialecto máximo del cliente",
            Description = "Dialecto más alto que ofrecerá el cliente. (Windows 11 24H2 o posterior.)",
            Kind = SettingKind.Choice, Options = Dialects, Map = SmbConfigSetting.DialectMap, Node = Nodes.SmbClient,
        });
        // Caso especial: al activar instala la caracteristica cliente SMB1 (trae mrxsmb10) y lo habilita;
        // al desactivar lo deshabilita. Asi nunca queda "no disponible" ni da error por falta del driver.
        list.Add(new Smb1ClientSetting
        {
            Id = "drv.mrxsmb10", Category = ProtoClient, Name = "Cliente SMB 1.0 (mrxsmb10)",
            Description = "Driver con el que el equipo habla SMB1 con servidores antiguos.",
            Impact = "Activarlo instala la caracteristica \"Cliente SMB 1.0/CIFS\" (DISM, requiere reinicio) y habilita mrxsmb10. " +
                     "Desactivarlo deshabilita el driver y lo quita de las dependencias de LanmanWorkstation.",
            Options = OnOff(onRisk: Risk.Critical, onWarning: Warnings.Smb1), DefaultValue = "false",
            Effect = ApplyEffect.Reboot, Node = Nodes.SmbClient,
        });
        list.Add(new ClientDriverSetting("mrxsmb20", "MRxSmb20")
        {
            Id = "drv.mrxsmb20", Category = ProtoClient, Name = "Cliente SMB 2.x / 3.x (mrxsmb20)",
            Description = "Driver con el que el equipo habla SMB2 y SMB3. En versiones recientes de Windows 11 puede no existir como driver separado.",
            Options = OnOff(offRisk: Risk.High, offWarning: "Este equipo no podrá abrir recursos de red de ningún Windows moderno."),
            DefaultValue = "true",
        });
        list.Add(new SmbConfigSetting(false, "DisableCompression")
        {
            Id = "cli.DisableCompression", Category = ProtoClient, Name = "Desactivar compresión SMB (cliente)",
            Description = "El cliente nunca pedirá compresión SMB.",
            Options = OnOff("Compresión desactivada", "Compresión permitida"), DefaultValue = "false", Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(false, "EnableMailslots")
        {
            Id = "cli.EnableMailslots", Category = ProtoClient, Name = "Mailslots remotos",
            Description = "Protocolo heredado de SMB1 (difusión de mensajes y exploración de red). Windows 11 24H2 lo deshabilita por defecto.",
            Options = OnOff(onRisk: Risk.Low), DefaultValue = "false", Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(false, "ForceSMBEncryptionOverQuic")
        {
            Id = "cli.ForceSMBEncryptionOverQuic", Category = ProtoClient, Name = "Forzar cifrado SMB sobre QUIC",
            Description = "Mantiene el cifrado SMB además del de TLS cuando se conecta por QUIC.",
            Options = OnOff(), Node = Nodes.SmbClient,
        });

        AddFeature(list, "SMB1Protocol", "Compatibilidad con SMB 1.0/CIFS (completa)",
            "Instala o desinstala todo SMB1 en Windows: cliente, servidor y driver mrxsmb10. Desinstalarlo es la forma más segura de eliminarlo.",
            Risk.Critical, Warnings.Smb1);
        AddFeature(list, "SMB1Protocol-Server", "Servidor SMB 1.0/CIFS",
            "Subcomponente servidor de SMB1. Sin él, EnableSMB1Protocol no tiene efecto.", Risk.Critical, Warnings.Smb1);
        AddFeature(list, "SMB1Protocol-Client", "Cliente SMB 1.0/CIFS",
            "Subcomponente cliente de SMB1 (instala mrxsmb10).", Risk.Critical, Warnings.Smb1);
        AddFeature(list, "SMB1Protocol-Deprecation", "Eliminación automática de SMB 1.0/CIFS",
            "Si está activa, Windows desinstala SMB1 automáticamente cuando lleva 15 días sin usarse.", Risk.None, null, invert: true);
        AddFeature(list, "SmbDirect", "SMB Direct (RDMA)",
            "Permite SMB sobre tarjetas de red RDMA (iWARP, RoCE, InfiniBand) para transferencias de muy baja latencia.",
            Risk.None, null);

        // ---------------------------------------------------------------------------------
        // FIRMA Y CIFRADO
        // ---------------------------------------------------------------------------------
        list.Add(new SmbConfigSetting(true, "RequireSecuritySignature")
        {
            Id = "srv.RequireSecuritySignature", Category = Signing, Name = "Servidor: firma SMB obligatoria",
            Description = "El servidor exige que cada mensaje vaya firmado (HMAC-SHA256 / AES-CMAC / AES-GMAC según dialecto).",
            Impact = "Bloquea el NTLM relay contra este servidor. Coste: algo de CPU y rendimiento. Windows 11 24H2 lo activa por defecto.",
            Options = OnOff("Obligatoria", "No obligatoria", offRisk: Risk.Medium, offWarning: Warnings.SigningOff),
        });
        list.Add(new SmbConfigSetting(true, "EnableSecuritySignature")
        {
            Id = "srv.EnableSecuritySignature", Category = Signing, Name = "Servidor: firma SMB1 si el cliente la pide",
            Description = "Solo afecta a SMB1. En SMB2/3 la firma se rige únicamente por \"obligatoria\".",
            Options = OnOff(), DefaultValue = "true",
        });
        list.Add(new SmbConfigSetting(false, "RequireSecuritySignature")
        {
            Id = "cli.RequireSecuritySignature", Category = Signing, Name = "Cliente: firma SMB obligatoria",
            Description = "El cliente se niega a usar sesiones SMB sin firmar. Protege frente a servidores falsos y manipulación del tráfico.",
            Options = OnOff("Obligatoria", "No obligatoria", offRisk: Risk.Low),
            Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(false, "EnableSecuritySignature")
        {
            Id = "cli.EnableSecuritySignature", Category = Signing, Name = "Cliente: firma SMB1 si el servidor la pide",
            Description = "Solo afecta a SMB1.", Options = OnOff(), DefaultValue = "true", Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(true, "EncryptData")
        {
            Id = "srv.EncryptData", Category = Signing, Name = "Servidor: cifrado SMB obligatorio en todos los recursos",
            Description = "Exige cifrado SMB 3 (AES-128/256 GCM o CCM) en todas las sesiones.",
            Impact = "Los clientes sin SMB3 (SMB1, SMB2) no podrán acceder, salvo que \"Rechazar acceso sin cifrar\" esté desactivado.",
            Options = OnOff("Obligatorio", "No obligatorio"), DefaultValue = "false",
        });
        list.Add(new SmbConfigSetting(true, "RejectUnencryptedAccess")
        {
            Id = "srv.RejectUnencryptedAccess", Category = Signing, Name = "Servidor: rechazar acceso sin cifrar",
            Description = "Cuando se exige cifrado, rechaza a los clientes que no pueden cifrar en lugar de dejarlos pasar en claro.",
            Options = OnOff("Rechazar", "Permitir en claro", offRisk: Risk.Medium,
                offWarning: "Los clientes sin SMB3 accederán sin cifrado aunque el recurso lo exija."),
            DefaultValue = "true",
        });
        list.Add(new SmbConfigSetting(true, "EncryptionCiphers")
        {
            Id = "srv.EncryptionCiphers", Category = Signing, Name = "Servidor: algoritmos de cifrado",
            Description = "Orden de preferencia de los cifrados SMB 3.1.1. (Windows 11 / Server 2022 o posterior.)",
            Kind = SettingKind.Choice,
            Options = new[]
            {
                new SettingOption("AES_128_GCM, AES_128_CCM, AES_256_GCM, AES_256_CCM", "Predeterminado (AES-128 primero)"),
                new SettingOption("AES_256_GCM, AES_256_CCM, AES_128_GCM, AES_128_CCM", "AES-256 primero"),
                new SettingOption("AES_256_GCM, AES_256_CCM", "Solo AES-256", Risk.Low, "Los clientes que solo admitan AES-128 no podrán cifrar."),
                new SettingOption("AES_128_GCM, AES_256_GCM", "Solo GCM", Risk.Low, "SMB 3.0/3.0.2 solo admiten CCM: esos clientes no podrán cifrar."),
            },
        });
        list.Add(new SmbConfigSetting(false, "RequireEncryption")
        {
            Id = "cli.RequireEncryption", Category = Signing, Name = "Cliente: exigir cifrado SMB",
            Description = "El cliente exige cifrado en todas las conexiones salientes. (Windows 11 24H2 o posterior.)",
            Options = OnOff("Obligatorio", "No obligatorio"), DefaultValue = "false", Node = Nodes.SmbClient,
        });

        // ---------------------------------------------------------------------------------
        // AUTENTICACIÓN
        // ---------------------------------------------------------------------------------
        list.Add(new SmbConfigSetting(false, "EnableInsecureGuestLogons")
        {
            Id = "cli.EnableInsecureGuestLogons", Category = Auth, Name = "Cliente: permitir inicios de sesión de invitado no seguros",
            Description = "Deja que el cliente acceda como invitado (sin credenciales) a NAS o servidores que lo ofrecen.",
            Options = OnOff(onRisk: Risk.High, onWarning: Warnings.GuestLogons), DefaultValue = "false", Node = Nodes.SmbClient,
            Policy = PolicyOverride.Toggle(WorkstationPolicy, "AllowInsecureGuestAuth"),
        });
        list.Add(new SmbConfigSetting(false, "BlockNTLM")
        {
            Id = "cli.BlockNTLM", Category = Auth, Name = "Cliente: bloquear NTLM en SMB",
            Description = "El cliente SMB solo usará Kerberos (o LocalKDC). Evita filtrar hashes NTLM a servidores maliciosos. " +
                          "(Windows 11 24H2 o posterior.)",
            Options = OnOff("Bloquear NTLM", "Permitir NTLM"), DefaultValue = "false", Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(true, "InvalidAuthenticationDelayTimeInMs")
        {
            Id = "srv.InvalidAuthenticationDelayTimeInMs", Category = Auth, Name = "Servidor: retardo tras autenticación fallida",
            Description = "Limitador de fuerza bruta: espera tras cada inicio de sesión NTLM fallido. 0 lo desactiva. " +
                          "(Windows 11 24H2 / Server 2025 o posterior.)",
            Kind = SettingKind.Number, Min = 0, Max = 10000, Unit = "ms",
        });
        list.Add(new RegistrySetting(Lsa, "LmCompatibilityLevel")
        {
            Id = "lsa.LmCompatibilityLevel", Category = Auth, Name = "Nivel de autenticación de LAN Manager",
            Description = "Qué respuestas de desafío envía el cliente y cuáles acepta el servidor (LM, NTLMv1, NTLMv2).",
            Kind = SettingKind.Choice, MissingValue = "3", DefaultValue = "3", Node = Nodes.Lsass,
            Options = new[]
            {
                new SettingOption("0", "0 · Enviar LM y NTLM", Risk.High, Warnings.LmWeak),
                new SettingOption("1", "1 · LM y NTLM; NTLMv2 si se negocia", Risk.High, Warnings.LmWeak),
                new SettingOption("2", "2 · Solo NTLM (v1)", Risk.High, Warnings.LmWeak),
                new SettingOption("3", "3 · Solo NTLMv2 (predeterminado)"),
                new SettingOption("4", "4 · Solo NTLMv2; el servidor rechaza LM"),
                new SettingOption("5", "5 · Solo NTLMv2; rechaza LM y NTLMv1"),
            },
        });
        list.Add(new RegistrySetting(Lsa, "NoLMHash")
        {
            Id = "lsa.NoLMHash", Category = Auth, Name = "No almacenar el hash LM",
            Description = "Impide guardar el hash LM (muy débil) de las contraseñas en la SAM al cambiarlas.",
            MissingValue = "1", DefaultValue = "true", Node = Nodes.Lsass,
            Options = OnOff("No almacenar", "Almacenar", offRisk: Risk.High,
                offWarning: "Los hashes LM se rompen en segundos: cualquiera que lea la SAM tendrá las contraseñas."),
        });
        list.Add(new RegistrySetting(Lsa, "LimitBlankPasswordUse")
        {
            Id = "lsa.LimitBlankPasswordUse", Category = Auth, Name = "Cuentas sin contraseña solo en consola",
            Description = "Las cuentas locales sin contraseña solo pueden iniciar sesión sentadas delante del equipo, nunca por red.",
            MissingValue = "1", DefaultValue = "true", Node = Nodes.Lsass,
            Options = OnOff("Solo consola", "También por red", offRisk: Risk.High,
                offWarning: "Cualquier cuenta sin contraseña será accesible por SMB desde la red."),
        });
        list.Add(new RegistrySetting(Msv, "RestrictSendingNTLMTraffic")
        {
            Id = "msv.RestrictSendingNTLMTraffic", Category = Auth, Name = "Restringir NTLM saliente",
            Description = "Controla si este equipo envía autenticaciones NTLM a servidores remotos.",
            Kind = SettingKind.Choice, MissingValue = "0", DefaultValue = "0", Node = Nodes.Lsass,
            Options = new[]
            {
                new SettingOption("0", "Permitir todo"),
                new SettingOption("1", "Auditar todo"),
                new SettingOption("2", "Denegar todo", Risk.Medium, "Cualquier recurso que solo admita NTLM (equipos fuera de dominio, IPs) dejará de funcionar."),
            },
        });
        list.Add(new RegistrySetting(Msv, "RestrictReceivingNTLMTraffic")
        {
            Id = "msv.RestrictReceivingNTLMTraffic", Category = Auth, Name = "Restringir NTLM entrante",
            Description = "Controla si este equipo acepta autenticaciones NTLM de clientes.",
            Kind = SettingKind.Choice, MissingValue = "0", DefaultValue = "0", Node = Nodes.Lsass,
            Options = new[]
            {
                new SettingOption("0", "Permitir todo"),
                new SettingOption("1", "Denegar cuentas de dominio"),
                new SettingOption("2", "Denegar todo", Risk.Medium, "Solo se podrá acceder con Kerberos; en un grupo de trabajo nadie podrá conectarse."),
            },
        });
        foreach (var (name, title) in new[] { ("NTLMMinClientSec", "cliente"), ("NTLMMinServerSec", "servidor") })
        {
            list.Add(new RegistrySetting(Msv, name)
            {
                Id = "msv." + name, Category = Auth, Name = $"Seguridad mínima de sesión NTLM ({title})",
                Description = "Requisitos mínimos de las sesiones NTLM (cifrado de 128 bits, NTLMv2).",
                Kind = SettingKind.Choice, MissingValue = "536870912", DefaultValue = "536870912", Node = Nodes.Lsass,
                Options = new[]
                {
                    new SettingOption("0", "Sin requisitos", Risk.Medium, "Permite sesiones NTLM sin cifrado de 128 bits."),
                    new SettingOption("536870912", "Cifrado de 128 bits (predeterminado)"),
                    new SettingOption("537395200", "NTLMv2 + 128 bits"),
                },
            });
        }

        // ---------------------------------------------------------------------------------
        // ACCESO ANÓNIMO / SESIÓN NULA
        // ---------------------------------------------------------------------------------
        list.Add(new RegistrySetting(LanmanServerParams, "RestrictNullSessAccess")
        {
            Id = "reg.RestrictNullSessAccess", Category = AnonymousCat, Name = "Restringir acceso anónimo a pipes y recursos",
            Description = "Con esto activo, una sesión nula solo llega a los pipes y recursos listados en NullSessionPipes / NullSessionShares.",
            MissingValue = "1", DefaultValue = "true", Effect = ApplyEffect.RestartServer,
            Options = OnOff("Restringido", "Sin restricción", offRisk: Risk.High, offWarning: Warnings.Anonymous),
        });
        list.Add(new RegistrySetting(LanmanServerParams, "NullSessionPipes", RegistryValueKind.MultiString)
        {
            Id = "reg.NullSessionPipes", Category = AnonymousCat, Name = "Pipes accesibles de forma anónima",
            Description = "Lista de pipes que admiten sesión nula aunque el acceso anónimo esté restringido (uno por línea). " +
                          "Ejemplos históricos: lsarpc, samr, netlogon, browser.",
            Impact = "Cada pipe añadido es una interfaz RPC que cualquiera podrá llamar sin credenciales.",
            Kind = SettingKind.StringList, MissingValue = "", DefaultValue = "", Effect = ApplyEffect.RestartServer, Node = Nodes.Ipc,
        });
        list.Add(new RegistrySetting(LanmanServerParams, "NullSessionShares", RegistryValueKind.MultiString)
        {
            Id = "reg.NullSessionShares", Category = AnonymousCat, Name = "Recursos accesibles de forma anónima",
            Description = "Recursos compartidos accesibles con sesión nula (uno por línea).",
            Kind = SettingKind.StringList, MissingValue = "", DefaultValue = "", Effect = ApplyEffect.RestartServer, Node = Nodes.Shares,
        });
        list.Add(new RegistrySetting(Lsa, "RestrictAnonymous")
        {
            Id = "lsa.RestrictAnonymous", Category = AnonymousCat, Name = "Restringir enumeración anónima",
            Description = "Limita lo que una sesión anónima puede enumerar (recursos, cuentas) a través de LSA.",
            Kind = SettingKind.Choice, MissingValue = "0", DefaultValue = "0", Node = Nodes.Lsass,
            Options = new[]
            {
                new SettingOption("0", "0 · Según los permisos predeterminados"),
                new SettingOption("1", "1 · No permitir enumerar cuentas ni recursos"),
                new SettingOption("2", "2 · Sin acceso anónimo sin permisos explícitos", Risk.Medium,
                    "Puede romper aplicaciones heredadas y relaciones de confianza entre dominios."),
            },
        });
        list.Add(new RegistrySetting(Lsa, "RestrictAnonymousSAM")
        {
            Id = "lsa.RestrictAnonymousSAM", Category = AnonymousCat, Name = "No permitir enumeración anónima de cuentas SAM",
            Description = "Impide que una sesión anónima liste los usuarios locales a través de samr.",
            MissingValue = "1", DefaultValue = "true", Node = Nodes.Lsass,
            Options = OnOff("Bloqueada", "Permitida", offRisk: Risk.High, offWarning: Warnings.Anonymous),
        });
        list.Add(new RegistrySetting(Lsa, "EveryoneIncludesAnonymous")
        {
            Id = "lsa.EveryoneIncludesAnonymous", Category = AnonymousCat, Name = "\"Todos\" incluye a los usuarios anónimos",
            Description = "Si se activa, el token anónimo recibe el SID Todos (S-1-1-0) y hereda todo lo que esté concedido a Todos.",
            MissingValue = "0", DefaultValue = "false", Node = Nodes.Lsass,
            Options = OnOff(onRisk: Risk.High, onWarning: Warnings.Anonymous),
        });

        // ---------------------------------------------------------------------------------
        // RECURSOS ADMINISTRATIVOS
        // ---------------------------------------------------------------------------------
        list.Add(new SmbConfigSetting(true, "AutoShareWorkstation")
        {
            Id = "srv.AutoShareWorkstation", Category = AdminShares, Name = "Crear recursos administrativos (C$, ADMIN$) en estaciones",
            Description = "Windows comparte automáticamente cada unidad (C$, D$...) y la carpeta de Windows (ADMIN$), solo para administradores.",
            Impact = "Desactivarlo rompe herramientas de administración remota (PsExec, despliegue de software, SCCM).",
            Options = OnOff(), DefaultValue = "true", Effect = ApplyEffect.RestartServer, Node = Nodes.Shares,
        });
        list.Add(new SmbConfigSetting(true, "AutoShareServer")
        {
            Id = "srv.AutoShareServer", Category = AdminShares, Name = "Crear recursos administrativos en servidores",
            Description = "Igual que el anterior, en ediciones Windows Server.",
            Options = OnOff(), DefaultValue = "true", Effect = ApplyEffect.RestartServer, Node = Nodes.Shares,
        });
        list.Add(new RegistrySetting(PoliciesSystem, "LocalAccountTokenFilterPolicy")
        {
            Id = "uac.LocalAccountTokenFilterPolicy", Category = AdminShares, Name = "Token completo para administradores locales por red",
            Description = "Controla el filtrado de UAC remoto: si una cuenta local administradora accede por red, ¿recibe token completo o filtrado?",
            MissingValue = "0", DefaultValue = "false", Node = Nodes.Lsass,
            Options = OnOff("Token completo", "Token filtrado (UAC)", onRisk: Risk.High, onWarning: Warnings.TokenFilter),
        });

        // ---------------------------------------------------------------------------------
        // VISIBILIDAD Y RED
        // ---------------------------------------------------------------------------------
        list.Add(new NetBiosSetting
        {
            Id = "netbt.NetbiosOptions", Category = Visibility, Name = "NetBIOS sobre TCP/IP (todas las interfaces)",
            Description = "Con NetBIOS activo el servidor escucha también en 137-139 (SMB sobre NetBT) y responde a consultas NBNS.",
            Impact = "Deshabilitarlo elimina el puerto 139 y el envenenamiento NBNS (Responder). Algunos dispositivos antiguos lo necesitan.",
            DefaultValue = "0",
            Options = new[]
            {
                new SettingOption("0", "Según DHCP (predeterminado)"),
                new SettingOption("1", "Habilitado", Risk.Low, "Abre 137-139 y permite el envenenamiento de nombres NetBIOS en la red local."),
                new SettingOption("2", "Deshabilitado"),
            },
        });
        list.Add(new SmbConfigSetting(true, "AnnounceServer")
        {
            Id = "srv.AnnounceServer", Category = Visibility, Name = "Anunciar el servidor en la lista de exploración",
            Description = "Envía anuncios del protocolo de exploración (requiere SMB1 / servicio Browser).",
            Options = OnOff(), DefaultValue = "false",
        });
        list.Add(new SmbConfigSetting(true, "ServerHidden")
        {
            Id = "srv.ServerHidden", Category = Visibility, Name = "Ocultar el servidor en la lista de exploración",
            Description = "El equipo no aparece en la lista de exploración, aunque sigue siendo accesible por nombre.",
            Options = OnOff("Oculto", "Visible"), DefaultValue = "true",
        });
        list.Add(new SmbConfigSetting(true, "EnableStrictNameChecking")
        {
            Id = "srv.EnableStrictNameChecking", Category = Visibility, Name = "Comprobación estricta del nombre de destino",
            Description = "Rechaza conexiones dirigidas a un nombre que no sea el del equipo (por ejemplo, un alias DNS).",
            Options = OnOff(), DefaultValue = "true",
        });
        list.Add(new SmbConfigSetting(true, "AutoDisconnectTimeout")
        {
            Id = "srv.AutoDisconnectTimeout", Category = Visibility, Name = "Desconexión automática por inactividad",
            Description = "Minutos sin actividad tras los que el servidor cierra una sesión.",
            Kind = SettingKind.Number, Min = 0, Max = 65535, Unit = "min", DefaultValue = "15",
        });
        list.Add(new SmbConfigSetting(true, "EnableForcedLogoff")
        {
            Id = "srv.EnableForcedLogoff", Category = Visibility, Name = "Desconectar al expirar el horario de inicio de sesión",
            Description = "Cierra las sesiones SMB de un usuario cuando termina su horario permitido.",
            Options = OnOff(), DefaultValue = "true",
        });

        foreach (var profile in new[] { "Domain", "Private", "Public" })
        {
            string es = profile switch { "Domain" => "Dominio", "Private" => "Privado", _ => "Público" };
            list.Add(new FirewallGroupSetting("fps", SystemSnapshot.FileAndPrinterSharingGroup, profile)
            {
                Id = $"fw.fps.{profile}", Category = FirewallCat, Name = $"Compartir archivos e impresoras · perfil {es}",
                Description = "Reglas de entrada para SMB (TCP 445), NetBIOS (137-139), RPC de cola de impresión y eco ICMP. " +
                              "Es el interruptor \"Compartir archivos e impresoras\" de la configuración de uso compartido avanzado.",
                Impact = "Desactivado, el servidor SMB sigue en marcha pero el firewall bloquea las conexiones entrantes.",
                Options = OnOff("Permitido", "Bloqueado", onRisk: profile == "Public" ? Risk.High : Risk.None,
                    onWarning: profile == "Public" ? "Expone SMB en redes públicas (cafeterías, aeropuertos, hoteles)." : null),
            });
            list.Add(new FirewallGroupSetting("nd", SystemSnapshot.NetworkDiscoveryGroup, profile)
            {
                Id = $"fw.nd.{profile}", Category = FirewallCat, Name = $"Detección de redes · perfil {es}",
                Description = "Reglas de entrada para WS-Discovery, SSDP, LLMNR y NetBIOS: hacen que este equipo vea y sea visto en \"Red\".",
                Options = OnOff("Permitido", "Bloqueado", onRisk: profile == "Public" ? Risk.Medium : Risk.None),
            });
        }

        // ---------------------------------------------------------------------------------
        // AUDITORÍA
        // ---------------------------------------------------------------------------------
        list.Add(new SmbConfigSetting(true, "AuditSmb1Access")
        {
            Id = "srv.AuditSmb1Access", Category = Audit, Name = "Auditar accesos SMB1",
            Description = "Registra en Microsoft-Windows-SMBServer/Audit (evento 3000) cada cliente que se conecte con SMB1. " +
                          "Sirve para saber quién lo usa antes de desactivarlo.",
            Options = OnOff(), DefaultValue = "false",
        });
        list.Add(new SmbConfigSetting(true, "AuditClientDoesNotSupportEncryption")
        {
            Id = "srv.AuditClientDoesNotSupportEncryption", Category = Audit, Name = "Auditar clientes sin cifrado",
            Description = "Registra los clientes que se conectan sin poder cifrar. (Windows 11 24H2 / Server 2025.)",
            Options = OnOff(), DefaultValue = "false",
        });
        list.Add(new SmbConfigSetting(true, "AuditClientDoesNotSupportSigning")
        {
            Id = "srv.AuditClientDoesNotSupportSigning", Category = Audit, Name = "Auditar clientes sin firma",
            Description = "Registra los clientes que no firman. (Windows 11 24H2 / Server 2025.)",
            Options = OnOff(), DefaultValue = "false",
        });
        list.Add(new SmbConfigSetting(false, "AuditInsecureGuestLogon")
        {
            Id = "cli.AuditInsecureGuestLogon", Category = Audit, Name = "Auditar inicios de sesión de invitado del cliente",
            Description = "Registra los intentos del cliente de usar sesiones de invitado. (Windows 11 24H2.)",
            Options = OnOff(), DefaultValue = "false", Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(false, "AuditServerDoesNotSupportEncryption")
        {
            Id = "cli.AuditServerDoesNotSupportEncryption", Category = Audit, Name = "Auditar servidores sin cifrado",
            Description = "Registra las conexiones a servidores que no admiten cifrado. (Windows 11 24H2.)",
            Options = OnOff(), DefaultValue = "false", Node = Nodes.SmbClient,
        });
        list.Add(new SmbConfigSetting(false, "AuditServerDoesNotSupportSigning")
        {
            Id = "cli.AuditServerDoesNotSupportSigning", Category = Audit, Name = "Auditar servidores sin firma",
            Description = "Registra las conexiones a servidores que no firman. (Windows 11 24H2.)",
            Options = OnOff(), DefaultValue = "false", Node = Nodes.SmbClient,
        });

        // ---------------------------------------------------------------------------------
        // RENDIMIENTO
        // ---------------------------------------------------------------------------------
        AddPerf(list, true, "EnableLeasing", "Servidor: arrendamientos (leasing)", "Caché de cliente coherente en SMB 2.1+. Desactivar solo para diagnóstico.");
        AddPerf(list, true, "EnableOplocks", "Servidor: bloqueos oportunistas (oplocks)", "Permite a los clientes cachear ficheros abiertos.");
        AddPerf(list, true, "EnableMultiChannel", "Servidor: SMB multicanal", "Usa varias interfaces de red a la vez para una misma sesión SMB 3.");
        AddPerf(list, false, "EnableMultiChannel", "Cliente: SMB multicanal", "El cliente abre varias conexiones por distintas NIC si el servidor lo permite.");
        AddPerf(list, false, "EnableBandwidthThrottling", "Cliente: limitación de ancho de banda", "Limita las peticiones simultáneas en redes lentas.");
        AddPerf(list, false, "EnableLargeMtu", "Cliente: MTU grande (1 MB)", "Lecturas y escrituras de hasta 1 MB por petición.");
        AddPerfNumber(list, "DirectoryCacheLifetime", "Cliente: caché de directorios", "Segundos que se cachea el contenido de un directorio remoto.", "10");
        AddPerfNumber(list, "FileInfoCacheLifetime", "Cliente: caché de metadatos", "Segundos que se cachean los atributos de un fichero remoto.", "10");
        AddPerfNumber(list, "FileNotFoundCacheLifetime", "Cliente: caché de \"no encontrado\"", "Segundos que se recuerda que un fichero remoto no existe.", "5");
        AddPerfNumber(list, "SessionTimeout", "Cliente: tiempo de espera de sesión", "Segundos de espera de una respuesta del servidor antes de cortar.", "60");

        return list;
    }

    // ---- ayudantes ----------------------------------------------------------------------------

    private static void AddService(List<SettingDefinition> list, string svc, string name, string category, string node,
        string description, string? disableWarning, Risk disableRisk)
    {
        list.Add(new ServiceStartSetting(svc, false)
        {
            Id = $"svc.{svc}.start", Category = category, Name = name + " · tipo de inicio",
            Description = description, Node = node,
            Options = ServiceStartSetting.ServiceOptions(disableRisk, disableWarning),
        });
        list.Add(new ServiceStateSetting(svc)
        {
            Id = $"svc.{svc}.state", Category = category, Name = name + " · estado",
            Description = "Arranca o detiene el servicio ahora. Si otros servicios dependen de él, se detienen antes.",
            Kind = SettingKind.Choice, Node = node,
            Options = new[]
            {
                new SettingOption(ServiceStateSetting.Running, "En ejecución"),
                new SettingOption(ServiceStateSetting.Stopped, "Detenido", disableRisk, disableWarning),
            },
        });
    }

    private static void AddDriver(List<SettingDefinition> list, string driver, string name, string node, string description)
    {
        list.Add(new ServiceStartSetting(driver, true)
        {
            Id = $"drv.{driver}.start", Category = RoleDrivers, Name = name, Description = description,
            Impact = "Cambiar el inicio de un driver del kernel surte efecto tras reiniciar.",
            Node = node, Effect = ApplyEffect.Reboot,
            Options = ServiceStartSetting.DriverOptions(),
        });
    }

    private static void AddFeature(List<SettingDefinition> list, string feature, string name, string description,
        Risk onRisk, string? onWarning, bool invert = false)
    {
        list.Add(new FeatureSetting(feature)
        {
            Id = "feat." + feature, Category = ProtoFeatures, Name = name, Description = description,
            Impact = "Instalar o quitar una característica requiere reiniciar el equipo.",
            Options = OnOff("Instalada", "No instalada", onRisk: invert ? Risk.None : onRisk, onWarning: invert ? null : onWarning),
            DefaultValue = feature == "SMB1Protocol-Deprecation" ? null : (feature == "SmbDirect" ? null : "false"),
            Node = feature.Contains("Client") ? Nodes.SmbClient : Nodes.SmbServer,
        });
    }

    private static void AddPerf(List<SettingDefinition> list, bool server, string param, string name, string description) =>
        list.Add(new SmbConfigSetting(server, param)
        {
            Id = (server ? "srv." : "cli.") + param, Category = Performance, Name = name, Description = description,
            Options = OnOff(), DefaultValue = "true", Node = server ? Nodes.SmbServer : Nodes.SmbClient,
        });

    private static void AddPerfNumber(List<SettingDefinition> list, string param, string name, string description, string def) =>
        list.Add(new SmbConfigSetting(false, param)
        {
            Id = "cli." + param, Category = Performance, Name = name, Description = description,
            Kind = SettingKind.Number, Min = 0, Max = 3600, Unit = "s", DefaultValue = def, Node = Nodes.SmbClient,
        });
}
