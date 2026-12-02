namespace IpcExplorer.Config;

/// <summary>Textos de advertencia reutilizados en ajustes, perfiles y matriz de protocolos.</summary>
public static class Warnings
{
    public const string Smb1 =
        "SMBv1 es un protocolo diseñado en los años 80 y abandonado por Microsoft desde 2014. " +
        "Fue la puerta de entrada de EternalBlue (MS17-010, CVE-2017-0144), el exploit filtrado de la NSA " +
        "que usaron WannaCry y NotPetya en 2017 para propagarse solos, sin intervención del usuario, por redes enteras. " +
        "SMBv1 no cifra, no tiene integridad previa a la autenticación (pre-auth integrity), así que admite ataques de " +
        "degradación y de intermediario, y su firma se basa en MD5. Windows 10 1709 y posteriores ya no lo instalan. " +
        "Actívalo solo si un dispositivo antiguo (NAS, impresora o escáner) no admite otra cosa, mantén el equipo parcheado " +
        "y vuelve a desactivarlo cuando termines.";

    public const string Smb2Off =
        "SMB 2.x y 3.x comparten la misma pila: desactivar SMB2 desactiva también SMB3. Se pierden el cifrado, la firma " +
        "moderna, el multicanal y los arrendamientos, y casi ningún cliente actual podrá conectarse. Microsoft solo lo " +
        "contempla como diagnóstico temporal.";

    public const string ServerOff =
        "Sin el servicio Servidor nadie podrá acceder por red a este equipo: desaparecen IPC$, C$, ADMIN$ y todos los " +
        "recursos compartidos, y se dejan de exponer los pipes de red (srvsvc, lsarpc, samr...). La administración " +
        "remota que depende de SMB dejará de funcionar. Tu acceso a otros equipos no cambia.";

    public const string WorkstationOff =
        "Sin el servicio Estación de trabajo este equipo no podrá conectarse a recursos de red (unidades asignadas, " +
        "\\\\servidor\\recurso). En un dominio se rompen Netlogon, el inicio de sesión de dominio y las directivas de grupo. " +
        "Otros servicios que dependen de él se detendrán.";

    public const string GuestLogons =
        "Permite que el cliente SMB se conecte como invitado sin credenciales a servidores que lo ofrecen. Esas sesiones " +
        "no admiten firma ni cifrado: un atacante en la red puede suplantar el servidor y servir ficheros manipulados. " +
        "Windows lo bloquea por defecto.";

    public const string SigningOff =
        "Sin firma obligatoria, un atacante en la red puede retransmitir autenticaciones NTLM hacia este servidor " +
        "(NTLM relay) o modificar el tráfico SMB.";

    public const string LmWeak =
        "Los niveles 0-2 permiten enviar respuestas LM o NTLMv1, que se rompen en minutos con tablas o fuerza bruta. " +
        "Un atacante que capture una autenticación puede recuperar la contraseña o reutilizarla.";

    public const string TokenFilter =
        "Con 1, las cuentas locales administradoras obtienen un token completo al autenticarse por red: acceso a C$ y " +
        "ADMIN$, PsExec, servicios y WMI remotos. Es lo que permite el movimiento lateral con credenciales locales " +
        "reutilizadas (pass-the-hash). Windows lo deja en 0 por seguridad.";

    public const string Anonymous =
        "Amplía lo que puede hacer una sesión anónima (sesión nula) por IPC$: enumerar usuarios, recursos o políticas " +
        "sin credenciales. Es la base de herramientas de reconocimiento como enum4linux o rpcclient.";
}
