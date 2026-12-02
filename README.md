# IPC Explorer

Aplicación de escritorio para entender y gestionar la comunicación entre procesos en Windows y la pila SMB: named pipes, puertos ALPC, RPC, sockets, el servidor y el cliente SMB, los recursos compartidos y sus políticas. Está hecha en C# con WPF y .NET 8, con tema oscuro.

La versión 2 parte del inventario en vivo de la primera y añade una consola de comandos, la visualización del flujo, la gestión real de protocolos, servicios y políticas, un explorador de recursos y un registro con copias de seguridad.

> Los cambios son reales. Las pestañas Rol y servicios, Protocolos SMB y Políticas modifican el registro, los servicios, las características de Windows y el firewall del equipo donde se ejecuta. Antes de cada cambio se guarda una copia de seguridad para poder deshacerlo. Úsala en una máquina de pruebas.

## Compilar y ejecutar

Necesitas Windows 10/11 o Server 2016 o posterior de 64 bits, el [SDK de .NET 8](https://dotnet.microsoft.com/download/dotnet/8.0) y acceso a nuget.org la primera vez, para descargar el paquete `NtApiDotNet`.

```powershell
dotnet build -c Release
dotnet run -c Release --project src\IpcExplorer
```

También puedes abrir `IpcExplorerV2.sln` en Visual Studio 2022. Para generar un ejecutable único que lleves a otro equipo (necesita el runtime de .NET 8 Desktop):

```powershell
dotnet publish src\IpcExplorer -c Release -r win-x64 --self-contained false -p:PublishSingleFile=true
```

## Privilegios de administrador

La aplicación arranca sin elevar. Como usuario estándar puedes ver el inventario, ejecutar los comandos de consulta y navegar por los recursos a los que tengas acceso. Para aplicar cualquier cambio, leer `Get-SmbServerConfiguration`, consultar las características de Windows, ver sesiones y archivos abiertos o ver los permisos de los recursos hace falta ser administrador.

Cuando algo lo necesita, la interfaz lo avisa y ofrece reiniciar como administrador (con el diálogo de UAC). La aplicación vuelve a abrirse en la misma pestaña.

## Pestañas

| Pestaña | Qué hace |
|---|---|
| Inventario | Cuatro vistas en vivo: puertos ALPC, named pipes, sockets y servidor SMB. |
| Comandos | 42 operaciones predefinidas en 8 categorías, sin texto libre: los parámetros salen de listas generadas en vivo (pipes, recursos, sesiones, procesos). Incluye el endpoint mapper de RPC, llamadas a srvsvc, permisos de recursos, token, simulación de acceso de red, paquetes SMB2/3 y SMB1 NEGOTIATE construidos a mano contra este equipo y acciones reversibles (crear un recurso de laboratorio, reiniciar el servidor, cerrar sesiones). |
| Visualización | Mapa por capas: red, SMB, kernel, servicios y tu proceso. Cada llamada real se anima en orden, en azul si está en curso, en verde si funciona y en rojo si se deniega o falla. Un clic en un nodo da la explicación, la actividad y los comandos relacionados. También hay un panel de flujo lateral disponible en cualquier pestaña. |
| Rol y servicios | El rol actual y perfiles de un clic: cliente y servidor, solo cliente, solo servidor, aislado, endurecido y valores predeterminados de Windows. Tipo de inicio y estado de LanmanServer, LanmanWorkstation, Spooler, RemoteRegistry, la detección de red y los drivers srv2, srvnet, mrxsmb y bowser. |
| Protocolos SMB | Matriz de SMB 1.0, 2.x y 3.x para servidor y cliente, con interruptores, prueba en vivo y ajustes finos (dialectos, QUIC, compresión, mailslots, características de SMB1, drivers mrxsmb10 y mrxsmb20). |
| Políticas | Firma y cifrado, NTLM y LM, sesión nula, recursos administrativos, filtrado UAC remoto, NetBIOS, firewall por perfil, auditoría y rendimiento. Cada ajuste explica qué hace, qué impacto tiene, dónde se guarda y cuál es su valor predeterminado. |
| Recursos compartidos | Lista de recursos y navegación por SMB (`\\equipo\recurso`) o por ruta local. Vista previa de imágenes, texto y hexadecimal, metadatos, SHA-256 y permisos del recurso y de NTFS. IPC$ muestra sus pipes. |
| Logs y configuración | Registro de todo lo que se hace, incluidos los scripts de PowerShell y las llamadas al administrador de servicios. Copias de seguridad con opción de revertir o deshacer el último cambio, y exportación e importación de la configuración completa en JSON. |

## Cómo se aplican los cambios

Cada ajuste usa la vía oficial de Windows:

- Servidor y cliente SMB: `Set-SmbServerConfiguration` y `Set-SmbClientConfiguration`.
- Valores de LSA, MSV1_0 y LanmanServer: el registro. Si una directiva de grupo fija el valor, se avisa y se escribe también la directiva local.
- Servicios y drivers: la API del Service Control Manager (`ChangeServiceConfig`, `StartService`, `ControlService`). Al detener un servicio se detienen antes los que dependen de él.
- Características de SMB1 y SMB Direct: DISM.
- Firewall: `Enable-NetFirewallRule` y `Disable-NetFirewallRule` por grupo y perfil.
- NetBIOS: `SetTcpipNetbios` por WMI.

Antes de aplicar nada se muestra cada cambio, del valor actual al nuevo, con su riesgo. Los de riesgo alto o crítico, como activar SMB1 (la puerta de EternalBlue y WannaCry), obligan a marcar "Entiendo los riesgos". Al terminar se ofrece reiniciar el servicio Servidor si hace falta, o se avisa de que hay que reiniciar el equipo.

Las copias de seguridad, los logs y las exportaciones se guardan en `%LOCALAPPDATA%\IpcExplorerV2\`.

## Límites

- SMB 2.x y 3.x solo se separan con los dialectos mínimo y máximo de Windows 11 24H2 y Server 2025. En versiones anteriores comparten interruptor y la aplicación lo explica.
- Los ajustes que no existen en tu versión o edición aparecen como "no disponible" en lugar de fallar.
- En un equipo de dominio, una directiva de grupo puede volver a imponer su valor en la siguiente actualización.
- Las sondas de protocolo y las pruebas de acceso solo se dirigen a este equipo (127.0.0.1, ::1, localhost o su nombre).
- Activar o desactivar características y drivers requiere reiniciar Windows. La cabecera lo indica.

## Estructura del código

```
src/IpcExplorer/
  Core/           registro, PowerShell, reinicio elevado, contexto, formato de security descriptors
  Native/         P/Invoke: SCM, NetAPI (srvsvc), RPC (epmapper), seguridad, iphlpapi
  Providers/      proveedores del inventario en vivo
  Config/         motor de configuración: catálogo de ajustes, backends, perfiles, matriz, copias
  Commands/       catálogo de comandos, sondas SMB, endpoint mapper, recursos, token
  Visualization/  bus de eventos de flujo entre la lógica y el mapa
  UI/             ventanas y pestañas WPF
```

Para añadir un ajuste basta una entrada en `Config/SettingsCatalog.cs`. Para añadir un comando, una entrada en `Commands/CommandCatalog.cs`. La interfaz, el registro, las copias y la visualización lo recogen solos.
