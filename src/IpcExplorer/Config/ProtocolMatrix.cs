namespace IpcExplorer.Config;

/// <summary>Una celda de la matriz: SMB1, SMB 2.x o SMB 3.x, del servidor o del cliente.</summary>
public sealed class ProtocolCell
{
    public required string Role { get; init; }          // "Servidor" / "Cliente"
    public required string Protocol { get; init; }      // "SMB 1.0", "SMB 2.x", "SMB 3.x"
    public required string Dialects { get; init; }
    public bool? Enabled { get; init; }                 // null = no se pudo determinar
    public required string StateText { get; init; }
    public bool CanToggle { get; init; }
    public string? Limitation { get; init; }
    public Risk EnableRisk { get; init; }
    public string? EnableWarning { get; init; }
    /// <summary>Ajustes a cambiar para dejar la celda encendida (true) o apagada (false).</summary>
    public required Func<bool, List<(string Id, string Value)>> TargetsFor { get; init; }
}

/// <summary>
/// Traduce "quiero SMB1/SMB2/SMB3 activado o no" en los ajustes reales de Windows.
///
/// SMB2 y SMB3 comparten pila y no tienen interruptores propios. Solo se pueden separar con
/// los dialectos mínimo y máximo (Windows 11 24H2 / Server 2025 o posterior). En versiones
/// anteriores la matriz lo explica y los mueve juntos.
/// </summary>
public static class ProtocolMatrix
{
    private static readonly string[] Order = { "None", "SMB202", "SMB210", "SMB300", "SMB302", "SMB311" };
    private static int Rank(string? dialect) => Math.Max(0, Array.IndexOf(Order, dialect ?? "None"));

    private static SettingState Read(string id, SystemSnapshot s) =>
        SettingsCatalog.Find(id)?.Read(s) ?? SettingState.NotAvailable("desconocido");

    private static bool? Bool(SettingState st) => st.Available && st.Value is not null ? st.Value == "true" : null;

    private static string Text(bool? enabled, string? extra = null) =>
        (enabled switch { true => "Habilitado", false => "Deshabilitado", _ => "Desconocido" }) +
        (extra is null ? "" : " · " + extra);

    public static List<ProtocolCell> Build(SystemSnapshot s)
    {
        var cells = new List<ProtocolCell>();

        // ---------------- Servidor ----------------
        var srv1 = Read("srv.EnableSMB1Protocol", s);
        var srv1Feature = Read("feat.SMB1Protocol-Server", s);
        bool? srv1On = Bool(srv1);
        if (srv1On == true && Bool(srv1Feature) == false) srv1On = false;
        cells.Add(new ProtocolCell
        {
            Role = "Servidor", Protocol = "SMB 1.0", Dialects = "NT LM 0.12 (CIFS)",
            Enabled = srv1On,
            StateText = Text(srv1On, Bool(srv1Feature) == false ? "característica no instalada" : null),
            CanToggle = srv1.Available,
            Limitation = srv1.Available ? null : srv1.Note,
            EnableRisk = Risk.Critical, EnableWarning = Warnings.Smb1,
            TargetsFor = on =>
            {
                var t = new List<(string, string)> { ("srv.EnableSMB1Protocol", on ? "true" : "false") };
                if (on && Bool(srv1Feature) != true && srv1Feature.Available) t.Insert(0, ("feat.SMB1Protocol-Server", "true"));
                return t;
            },
        });

        var srv2 = Read("srv.EnableSMB2Protocol", s);
        var srvMin = Read("srv.Smb2DialectMin", s);
        var srvMax = Read("srv.Smb2DialectMax", s);
        bool srvDialects = srvMin.Available && srvMax.Available && srvMin.Value is not null && srvMax.Value is not null;
        bool? family = Bool(srv2);
        AddPair(cells, "Servidor", family, srvDialects, srvMin.Value, srvMax.Value,
            "srv.EnableSMB2Protocol", "srv.Smb2DialectMin", "srv.Smb2DialectMax", srv2.Available);

        // ---------------- Cliente ----------------
        var cli1Feature = Read("feat.SMB1Protocol-Client", s);
        var cli1Driver = Read("drv.mrxsmb10", s);
        bool? cli1On = cli1Driver.Available ? Bool(cli1Driver) : Bool(cli1Feature) is false ? false : null;
        if (Bool(cli1Feature) == false) cli1On = false;
        cells.Add(new ProtocolCell
        {
            Role = "Cliente", Protocol = "SMB 1.0", Dialects = "NT LM 0.12 (CIFS)",
            Enabled = cli1On,
            StateText = Text(cli1On, !cli1Driver.Available ? "driver mrxsmb10 no instalado" : null),
            CanToggle = cli1Feature.Available || cli1Driver.Available,
            Limitation = cli1Feature.Available || cli1Driver.Available ? null :
                "No se puede leer el estado: requiere administrador o la edición no incluye SMB1.",
            EnableRisk = Risk.Critical, EnableWarning = Warnings.Smb1,
            TargetsFor = on =>
            {
                var t = new List<(string, string)>();
                if (on)
                {
                    if (cli1Feature.Available && Bool(cli1Feature) != true) t.Add(("feat.SMB1Protocol-Client", "true"));
                    if (cli1Driver.Available) t.Add(("drv.mrxsmb10", "true"));
                }
                else
                {
                    if (cli1Driver.Available) t.Add(("drv.mrxsmb10", "false"));
                    else if (cli1Feature.Available) t.Add(("feat.SMB1Protocol-Client", "false"));
                }
                return t;
            },
        });

        var cliMin = Read("cli.Smb2DialectMin", s);
        var cliMax = Read("cli.Smb2DialectMax", s);
        var cli2Driver = Read("drv.mrxsmb20", s);
        bool cliDialects = cliMin.Available && cliMax.Available && cliMin.Value is not null && cliMax.Value is not null;
        bool? cliFamily = cli2Driver.Available ? Bool(cli2Driver) : true;
        AddPair(cells, "Cliente", cliFamily, cliDialects, cliMin.Value, cliMax.Value,
            cli2Driver.Available ? "drv.mrxsmb20" : null, "cli.Smb2DialectMin", "cli.Smb2DialectMax", true);

        return cells;
    }

    /// <summary>Celdas SMB 2.x y SMB 3.x de un rol.</summary>
    private static void AddPair(List<ProtocolCell> cells, string role, bool? family, bool dialects,
        string? min, string? max, string? familyId, string minId, string maxId, bool familyAvailable)
    {
        bool? on2 = family == false ? false : family is null ? null : dialects ? Rank(min) <= Rank("SMB210") : true;
        bool? on3 = family == false ? false : family is null ? null : dialects ? (max == "None" || Rank(max) >= Rank("SMB300")) : true;

        string? limitation = dialects ? null :
            "Esta versión de Windows no permite separar SMB 2.x de SMB 3.x (los dialectos mínimo y máximo llegan con " +
            "Windows 11 24H2 / Server 2025). Este interruptor activa o desactiva los dos a la vez.";
        if (familyId is null && !dialects)
            limitation = "En esta versión el cliente SMB 2/3 no tiene un interruptor independiente: forma parte del redirector.";

        List<(string, string)> Targets(bool is3, bool on)
        {
            var t = new List<(string, string)>();
            if (!dialects)
            {
                if (familyId is not null) t.Add((familyId, on ? "true" : "false"));
                return t;
            }
            bool other = is3 ? on2 ?? true : on3 ?? true;     // estado de la otra celda
            bool want2 = is3 ? other : on;
            bool want3 = is3 ? on : other;
            if (!want2 && !want3)
            {
                if (familyId is not null) t.Add((familyId, "false"));
                return t;
            }
            if (familyId is not null && family == false) t.Add((familyId, "true"));
            t.Add((minId, want2 ? "None" : "SMB300"));
            t.Add((maxId, want3 ? "None" : "SMB210"));
            return t;
        }

        bool canToggle = familyAvailable && (dialects || familyId is not null);
        cells.Add(new ProtocolCell
        {
            Role = role, Protocol = "SMB 2.x", Dialects = "2.0.2 · 2.1",
            Enabled = on2, StateText = Text(on2, dialects ? $"mín. {min}, máx. {max}" : "ligado a SMB 3.x"),
            CanToggle = canToggle, Limitation = limitation,
            EnableRisk = Risk.None,
            TargetsFor = on => Targets(false, on),
        });
        cells.Add(new ProtocolCell
        {
            Role = role, Protocol = "SMB 3.x", Dialects = "3.0 · 3.0.2 · 3.1.1",
            Enabled = on3, StateText = Text(on3, dialects ? $"mín. {min}, máx. {max}" : "ligado a SMB 2.x"),
            CanToggle = canToggle, Limitation = limitation,
            EnableRisk = Risk.None,
            TargetsFor = on => Targets(true, on),
        });
    }
}
