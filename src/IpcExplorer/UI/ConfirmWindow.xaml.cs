using System.Windows;
using System.Windows.Media;
using IpcExplorer.Config;

namespace IpcExplorer.UI;

/// <summary>Elemento a confirmar: un cambio de ajuste, un paso de perfil o un comando.</summary>
public sealed class ConfirmItem
{
    public ConfirmItem(string title, string detail, Risk risk, string? warning)
    {
        Title = title;
        Detail = detail;
        Risk = risk;
        Warning = warning;
    }

    public string Title { get; }
    public string Detail { get; }
    public Risk Risk { get; }
    public string? Warning { get; }
    public bool HasWarning => !string.IsNullOrWhiteSpace(Warning);
    public string RiskText => Risk switch
    {
        Risk.Critical => "RIESGO CRÍTICO", Risk.High => "RIESGO ALTO", Risk.Medium => "RIESGO MEDIO",
        Risk.Low => "riesgo bajo", _ => "sin riesgo",
    };
    public Brush Border => (Brush)Application.Current.FindResource(Risk switch
    {
        Risk.Critical or Risk.High => "Bad",
        Risk.Medium => "Warn",
        _ => "Line",
    });
}

/// <summary>
/// Diálogo de confirmación. Muestra cada cambio con su valor actual → nuevo, riesgo y advertencia.
/// Si algún cambio es de riesgo alto o crítico (p. ej. activar SMB1), exige marcar
/// "Entiendo los riesgos" antes de habilitar el botón Aplicar.
/// </summary>
public partial class ConfirmWindow : Window
{
    public ConfirmWindow(string title, string intro, IReadOnlyList<ConfirmItem> items,
        string? extraWarning = null, IEnumerable<string>? skipped = null, IEnumerable<ApplyEffect>? effects = null,
        string applyText = "Aplicar cambios")
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
        Title = title;
        HeaderText.Text = title;
        IntroText.Text = intro;
        Items.ItemsSource = items;
        ApplyButton.Content = applyText;

        ExtraWarningBox.Visibility = string.IsNullOrWhiteSpace(extraWarning) ? Visibility.Collapsed : Visibility.Visible;
        ExtraWarningText.Text = extraWarning ?? "";

        var skippedList = skipped?.ToList() ?? new List<string>();
        SkippedText.Text = skippedList.Count == 0 ? "" : "Se omiten:\n  · " + string.Join("\n  · ", skippedList);

        var fx = effects?.Where(e => e != ApplyEffect.Immediate).Distinct().ToList() ?? new List<ApplyEffect>();
        EffectsText.Text = fx.Count == 0 ? "" : "Para que surta efecto hará falta: " + string.Join(", ", fx.Select(SettingDefinition.EffectText)) + ".";

        bool needsAck = items.Any(i => i.Risk >= Risk.High);
        AckBox.Visibility = needsAck ? Visibility.Visible : Visibility.Collapsed;
        ApplyButton.IsEnabled = !needsAck;
        AckBox.Click += (_, _) => ApplyButton.IsEnabled = AckBox.IsChecked == true;
        if (needsAck) ApplyButton.Style = (Style)FindResource("DangerButton");

        ApplyButton.Click += (_, _) => DialogResult = true;
        CancelButton.Click += (_, _) => DialogResult = false;
    }

    public static IReadOnlyList<ConfirmItem> FromChanges(IEnumerable<ChangeRequest> changes) =>
        changes.Select(c => new ConfirmItem(
            $"{c.Setting.Name}",
            $"{c.Setting.Label(c.OldValue)}  →  {c.Setting.Label(c.NewValue)}\n{c.Setting.Backend}",
            c.Setting.RiskOf(c.NewValue),
            c.Setting.WarningOf(c.NewValue))).ToList();
}
