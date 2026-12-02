using System.Windows;

namespace IpcExplorer.UI;

/// <summary>Ventana de detalle: texto completo del elemento, seleccionable y copiable.</summary>
public partial class DetailWindow : Window
{
    public DetailWindow(string title, string text)
    {
        InitializeComponent();
        DarkTitleBar.Apply(this);
        Title = title;
        Body.Text = text.Replace("\r\n", "\n").Replace("\n", Environment.NewLine);
        CopyButton.Click += (_, _) =>
        {
            try { Clipboard.SetText(Body.Text); } catch { /* portapapeles ocupado por otro proceso */ }
        };
        CloseButton.Click += (_, _) => Close();
    }
}
