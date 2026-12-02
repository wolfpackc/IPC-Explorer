namespace IpcExplorer.Commands;

/// <summary>
/// Tipo y dimensiones de imágenes leyendo solo la cabecera (sin decodificar ni cargar el fichero).
/// Útil para inventariar fotos de un recurso compartido de forma barata incluso por red.
/// </summary>
public static class ImageInfo
{
    public static readonly HashSet<string> ImageExt = new(StringComparer.OrdinalIgnoreCase)
        { ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".tif", ".tiff", ".ico", ".webp", ".heic", ".jfif" };
    public static readonly HashSet<string> DocExt = new(StringComparer.OrdinalIgnoreCase)
        { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".odt", ".ods", ".rtf", ".txt", ".md", ".csv" };
    public static readonly HashSet<string> AudioExt = new(StringComparer.OrdinalIgnoreCase) { ".mp3", ".wav", ".flac", ".ogg", ".m4a", ".wma" };
    public static readonly HashSet<string> VideoExt = new(StringComparer.OrdinalIgnoreCase) { ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm" };
    public static readonly HashSet<string> ArchiveExt = new(StringComparer.OrdinalIgnoreCase) { ".zip", ".7z", ".rar", ".tar", ".gz", ".cab", ".iso" };
    public static readonly HashSet<string> ExecExt = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".sys", ".msi", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".lnk", ".scr", ".hta" };
    public static readonly HashSet<string> TextExt = new(StringComparer.OrdinalIgnoreCase)
        { ".txt", ".log", ".csv", ".json", ".xml", ".ini", ".md", ".cfg", ".conf", ".ps1", ".bat", ".cmd", ".cs", ".py", ".js", ".html", ".htm", ".css", ".yaml", ".yml", ".reg", ".inf" };

    public static string Category(string extension)
    {
        if (ImageExt.Contains(extension)) return "Imagen";
        if (DocExt.Contains(extension)) return "Documento";
        if (AudioExt.Contains(extension)) return "Audio";
        if (VideoExt.Contains(extension)) return "Vídeo";
        if (ArchiveExt.Contains(extension)) return "Comprimido";
        if (ExecExt.Contains(extension)) return "Ejecutable / script";
        return extension.Length == 0 ? "Sin extensión" : "Otro";
    }

    /// <summary>Formato y dimensiones a partir de la cabecera; null si no se reconoce.</summary>
    public static (string Format, int Width, int Height)? TryRead(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 4096);
            var head = new byte[32];
            int n = fs.Read(head, 0, head.Length);
            if (n < 24) return null;

            // PNG: firma de 8 bytes y chunk IHDR con ancho/alto big-endian.
            if (head[0] == 0x89 && head[1] == 'P' && head[2] == 'N' && head[3] == 'G')
                return ("PNG", BE32(head, 16), BE32(head, 20));
            // GIF: "GIF87a"/"GIF89a" + ancho/alto little-endian de 16 bits.
            if (head[0] == 'G' && head[1] == 'I' && head[2] == 'F')
                return ("GIF", head[6] | head[7] << 8, head[8] | head[9] << 8);
            // BMP: "BM" + BITMAPINFOHEADER (ancho en 18, alto en 22; alto negativo = de arriba abajo).
            if (head[0] == 'B' && head[1] == 'M')
                return ("BMP", LE32(head, 18), Math.Abs(LE32(head, 22)));
            // JPEG: recorrer segmentos hasta un SOFn.
            if (head[0] == 0xFF && head[1] == 0xD8)
                return Jpeg(fs);
            if (head[0] == 'R' && head[1] == 'I' && head[2] == 'F' && head[3] == 'F' && head[8] == 'W' && head[9] == 'E')
                return ("WEBP", 0, 0);
            if ((head[0] == 'I' && head[1] == 'I' && head[2] == 42) || (head[0] == 'M' && head[1] == 'M' && head[3] == 42))
                return ("TIFF", 0, 0);
        }
        catch { }
        return null;
    }

    private static (string, int, int)? Jpeg(FileStream fs)
    {
        fs.Position = 2;
        var b = new byte[9];
        for (int guard = 0; guard < 512; guard++)
        {
            int m1 = fs.ReadByte();
            if (m1 < 0) return null;
            if (m1 != 0xFF) continue;
            int marker = fs.ReadByte();
            while (marker == 0xFF) marker = fs.ReadByte();
            if (marker < 0 || marker == 0xD9 || marker == 0xDA) return ("JPEG", 0, 0);
            if (marker is >= 0xD0 and <= 0xD7 or 0x01) continue;   // marcadores sin longitud
            if (fs.Read(b, 0, 2) != 2) return null;
            int len = b[0] << 8 | b[1];
            bool sof = marker is >= 0xC0 and <= 0xCF && marker != 0xC4 && marker != 0xC8 && marker != 0xCC;
            if (sof)
            {
                if (fs.Read(b, 0, 5) != 5) return null;
                return ("JPEG", b[3] << 8 | b[4], b[1] << 8 | b[2]);
            }
            fs.Position += len - 2;
        }
        return null;
    }

    private static int BE32(byte[] b, int o) => b[o] << 24 | b[o + 1] << 16 | b[o + 2] << 8 | b[o + 3];
    private static int LE32(byte[] b, int o) => b[o] | b[o + 1] << 8 | b[o + 2] << 16 | b[o + 3] << 24;

    /// <summary>BMP de 24 bits generado (degradado con cuadrícula) para el recurso de laboratorio.</summary>
    public static byte[] SampleBitmap(int width = 320, int height = 200)
    {
        int stride = (width * 3 + 3) & ~3;
        int size = 54 + stride * height;
        var bmp = new byte[size];
        void W32(int o, int v) { bmp[o] = (byte)v; bmp[o + 1] = (byte)(v >> 8); bmp[o + 2] = (byte)(v >> 16); bmp[o + 3] = (byte)(v >> 24); }
        bmp[0] = (byte)'B'; bmp[1] = (byte)'M';
        W32(2, size); W32(10, 54); W32(14, 40); W32(18, width); W32(22, height);
        bmp[26] = 1; bmp[28] = 24; W32(34, stride * height); W32(38, 2835); W32(42, 2835);
        for (int y = 0; y < height; y++)
        for (int x = 0; x < width; x++)
        {
            int o = 54 + (height - 1 - y) * stride + x * 3;   // BMP se guarda de abajo arriba
            bool grid = x % 40 == 0 || y % 40 == 0;
            bmp[o] = (byte)(grid ? 0x3F : 60 + y * 120 / height);          // B
            bmp[o + 1] = (byte)(grid ? 0xFF : 20 + x * 60 / width);        // G
            bmp[o + 2] = (byte)(grid ? 0xD7 : 30 + (x + y) * 90 / (width + height)); // R
        }
        return bmp;
    }
}
