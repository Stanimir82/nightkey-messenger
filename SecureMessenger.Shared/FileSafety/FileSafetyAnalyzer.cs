using System.Security.Cryptography;
using System.Text;
using MetadataExtractor;
using MetadataExtractor.Formats.Exif;
using UglyToad.PdfPig;
using DocumentFormat.OpenXml.Packaging;

namespace SecureMessenger.Shared.FileSafety;

/// <summary>
/// Анализира файлове за потенциални рискове без използване на ML.
/// 
/// Прилага детерминистични проверки върху файловата структура и метаданни.
/// Подходът е аналогичен на първата линия защита в съвременните антивирусни
/// продукти преди ML етапа: бърз, предсказуем, и audit-able.
/// 
/// ВАЖНО: Не претендира че замества пълноценен антивирус. Дава бърза оценка,
/// крайното решение е на потребителя.
/// </summary>
public class FileSafetyAnalyzer
{
    /// <summary>
    /// Максимален допустим размер на файл — 20 MB.
    /// Ограничението защитава срещу resource exhaustion attacks.
    /// </summary>
    public const long MaxFileSizeBytes = 20 * 1024 * 1024;

    /// <summary>
    /// Извършва пълен анализ на файл и връща резултат.
    /// </summary>
    /// <param name="fileBytes">Съдържанието на файла</param>
    /// <param name="originalFileName">Оригиналното име с разширение</param>
    public FileAnalysisResult Analyze(byte[] fileBytes, string originalFileName)
    {
        var result = new FileAnalysisResult
        {
            OriginalFileName = originalFileName,
            SizeBytes = fileBytes.Length,
            Sha256Hash = ComputeSha256(fileBytes)
        };

        // 1. Проверка на размера
        if (fileBytes.Length > MaxFileSizeBytes)
        {
            result.Risk = RiskLevel.Dangerous;
            result.Warnings.Add($"Файлът надвишава максималния размер от {MaxFileSizeBytes / (1024 * 1024)} MB.");
            return result;
        }

        if (fileBytes.Length == 0)
        {
            result.Risk = RiskLevel.Suspicious;
            result.Warnings.Add("Файлът е празен.");
            return result;
        }

        // 2. Magic bytes detection — определяме реалния тип независимо от extension
        result.DetectedType = DetectFileType(fileBytes);
        result.InfoFacts.Add($"Тип на файла според magic bytes: {result.DetectedType}");

        // 3. Проверка за extension mismatch
        var extension = System.IO.Path.GetExtension(originalFileName)?.ToLowerInvariant() ?? "";
        CheckExtensionMismatch(extension, result.DetectedType, result);

        // 4. Проверка за двойно разширение (photo.jpg.exe trick)
        CheckDoubleExtension(originalFileName, result);

        // 5. Опасни разширения
        CheckDangerousExtension(extension, result);

        // 6. Type-specific анализ
        try
        {
            switch (result.DetectedType)
            {
                case "JPEG image":
                case "PNG image":
                case "GIF image":
                    AnalyzeImage(fileBytes, result);
                    break;
                case "PDF document":
                    AnalyzePdf(fileBytes, result);
                    break;
                case "Office Open XML document":
                    AnalyzeOfficeDocument(fileBytes, result);
                    break;
            }
        }
        catch (Exception ex)
        {
            result.Warnings.Add($"Грешка при подробен анализ: {ex.Message}");
        }

        // 7. Финална оценка на риска
        if (result.Risk == RiskLevel.Safe && result.Warnings.Count > 0)
            result.Risk = RiskLevel.Caution;

        return result;
    }

    /// <summary>
    /// Открива типа на файла според началните байтове (magic numbers).
    /// </summary>
    private static string DetectFileType(byte[] bytes)
    {
        if (bytes.Length < 4) return "Unknown (too short)";

        // PNG: 89 50 4E 47 0D 0A 1A 0A
        if (bytes.Length >= 8 && bytes[0] == 0x89 && bytes[1] == 0x50 && bytes[2] == 0x4E && bytes[3] == 0x47)
            return "PNG image";

        // JPEG: FF D8 FF
        if (bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF)
            return "JPEG image";

        // GIF: 47 49 46 38 ("GIF8")
        if (bytes[0] == 0x47 && bytes[1] == 0x49 && bytes[2] == 0x46 && bytes[3] == 0x38)
            return "GIF image";

        // PDF: 25 50 44 46 ("%PDF")
        if (bytes[0] == 0x25 && bytes[1] == 0x50 && bytes[2] == 0x44 && bytes[3] == 0x46)
            return "PDF document";

        // ZIP-based formats (DOCX, XLSX, PPTX): 50 4B 03 04 ("PK..")
        if (bytes[0] == 0x50 && bytes[1] == 0x4B && bytes[2] == 0x03 && bytes[3] == 0x04)
            return "Office Open XML document";

        // Windows PE executable: 4D 5A ("MZ")
        if (bytes[0] == 0x4D && bytes[1] == 0x5A)
            return "Windows executable (PE)";

        // ELF executable (Linux): 7F 45 4C 46 (".ELF")
        if (bytes[0] == 0x7F && bytes[1] == 0x45 && bytes[2] == 0x4C && bytes[3] == 0x46)
            return "Linux executable (ELF)";

        // RAR archive: 52 61 72 21 ("Rar!")
        if (bytes[0] == 0x52 && bytes[1] == 0x61 && bytes[2] == 0x72 && bytes[3] == 0x21)
            return "RAR archive";

        // 7zip: 37 7A BC AF 27 1C
        if (bytes.Length >= 6 && bytes[0] == 0x37 && bytes[1] == 0x7A && bytes[2] == 0xBC && bytes[3] == 0xAF)
            return "7-Zip archive";

        return "Unknown type";
    }

    private static void CheckExtensionMismatch(string extension, string detectedType, FileAnalysisResult result)
    {
        var expected = extension switch
        {
            ".png" => "PNG image",
            ".jpg" or ".jpeg" => "JPEG image",
            ".gif" => "GIF image",
            ".pdf" => "PDF document",
            ".docx" or ".xlsx" or ".pptx" => "Office Open XML document",
            ".exe" or ".dll" => "Windows executable (PE)",
            ".rar" => "RAR archive",
            ".7z" => "7-Zip archive",
            _ => null
        };

        if (expected is not null && detectedType != expected)
        {
            result.Warnings.Add($"Разширението '{extension}' не съвпада с реалния тип на файла ({detectedType}). Възможна social engineering атака.");
            result.Risk = RiskLevel.Suspicious;
        }
    }

    private static void CheckDoubleExtension(string fileName, FileAnalysisResult result)
    {
        // photo.jpg.exe → две точки преди .exe
        var name = System.IO.Path.GetFileName(fileName);
        var dotCount = name.Count(c => c == '.');
        if (dotCount >= 2)
        {
            var lastExt = System.IO.Path.GetExtension(name).ToLowerInvariant();
            var nameWithoutLast = System.IO.Path.GetFileNameWithoutExtension(name);
            var prevExt = System.IO.Path.GetExtension(nameWithoutLast).ToLowerInvariant();

            string[] dangerous = { ".exe", ".scr", ".bat", ".vbs", ".ps1", ".jar", ".com" };
            string[] commonImage = { ".jpg", ".jpeg", ".png", ".gif", ".pdf", ".docx", ".xlsx" };

            if (dangerous.Contains(lastExt) && commonImage.Contains(prevExt))
            {
                result.Warnings.Add($"Двойно разширение '{prevExt}{lastExt}' — класическа техника за заблуда. Файлът изпълним, не е документ.");
                result.Risk = RiskLevel.Dangerous;
            }
        }
    }

    private static void CheckDangerousExtension(string extension, FileAnalysisResult result)
    {
        string[] dangerous = { ".exe", ".scr", ".bat", ".cmd", ".vbs", ".ps1", ".jar", ".com", ".msi", ".reg" };
        if (dangerous.Contains(extension))
        {
            result.Warnings.Add($"Разширение '{extension}' е изпълним файл. Изпълнявайте само от доверени източници.");
            if (result.Risk < RiskLevel.Suspicious)
                result.Risk = RiskLevel.Suspicious;
        }
    }

    private static void AnalyzeImage(byte[] bytes, FileAnalysisResult result)
    {
        using var ms = new MemoryStream(bytes);
        try
        {
            var directories = ImageMetadataReader.ReadMetadata(ms);

            // Опитваме да извлечем размера
            foreach (var directory in directories)
            {
                foreach (var tag in directory.Tags)
                {
                    if (tag.Name == "Image Width" || tag.Name == "Image Height")
                    {
                        result.InfoFacts.Add($"{tag.Name}: {tag.Description}");
                    }

                    // GPS координати — privacy concern
                    if (tag.Name.Contains("GPS") && !string.IsNullOrEmpty(tag.Description))
                    {
                        result.InfoFacts.Add($"⚠ {tag.Name}: {tag.Description}");
                        if (tag.Name == "GPS Latitude" || tag.Name == "GPS Longitude")
                        {
                            result.Warnings.Add("Изображението съдържа GPS координати — разкрива местоположение.");
                        }
                    }

                    // Камера информация
                    if (tag.Name == "Make" || tag.Name == "Model" || tag.Name == "Software")
                    {
                        result.InfoFacts.Add($"{tag.Name}: {tag.Description}");
                    }
                }
            }
        }
        catch (Exception ex)
        {
            result.InfoFacts.Add($"EXIF четене не е възможно: {ex.Message}");
        }
    }

    private static void AnalyzePdf(byte[] bytes, FileAnalysisResult result)
    {
        try
        {
            using var stream = new MemoryStream(bytes);
            using var pdf = PdfDocument.Open(stream);

            result.InfoFacts.Add($"Страници: {pdf.NumberOfPages}");

            // Опит да открием JavaScript в PDF (raw search в bytes-овете)
            var content = Encoding.UTF8.GetString(bytes);
            if (content.Contains("/JavaScript") || content.Contains("/JS "))
            {
                result.Warnings.Add("PDF съдържа JavaScript — потенциален вектор за malware.");
                result.Risk = RiskLevel.Suspicious;
            }

            // Auto-actions (отваряне на URL автоматично)
            if (content.Contains("/OpenAction") || content.Contains("/Launch"))
            {
                result.Warnings.Add("PDF съдържа auto-actions — може да отвори URL или приложение автоматично.");
                if (result.Risk < RiskLevel.Suspicious)
                    result.Risk = RiskLevel.Suspicious;
            }

            // Embedded files
            if (content.Contains("/EmbeddedFile") || content.Contains("/EmbeddedFiles"))
            {
                result.Warnings.Add("PDF съдържа вградени файлове.");
            }
        }
        catch (Exception ex)
        {
            result.Warnings.Add($"Невъзможен анализ на PDF: {ex.Message}");
        }
    }

    private static void AnalyzeOfficeDocument(byte[] bytes, FileAnalysisResult result)
    {
        try
        {
            using var ms = new MemoryStream(bytes);
            using var doc = WordprocessingDocument.Open(ms, false);

            // Office macros: всички файлове с разширение .docm/.xlsm/.pptm имат макроси
            // ZIP-вътре проверяваме за vbaProject.bin
            ms.Position = 0;
            using var archive = new System.IO.Compression.ZipArchive(ms, System.IO.Compression.ZipArchiveMode.Read);
            var hasMacros = archive.Entries.Any(e => e.FullName.EndsWith("vbaProject.bin", StringComparison.OrdinalIgnoreCase));

            if (hasMacros)
            {
                result.Warnings.Add("Документът съдържа VBA макроси — главна причина за Office malware.");
                result.Risk = RiskLevel.Dangerous;
            }

            // Външни референции (potential phishing)
            var hasExternalRefs = archive.Entries.Any(e =>
                e.FullName.Contains("externalLinks", StringComparison.OrdinalIgnoreCase) ||
                e.FullName.Contains("externalReferences", StringComparison.OrdinalIgnoreCase));

            if (hasExternalRefs)
            {
                result.Warnings.Add("Документът съдържа външни референции/линкове.");
                if (result.Risk < RiskLevel.Caution)
                    result.Risk = RiskLevel.Caution;
            }
        }
        catch (Exception ex)
        {
            result.InfoFacts.Add($"Office анализ ограничен: {ex.Message}");
        }
    }

    private static string ComputeSha256(byte[] bytes)
    {
        var hash = SHA256.HashData(bytes);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}

/// <summary>
/// Резултат от анализ на файл.
/// </summary>
public class FileAnalysisResult
{
    public string OriginalFileName { get; set; } = "";
    public string DetectedType { get; set; } = "";
    public long SizeBytes { get; set; }
    public string Sha256Hash { get; set; } = "";
    public RiskLevel Risk { get; set; } = RiskLevel.Safe;
    public List<string> Warnings { get; set; } = new();
    public List<string> InfoFacts { get; set; } = new();

    public string SizeFormatted => SizeBytes switch
    {
        < 1024 => $"{SizeBytes} B",
        < 1024 * 1024 => $"{SizeBytes / 1024.0:F1} KB",
        _ => $"{SizeBytes / (1024.0 * 1024):F1} MB"
    };
}

/// <summary>
/// Нива на риск за файл.
/// </summary>
public enum RiskLevel
{
    Safe = 0,
    Caution = 1,
    Suspicious = 2,
    Dangerous = 3
}