using SecureMessenger.Shared.FileSafety;
using System.Text;

namespace SecureMessenger.Tests;

public class FileSafetyAnalyzerTests
{
    private readonly FileSafetyAnalyzer _analyzer = new();

    // ============================================================
    // FILE TYPE DETECTION
    // ============================================================

    [Fact]
    public void DetectsPng_FromMagicBytes()
    {
        // PNG magic bytes
        var bytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00 };
        var result = _analyzer.Analyze(bytes, "image.png");

        Assert.Equal("PNG image", result.DetectedType);
    }

    [Fact]
    public void DetectsJpeg_FromMagicBytes()
    {
        var bytes = new byte[] { 0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x10 };
        var result = _analyzer.Analyze(bytes, "photo.jpg");

        Assert.Equal("JPEG image", result.DetectedType);
    }

    [Fact]
    public void DetectsPdf_FromMagicBytes()
    {
        var bytes = Encoding.ASCII.GetBytes("%PDF-1.4\n");
        var result = _analyzer.Analyze(bytes, "document.pdf");

        Assert.Equal("PDF document", result.DetectedType);
    }

    [Fact]
    public void DetectsExecutable_FromMagicBytes()
    {
        // Windows PE: MZ header
        var bytes = new byte[] { 0x4D, 0x5A, 0x90, 0x00 };
        var result = _analyzer.Analyze(bytes, "program.exe");

        Assert.Equal("Windows executable (PE)", result.DetectedType);
    }

    [Fact]
    public void DetectsUnknownType_ForRandomBytes()
    {
        var bytes = new byte[] { 0x00, 0x01, 0x02, 0x03, 0x04 };
        var result = _analyzer.Analyze(bytes, "weird.bin");

        Assert.Equal("Unknown type", result.DetectedType);
    }

    // ============================================================
    // EXTENSION MISMATCH DETECTION
    // ============================================================

    [Fact]
    public void DetectsExtensionMismatch_PngWithJpgExtension()
    {
        var pngBytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
        var result = _analyzer.Analyze(pngBytes, "fake.jpg");

        Assert.Equal(RiskLevel.Suspicious, result.Risk);
        Assert.Contains(result.Warnings, w => w.Contains("не съвпада"));
    }

    [Fact]
    public void NoMismatch_WhenExtensionMatches()
    {
        var pngBytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
        var result = _analyzer.Analyze(pngBytes, "real.png");

        Assert.DoesNotContain(result.Warnings, w => w.Contains("не съвпада"));
    }

    // ============================================================
    // DOUBLE EXTENSION DETECTION
    // ============================================================

    [Fact]
    public void DetectsDoubleExtension_PhotoJpgExe()
    {
        // Executable bytes (MZ header)
        var bytes = new byte[] { 0x4D, 0x5A, 0x90, 0x00 };
        var result = _analyzer.Analyze(bytes, "photo.jpg.exe");

        Assert.Equal(RiskLevel.Dangerous, result.Risk);
        Assert.Contains(result.Warnings, w => w.Contains("Двойно разширение"));
    }

    [Fact]
    public void DetectsDoubleExtension_DocumentPdfBat()
    {
        var bytes = new byte[] { 0x4D, 0x5A };
        var result = _analyzer.Analyze(bytes, "invoice.pdf.bat");

        Assert.Equal(RiskLevel.Dangerous, result.Risk);
    }

    [Fact]
    public void NoDoubleExtension_ForLegitimateFiles()
    {
        var bytes = new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A };
        var result = _analyzer.Analyze(bytes, "my_photo_2024.png");

        Assert.DoesNotContain(result.Warnings, w => w.Contains("Двойно разширение"));
    }

    // ============================================================
    // DANGEROUS EXTENSIONS
    // ============================================================

    [Theory]
    [InlineData("script.bat")]
    [InlineData("malware.scr")]
    [InlineData("payload.vbs")]
    [InlineData("hack.ps1")]
    [InlineData("trojan.com")]
    public void FlagsDangerousExtensions(string fileName)
    {
        var bytes = new byte[] { 0x00, 0x01, 0x02 };
        var result = _analyzer.Analyze(bytes, fileName);

        Assert.True(result.Risk >= RiskLevel.Suspicious,
            $"Expected at least Suspicious for {fileName} but got {result.Risk}");
    }

    // ============================================================
    // SIZE LIMITS
    // ============================================================

    [Fact]
    public void RejectsFile_AboveMaxSize()
    {
        var bytes = new byte[FileSafetyAnalyzer.MaxFileSizeBytes + 1];
        var result = _analyzer.Analyze(bytes, "huge.bin");

        Assert.Equal(RiskLevel.Dangerous, result.Risk);
        Assert.Contains(result.Warnings, w => w.Contains("надвишава"));
    }

    [Fact]
    public void FlagsEmptyFile_AsSuspicious()
    {
        var bytes = Array.Empty<byte>();
        var result = _analyzer.Analyze(bytes, "empty.txt");

        Assert.Equal(RiskLevel.Suspicious, result.Risk);
        Assert.Contains(result.Warnings, w => w.Contains("празен"));
    }

    // ============================================================
    // HASH COMPUTATION
    // ============================================================

    [Fact]
    public void ComputesConsistentSha256()
    {
        var bytes = Encoding.UTF8.GetBytes("Hello, World!");
        var result1 = _analyzer.Analyze(bytes, "test.txt");
        var result2 = _analyzer.Analyze(bytes, "test.txt");

        Assert.Equal(result1.Sha256Hash, result2.Sha256Hash);
        Assert.Equal(64, result1.Sha256Hash.Length); // SHA-256 в hex = 64 символа
    }

    [Fact]
    public void DifferentBytes_ProduceDifferentHashes()
    {
        var bytes1 = Encoding.UTF8.GetBytes("Hello");
        var bytes2 = Encoding.UTF8.GetBytes("World");

        var hash1 = _analyzer.Analyze(bytes1, "a.txt").Sha256Hash;
        var hash2 = _analyzer.Analyze(bytes2, "b.txt").Sha256Hash;

        Assert.NotEqual(hash1, hash2);
    }

    // ============================================================
    // RESULT FORMATTING
    // ============================================================

    [Fact]
    public void FormatsSize_InBytes_ForSmallFiles()
    {
        var bytes = new byte[500];
        var result = _analyzer.Analyze(bytes, "small.bin");

        Assert.Equal("500 B", result.SizeFormatted);
    }

    [Fact]
    public void FormatsSize_InKB_ForMediumFiles()
    {
        var bytes = new byte[2048];
        var result = _analyzer.Analyze(bytes, "med.bin");

        Assert.Contains("KB", result.SizeFormatted);
    }
}