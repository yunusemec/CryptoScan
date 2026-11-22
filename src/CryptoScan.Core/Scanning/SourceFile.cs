namespace CryptoScan.Core.Scanning;

/// <summary>Taranacak tek bir kaynak dosya.</summary>
/// <param name="DisplayPath">Bulgularda görünecek yol (tarama köküne göre, "/" ayırıcı ile).</param>
/// <param name="Text">Dosyanın içeriği.</param>
public sealed record SourceFile(string DisplayPath, string Text);
