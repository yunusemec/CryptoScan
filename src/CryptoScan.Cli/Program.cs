using System.Text;
using CryptoScan.Cli;

// Bulgu metinleri Türkçe: konsolun kod sayfası ne olursa olsun doğru görünsün.
try
{
    Console.OutputEncoding = Encoding.UTF8;
}
catch (IOException)
{
    // Çıktı yönlendirilmişse kodlama ayarlanamayabilir; sorun değil.
}

return CommandLine.Run(args, Console.Out, Console.Error);
