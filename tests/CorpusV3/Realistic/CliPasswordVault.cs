// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using VaultEntries = System.Collections.Generic.Dictionary<string, string>;

namespace CorpusV3.Realistic.PasswordVault
{
    public sealed record VaultHeader(int Version, int Iterations, string SaltB64, string NonceB64, string TagB64);

    public sealed class VaultFile
    {
        private const int KeySize = 32;
        private const int TagSize = 16;
        public const int CurrentIterations = 600_000;

        public VaultHeader Header { get; private set; }
        public byte[] Ciphertext { get; private set; }

        private VaultFile(VaultHeader header, byte[] ciphertext)
        {
            Header = header;
            Ciphertext = ciphertext;
        }

        public static VaultFile Seal(VaultEntries entries, string masterPassword)
        {
            byte[] salt = RandomNumberGenerator.GetBytes(16);
            byte[] nonce = RandomNumberGenerator.GetBytes(12);
            byte[] tag = new byte[TagSize];
            byte[] plain = JsonSerializer.SerializeToUtf8Bytes(entries);
            byte[] cipher = new byte[plain.Length];

            Span<byte> key = stackalloc byte[KeySize];
            Rfc2898DeriveBytes.Pbkdf2(masterPassword, salt, key, CurrentIterations, HashAlgorithmName.SHA512);
            using (var gcm = new AesGcm(key, TagSize))
                gcm.Encrypt(nonce, plain, cipher, tag);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(plain);

            var header = new VaultHeader(2, CurrentIterations,
                Convert.ToBase64String(salt), Convert.ToBase64String(nonce), Convert.ToBase64String(tag));
            return new VaultFile(header, cipher);
        }

        public VaultEntries Open(string masterPassword)
        {
            Span<byte> key = stackalloc byte[KeySize];
            Rfc2898DeriveBytes.Pbkdf2(masterPassword, Convert.FromBase64String(Header.SaltB64), key,
                Header.Iterations, HashAlgorithmName.SHA512);
            byte[] plain = new byte[Ciphertext.Length];
            using (var gcm = new AesGcm(key, TagSize))
                gcm.Decrypt(Convert.FromBase64String(Header.NonceB64), Ciphertext,
                    Convert.FromBase64String(Header.TagB64), plain);
            CryptographicOperations.ZeroMemory(key);
            return JsonSerializer.Deserialize<VaultEntries>(plain) ?? new VaultEntries();
        }

        public void Save(string path) =>
            File.WriteAllText(path, JsonSerializer.Serialize(new { Header, Data = Convert.ToBase64String(Ciphertext) }));

        public static VaultFile Load(string path)
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(path));
            var header = doc.RootElement.GetProperty("Header").Deserialize<VaultHeader>()!;
            return new VaultFile(header, Convert.FromBase64String(doc.RootElement.GetProperty("Data").GetString()!));
        }
    }

    public static class PasswordGenerator
    {
        private const string Charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*-_";

        public static string Generate(int length = 24) => RandomNumberGenerator.GetString(Charset, length);
    }

    public static class VaultCli
    {
        public static int Run(string[] args, Func<string> readPassword, TextWriter output)
        {
            if (args.Length < 2)
            {
                output.WriteLine("usage: vault <file> list|get <name>|add <name>|gen [len]");
                return 2;
            }

            string path = args[0];
            VaultEntries entries = File.Exists(path) ? VaultFile.Load(path).Open(readPassword()) : new VaultEntries();

            int code = args[1] switch
            {
                "list" => Print(entries.Keys.OrderBy(k => k)),
                "get" when args.Length > 2 && entries.TryGetValue(args[2], out var secret) => Print(new[] { secret }),
                "add" when args.Length > 2 => Add(args[2]),
                "gen" => Print(new[] { PasswordGenerator.Generate(args.Length > 2 ? int.Parse(args[2]) : 24) }),
                _ => 1,
            };
            return code;

            int Print(IEnumerable<string> lines)
            {
                foreach (var l in lines) output.WriteLine(l);
                return 0;
            }

            int Add(string name)
            {
                entries[name] = PasswordGenerator.Generate();
                VaultFile.Seal(entries, readPassword()).Save(path);
                output.WriteLine($"stored '{name}'");
                return 0;
            }
        }
    }
}
