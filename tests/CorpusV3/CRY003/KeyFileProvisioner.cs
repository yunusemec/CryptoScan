// EXPECT: NONE
using System;
using System.IO;
using System.Security.Cryptography;

namespace CorpusV3.Cry003.KeyFileProvisionerNs
{
    public sealed class KeyFileProvisioner
    {
        public const string DefaultKeyPath = "keys/master.key";
        private const int KeyLength = 32;

        private readonly string _path;

        public KeyFileProvisioner(string? path = null) => _path = path ?? DefaultKeyPath;

        public byte[] LoadOrCreate()
        {
            if (File.Exists(_path))
            {
                byte[] existing = File.ReadAllBytes(_path);
                if (existing.Length == KeyLength)
                    return existing;
                throw new InvalidDataException($"Key file '{_path}' is corrupt.");
            }

            byte[] key = new byte[KeyLength];
            RandomNumberGenerator.Fill(key);

            Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_path))!);
            File.WriteAllBytes(_path, key);
            return key;
        }

        public static byte[] NewIv()
        {
            Span<byte> iv = stackalloc byte[16];
            RandomNumberGenerator.Fill(iv);
            return iv.ToArray();
        }
    }
}
