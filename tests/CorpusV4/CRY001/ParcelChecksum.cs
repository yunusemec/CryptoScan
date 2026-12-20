using System;
using System.IO;
using System.Security.Cryptography;
using System.Text;

namespace FreightDesk.Manifests
{
    public sealed class ParcelChecksum
    {
        public string ComputeEntityTag(string manifestXml)
        {
            byte[] data = Encoding.UTF8.GetBytes(manifestXml);
            using var hasher = MD5.Create();
            byte[] digest = hasher.ComputeHash(data);
            return $"\"{Convert.ToHexString(digest).ToLowerInvariant()}\"";
        }

        public byte[] ComputeStreamChecksum(Stream input)
        {
            using var sha = SHA256.Create();
            return sha.ComputeHash(input);
        }
    }
}
