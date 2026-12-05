using System;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Cry005.PayoutInstructionSignerNs
{
    public static class PayoutInstructionSigner
    {
        public static (string Signature, string PublicKeyPem) Sign(string instructionJson)
        {
            // EXPECT: CRY005
            using var rsa = RSA.Create(3072);
            byte[] signature = rsa.SignData(
                Encoding.UTF8.GetBytes(instructionJson),
                HashAlgorithmName.SHA256,
                RSASignaturePadding.Pss);
            return (Convert.ToBase64String(signature), rsa.ExportSubjectPublicKeyInfoPem());
        }
    }
}
