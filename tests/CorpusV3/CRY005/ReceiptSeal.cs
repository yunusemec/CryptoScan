using System.Security.Cryptography;

namespace CorpusV3.Cry005.ReceiptSealNs
{
    public abstract class ReceiptSeal
    {
        protected abstract AsymmetricAlgorithm NewKey();

        public virtual string Describe()
        {
            using AsymmetricAlgorithm key = NewKey();
            return $"{GetType().Name}: {key.SignatureAlgorithm ?? "n/a"} ({key.KeySize} bits)";
        }
    }

    public sealed class HmacReceiptSeal : ReceiptSeal
    {
        protected override AsymmetricAlgorithm NewKey() =>
            throw new System.NotSupportedException("Symmetric seal has no asymmetric key.");

        public override string Describe() => "HMAC-SHA256 receipt seal";
    }

    public sealed class WindowsStoreReceiptSeal : ReceiptSeal
    {
        // EXPECT: CRY005
        protected override AsymmetricAlgorithm NewKey() => new RSACryptoServiceProvider(2048);
    }
}
