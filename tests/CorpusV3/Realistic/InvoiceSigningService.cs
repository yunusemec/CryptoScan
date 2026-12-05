using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

namespace CorpusV3.Realistic.Invoicing
{
    public sealed record InvoiceLine(string Sku, string Description, int Quantity, decimal UnitPrice)
    {
        public decimal Total => Quantity * UnitPrice;
    }

    public sealed record Invoice(string Number, string SellerTaxId, string BuyerTaxId, DateOnly IssueDate, IReadOnlyList<InvoiceLine> Lines)
    {
        public decimal Net => Lines.Sum(l => l.Total);
    }

    public sealed record SignedInvoice(Invoice Invoice, string CanonicalForm, string SignatureBase64, string Algorithm);

    public enum TaxAuthorityProfile
    {
        Current,
        Legacy2016,
    }

    public interface IInvoiceSigner
    {
        string AlgorithmLabel { get; }
        byte[] Sign(byte[] canonical);
    }

    internal static class InvoiceCanonicalizer
    {
        public static string Canonicalize(Invoice invoice)
        {
            var sb = new StringBuilder();
            sb.Append(invoice.Number).Append('|')
              .Append(invoice.SellerTaxId).Append('|')
              .Append(invoice.BuyerTaxId).Append('|')
              .Append(invoice.IssueDate.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)).Append('|');

            foreach (var line in invoice.Lines.OrderBy(l => l.Sku, StringComparer.Ordinal))
                sb.Append(line.Sku).Append(':').Append(line.Quantity).Append(':')
                  .Append(line.UnitPrice.ToString("0.00", CultureInfo.InvariantCulture)).Append(';');

            return sb.Append(invoice.Net.ToString("0.00", CultureInfo.InvariantCulture)).ToString();
        }
    }

    internal sealed class EcInvoiceSigner : IInvoiceSigner, IDisposable
    {
        private readonly ECDsa _key;
        private readonly HashAlgorithmName _hash;

        public EcInvoiceSigner(byte[] pkcs8PrivateKey, TaxAuthorityProfile profile)
        {
            // EXPECT: CRY005
            _key = ECDsa.Create();
            _key.ImportPkcs8PrivateKey(pkcs8PrivateKey, out _);
            _hash = profile switch
            {
                // the 2016 e-invoice schema fixes the digest in the XSD
                // EXPECT: CRY001
                TaxAuthorityProfile.Legacy2016 => HashAlgorithmName.SHA1,
                _ => HashAlgorithmName.SHA256,
            };
        }

        public string AlgorithmLabel => $"ECDSA-{_hash.Name}";

        public byte[] Sign(byte[] canonical) =>
            _key.SignData(canonical, _hash, DSASignatureFormat.Rfc3279DerSequence);

        public void Dispose() => _key.Dispose();
    }

    public sealed class InvoiceSigningService
    {
        private readonly Func<TaxAuthorityProfile, IInvoiceSigner> _signerFactory;

        public InvoiceSigningService(Func<TaxAuthorityProfile, IInvoiceSigner> signerFactory) =>
            _signerFactory = signerFactory;

        public static InvoiceSigningService FromKey(byte[] pkcs8) =>
            new(profile => new EcInvoiceSigner(pkcs8, profile));

        public SignedInvoice Sign(Invoice invoice, TaxAuthorityProfile profile = TaxAuthorityProfile.Current)
        {
            if (invoice.Lines.Count == 0)
                throw new ArgumentException("Invoice has no lines.", nameof(invoice));

            string canonical = InvoiceCanonicalizer.Canonicalize(invoice);
            IInvoiceSigner signer = _signerFactory(profile);
            try
            {
                byte[] signature = signer.Sign(Encoding.UTF8.GetBytes(canonical));
                return new SignedInvoice(invoice, canonical, Convert.ToBase64String(signature), signer.AlgorithmLabel);
            }
            finally
            {
                (signer as IDisposable)?.Dispose();
            }
        }

        public IEnumerable<SignedInvoice> SignBatch(IEnumerable<Invoice> invoices, TaxAuthorityProfile profile)
        {
            foreach (var invoice in invoices)
                yield return Sign(invoice, profile);
        }
    }
}
