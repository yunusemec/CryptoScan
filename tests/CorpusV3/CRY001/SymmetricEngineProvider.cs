using System;
using System.Security.Cryptography;

namespace CorpusV3.Cry001.SymmetricEngineProviderNs
{
    public interface ISymmetricEngineProvider
    {
        SymmetricAlgorithm Rent();
    }

    public enum CompatibilityLevel
    {
        Modern,
        Mainframe,
        EmbeddedV1,
    }

    internal sealed class SymmetricEngineProvider : ISymmetricEngineProvider
    {
        private readonly Lazy<Func<SymmetricAlgorithm>> _factory;

        public SymmetricEngineProvider(CompatibilityLevel level)
        {
            _factory = new Lazy<Func<SymmetricAlgorithm>>(() => Resolve(level));
        }

        public SymmetricAlgorithm Rent()
        {
            SymmetricAlgorithm engine = _factory.Value();
            engine.GenerateKey();
            engine.GenerateIV();
            return engine;
        }

        private static Func<SymmetricAlgorithm> Resolve(CompatibilityLevel level) => level switch
        {
            // EXPECT: CRY001
            CompatibilityLevel.Mainframe => () => TripleDES.Create(),
            // EXPECT: CRY001
            CompatibilityLevel.EmbeddedV1 => () => RC2.Create(),
            _ => () => Aes.Create(),
        };
    }

    public static class EngineProviderFactory
    {
        public static ISymmetricEngineProvider ForPeer(string peerProfile) =>
            new SymmetricEngineProvider(Enum.TryParse(peerProfile, out CompatibilityLevel lvl) ? lvl : CompatibilityLevel.Modern);
    }
}
