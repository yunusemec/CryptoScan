using System;
using System.Threading.Tasks;

namespace CorpusV3.Cry004.SmsLoginCodeNs
{
    public interface ISmsGateway
    {
        Task SendAsync(string phone, string text);
    }

    public sealed class SmsLoginCode
    {
        private readonly ISmsGateway _sms;

        public SmsLoginCode(ISmsGateway sms) => _sms = sms;

        public async Task<string> SendAsync(string phone)
        {
            var random = new Random();
            // EXPECT: CRY004
            string code = random.Next(100000, 1000000).ToString();
            await _sms.SendAsync(phone, $"Your login code is {code}");
            return code;
        }
    }
}
