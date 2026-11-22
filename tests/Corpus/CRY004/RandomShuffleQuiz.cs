// EXPECT: NONE
using System;
using System.Collections.Generic;

namespace Corpus.Cry004.RandomShuffleQuiz
{
    /// <summary>Shuffles quiz questions for display. No secrets involved.</summary>
    public sealed class QuizShuffler
    {
        private readonly Random _random;

        public QuizShuffler(int seed) => _random = new Random(seed);

        public IList<string> GenerateRandomOrder(IList<string> questions)
        {
            var list = new List<string>(questions);
            for (int i = list.Count - 1; i > 0; i--)
            {
                int j = _random.Next(i + 1);
                (list[i], list[j]) = (list[j], list[i]);
            }
            return list;
        }

        public string PickTokenColour()
        {
            string[] colours = { "red", "green", "blue" };
            return colours[_random.Next(colours.Length)];
        }
    }
}
