// EXPECT: NONE
using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace CorpusV3.Cry004.DungeonInstanceNs
{
    public readonly record struct Room(int X, int Y, int Width, int Height);

    public sealed class DungeonInstance
    {
        public string InstanceToken { get; }
        public int Seed { get; }
        public IReadOnlyList<Room> Rooms { get; }

        private DungeonInstance(string token, int seed, IReadOnlyList<Room> rooms)
        {
            InstanceToken = token;
            Seed = seed;
            Rooms = rooms;
        }

        public static DungeonInstance Create(int seed)
        {
            // Join token for the instance comes from the CSPRNG ...
            string token = RandomNumberGenerator.GetHexString(32, lowercase: true);
            // ... while the layout must be reproducible from a shareable seed.
            return new DungeonInstance(token, seed, Layout(new Random(seed)));
        }

        private static List<Room> Layout(Random rng)
        {
            var rooms = new List<Room>();
            int count = rng.Next(6, 12);
            for (int i = 0; i < count; i++)
                rooms.Add(new Room(rng.Next(0, 90), rng.Next(0, 90), rng.Next(4, 10), rng.Next(4, 10)));
            return rooms;
        }
    }
}
