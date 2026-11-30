using System;
using System.Diagnostics;

namespace AntiBla.FixtureQualification
{
    // Compiled separately with Observer.cs only. No fixture launch or Job code.
    internal static class ObserverSelfCheck
    {
        private static void Expect<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new InvalidOperationException("Missing expected " + typeof(T).Name);
        }

        private static int Main()
        {
            using (var self = Process.GetCurrentProcess())
            {
                ulong birth = checked((ulong)self.StartTime.ToFileTimeUtc());
                using (var witness = ObservedProcess.Capture(self.Id, birth))
                {
                    if (witness.Exited() || witness.WaitForExit(5)) throw new InvalidOperationException("Self reported as exited");
                    Expect<InvalidOperationException>(delegate { witness.ExitCode(); });
                    Expect<ArgumentOutOfRangeException>(delegate { witness.WaitForExit(-1); });
                    Expect<ArgumentOutOfRangeException>(delegate { witness.WaitForExit(120001); });
                    Expect<ProcessCreationMismatchException>(delegate { ObservedProcess.Capture(self.Id, birth + 1).Dispose(); });
                    Expect<ArgumentOutOfRangeException>(delegate { ObservedProcess.Capture(0, birth).Dispose(); });
                    Expect<ArgumentOutOfRangeException>(delegate { ObservedProcess.Capture(self.Id, 0).Dispose(); });
                    witness.Dispose();
                    Expect<ObjectDisposedException>(delegate { witness.Exited(); });
                    Expect<ObjectDisposedException>(delegate { witness.ExitCode(); });
                }
            }
            Console.WriteLine("Read-only self-observation and identity, timeout and disposal controls passed.");
            return 0;
        }
    }
}
