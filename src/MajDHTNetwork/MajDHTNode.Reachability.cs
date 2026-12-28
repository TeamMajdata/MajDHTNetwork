using System.Collections.Generic;
using System.Threading.Tasks;

#nullable enable

namespace MajDHTNetwork
{
    public sealed partial class MajDHTNode
    {
        /// <summary>Gets every pending reachability and contact task for shutdown draining.</summary>
        /// <returns>The pending tasks.</returns>
        /// <remarks>The caller must hold the state lock.</remarks>
        private List<Task> ReachabilityWorkLocked()
        {
            var work = _dialBackService.WorkLocked();
            work.Add(_reachability.WorkLocked);
            work.Add(_reannouncer.ContactAnnouncementLocked);
            work.AddRange(_peers.VerificationWorkLocked());
            return work;
        }
    }
}
