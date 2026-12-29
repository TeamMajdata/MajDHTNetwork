using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Configures a node before it starts; the node takes a validated snapshot.</summary>
    public sealed class DHTNodeOptions
    {
        /// <summary>The maximum number of configured bootstrap endpoints.</summary>
        private const int MaxBootstrapEndpoints = 16;

        /// <summary>
        /// Gets the longest <see cref="RepublishInterval"/>. It is also the age of the last announcement of content beyond which
        /// its reannouncement stops yielding to publications, so it is renewed before other nodes forget it after an hour.
        /// </summary>
        internal static TimeSpan MaxRepublishInterval { get; } = TimeSpan.FromMinutes(45);

        /// <summary>
        /// Gets or sets the initial <see cref="IdentityWorkBits"/> of new option instances. Only test hosts change it, to avoid
        /// searching qualifying identities for every short-lived test node.
        /// </summary>
        internal static int DefaultIdentityWorkBits { get; set; } = 12;

        /// <summary>
        /// Gets or sets one or two local interfaces, at most one per address family; wildcard interfaces are allowed.
        /// Listing an IPv4 and an IPv6 address enables dual-stack listeners on the same configured ports.
        /// </summary>
        public IList<IPAddress> ListenAddresses { get; set; } = new List<IPAddress> { IPAddress.Loopback };
        /// <summary>Gets or sets up to sixteen endpoints of existing nodes contacted to join the network.</summary>
        public IList<IPEndPoint> BootstrapEndpoints { get; set; } = new List<IPEndPoint>();
        /// <summary>Gets or sets the TCP port, zero for an assigned port, or null to disable the TCP listener.</summary>
        public int? TcpPort { get; set; } = 0;
        /// <summary>Gets or sets the UDP port, zero for an assigned port, or null to disable the UDP listener.</summary>
        public int? UdpPort { get; set; } = 0;
        /// <summary>Gets or sets the transport to try first before trying the other advertised transport.</summary>
        public DHTTransport PreferredTransport { get; set; } = DHTTransport.Tcp;
        /// <summary>Gets or sets the maximum entries in each of the 256 XOR distance buckets.</summary>
        public int BucketSize { get; set; } = 8;
        /// <summary>Gets or sets the number of concurrent queries during an iterative lookup.</summary>
        public int LookupParallelism { get; set; } = 3;
        /// <summary>Gets or sets the maximum distinct peers queried during one lookup.</summary>
        public int MaxLookupQueries { get; set; } = 64;
        /// <summary>Gets or sets the maximum simultaneous incoming requests.</summary>
        public int MaxConcurrentRequests { get; set; } = 32;
        /// <summary>Gets or sets the maximum infohashes for which this node lists the peers that announced them to it.</summary>
        public int MaxSwarms { get; set; } = 1024;
        /// <summary>Gets or sets the maximum file length accepted by this node, up to 1 GiB.</summary>
        public long MaxFileSize { get; set; } = DHTManifest.MaxLength;
        /// <summary>Gets or sets the block size for new publications, between 1 KiB and 32 KiB.</summary>
        public int BlockSize { get; set; } = 16384;
        /// <summary>
        /// Gets or sets the total number of Merkle leaves this node keeps for locally served content, from 1 to 16,777,216;
        /// it bounds tree metadata (about 64 bytes per leaf) and, with the block size, the total content a node can serve.
        /// </summary>
        public int MaxLocalLeaves { get; set; } = 131072;
        /// <summary>
        /// Gets or sets the identity work difficulty in leading zero bits of Argon2id over the node digest, from 0 to 20. This
        /// node's identity must reach it, and contacts below it are rejected; every node of one network must use the same value.
        /// Each extra bit doubles the one-time cost of creating an identity.
        /// </summary>
        public int IdentityWorkBits { get; set; } = DefaultIdentityWorkBits;
        /// <summary>Gets or sets the number of disjoint paths each iterative lookup follows, from 1 to 8.</summary>
        public int DisjointLookupPaths { get; set; } = 3;
        /// <summary>Gets or sets the maximum block requests one download keeps in flight across all providers, from 1 to 64.</summary>
        public int MaxConcurrentBlockRequests { get; set; } = 8;
        /// <summary>Gets or sets the maximum block requests one download keeps in flight to a single provider, from 1 to 16.</summary>
        public int MaxBlockRequestsPerPeer { get; set; } = 2;
        /// <summary>
        /// Gets or sets how long a download may go without a new block before it fails, from 100 milliseconds to one hour.
        /// Meanwhile it keeps looking for peers that have the missing blocks.
        /// </summary>
        public TimeSpan DownloadStallTimeout { get; set; } = TimeSpan.FromSeconds(60);
        /// <summary>
        /// Gets or sets how often a download asks a peer that does not have every block yet which ones it has, from 50
        /// milliseconds to five minutes. A download without any peer looks for peers again after this interval.
        /// </summary>
        public TimeSpan HaveRefreshInterval { get; set; } = TimeSpan.FromSeconds(2);
        /// <summary>
        /// Gets or sets how often a download looks for further peers of its swarm, in the DHT and by asking the peers it has, from
        /// 50 milliseconds to one hour.
        /// </summary>
        public TimeSpan PeerRefreshInterval { get; set; } = TimeSpan.FromSeconds(30);
        /// <summary>Gets or sets the timeout for each transport attempt.</summary>
        public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(5);
        /// <summary>Gets or sets the total UDP transmissions per request, including the first transmission.</summary>
        public int UdpAttempts { get; set; } = 3;
        /// <summary>
        /// Gets or sets the interval for contact renewal, peer refresh, expiry cleanup and starting a reannouncement of the
        /// served content whose <see cref="RepublishInterval"/> has passed.
        /// </summary>
        public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromMinutes(5);
        /// <summary>
        /// Gets or sets how long after the last lookup in a routing distance bucket maintenance looks up a random target in it,
        /// from one second to 24 hours, so that an idle node keeps knowing nodes at every distance. One maintenance pass
        /// refreshes at most eight buckets.
        /// </summary>
        public TimeSpan BucketRefreshInterval { get; set; } = TimeSpan.FromMinutes(15);
        /// <summary>
        /// Gets or sets how long after content was last announced maintenance announces it again, from one second to 45 minutes.
        /// Other nodes forget an announcement after an hour, and a reannouncement also reaches nodes that joined near the
        /// infohash since. Content is reannounced on the first maintenance pass after its interval, while no publication is
        /// being announced, or once its last announcement is 45 minutes old.
        /// </summary>
        public TimeSpan RepublishInterval { get; set; } = TimeSpan.FromMinutes(30);
        /// <summary>
        /// Gets or sets whether this node registers with Traversal nodes and attempts assisted direct connections. It
        /// introduces other nodes to each other either way.
        /// </summary>
        public bool EnableNatTraversal { get; set; } = true;
        /// <summary>Gets or sets the total budget for an assisted direct connection, from 50 milliseconds to two minutes.</summary>
        public TimeSpan NatTraversalTimeout { get; set; } = TimeSpan.FromSeconds(5);
        /// <summary>Gets or sets the interval for refreshing mappings and receiving introductions, from 50 milliseconds to one minute.</summary>
        public TimeSpan NatPollInterval { get; set; } = TimeSpan.FromSeconds(1);
        /// <summary>
        /// Gets or sets the lease of a traversal registration hosted by this node, at least three poll intervals and at most
        /// five minutes.
        /// </summary>
        public TimeSpan NatRegistrationLifetime { get; set; } = TimeSpan.FromSeconds(30);
        /// <summary>
        /// Gets or sets the longest idle gap a punched TCP or UDP route may have before this node sends an authenticated Ping
        /// over it, so that the NAT mappings, firewall state and TCP session along the route stay open while the route lives;
        /// from 50 milliseconds to 25 seconds, which stays below both common UDP mapping timeouts and the 30-second minimum
        /// idle lifetime of a TCP session.
        /// </summary>
        public TimeSpan NatKeepAliveInterval { get; set; } = TimeSpan.FromSeconds(15);
        /// <summary>
        /// Gets or sets the maximum traversal registrations hosted by this node, and the maximum retained direct routes.
        /// </summary>
        public int MaxNatRegistrations { get; set; } = 256;
        /// <summary>Gets or sets the maximum Traversal nodes this node stays registered with, from one to sixteen.</summary>
        public int MaxTraversalNodes { get; set; } = 4;
        /// <summary>Gets or sets the standard logger used by node services; defaults to a disabled logger.</summary>
        public ILogger Logger { get; set; } = NullLogger.Instance;

        /// <summary>Gets the validated listen address for an address family, or null when none is configured.</summary>
        /// <param name="family">The address family.</param>
        /// <returns>The configured listen address.</returns>
        public IPAddress? ListenAddress(AddressFamily family)
        {
            foreach (var address in ListenAddresses)
            {
                if (address.AddressFamily == family)
                {
                    return address;
                }
            }
            return null;
        }

        /// <summary>Validates options and returns a separate instance for node ownership.</summary>
        /// <returns>A validated snapshot.</returns>
        /// <exception cref="ArgumentException">An address, endpoint, port, limit or timeout is invalid.</exception>
        public DHTNodeOptions Snapshot()
        {
            var hasInvalidLimits = HasInvalidLookupLimits() || HasInvalidStorageLimits() || HasInvalidRequestLimits();
            var hasInvalidTimes = HasInvalidMaintenanceTimes() || HasInvalidDownloadTimes();
            var hasInvalidTraversal = HasInvalidTraversalTimes() || HasInvalidTraversalLimits();
            if (HasInvalidEndpoints() || hasInvalidLimits || hasInvalidTimes || hasInvalidTraversal)
            {
                throw new ArgumentException("Invalid DHT node port, limit or timeout.");
            }
            var copy = (DHTNodeOptions)MemberwiseClone();
            copy.Logger = Logger ?? NullLogger.Instance;
            copy.ListenAddresses = CopyListenAddresses(ListenAddresses);
            copy.BootstrapEndpoints = CopyBootstrapEndpoints(BootstrapEndpoints);
            return copy;
        }

        /// <summary>Checks the ports and the preferred transport.</summary>
        /// <returns>Whether no port is configured, a port is out of range, or the transport is unknown.</returns>
        private bool HasInvalidEndpoints()
        {
            var hasNoPort = TcpPort == null && UdpPort == null;
            var hasInvalidPort = TcpPort < 0 || TcpPort > 65535 || UdpPort < 0 || UdpPort > 65535;
            var hasInvalidTransport = PreferredTransport != DHTTransport.Tcp && PreferredTransport != DHTTransport.Udp;
            return hasNoPort || hasInvalidPort || hasInvalidTransport;
        }

        /// <summary>Checks the routing, lookup and identity work limits.</summary>
        /// <returns>Whether any of these limits is out of range.</returns>
        private bool HasInvalidLookupLimits()
        {
            var hasInvalidBuckets = IsOutside(BucketSize, 1, 16);
            var hasInvalidQueries = IsOutside(LookupParallelism, 1, 16) || IsOutside(MaxLookupQueries, BucketSize, 1024);
            var hasInvalidPaths = IsOutside(DisjointLookupPaths, 1, 8);
            var hasInvalidWork = IsOutside(IdentityWorkBits, 0, 20);
            return hasInvalidBuckets || hasInvalidQueries || hasInvalidPaths || hasInvalidWork;
        }

        /// <summary>Checks the swarm, file, block and Merkle leaf limits.</summary>
        /// <returns>Whether any of these limits is out of range.</returns>
        private bool HasInvalidStorageLimits()
        {
            var hasInvalidSwarms = IsOutside(MaxSwarms, 1, 65536);
            var hasInvalidGeometry = IsOutside(MaxFileSize, 0, DHTManifest.MaxLength)
                || IsOutside(BlockSize, DHTManifest.MinBlockSize, DHTManifest.MaxBlockSize);
            var hasInvalidLeaves = IsOutside(MaxLocalLeaves, 1, 16777216);
            return hasInvalidSwarms || hasInvalidGeometry || hasInvalidLeaves;
        }

        /// <summary>Checks the request concurrency, retry and timeout limits.</summary>
        /// <returns>Whether any of these limits is out of range.</returns>
        private bool HasInvalidRequestLimits()
        {
            var hasInvalidRequests = IsOutside(MaxConcurrentRequests, 1, 1024) || IsOutside(UdpAttempts, 1, 5);
            var hasInvalidBlockRequests = IsOutside(MaxConcurrentBlockRequests, 1, 64) || IsOutside(MaxBlockRequestsPerPeer, 1, 16);
            var hasInvalidTimeout = IsOutside(RequestTimeout, TimeSpan.FromMilliseconds(50), TimeSpan.FromMinutes(2));
            return hasInvalidRequests || hasInvalidBlockRequests || hasInvalidTimeout;
        }

        /// <summary>Checks the stall timeout and the refresh intervals of downloads.</summary>
        /// <returns>Whether any of these times is out of range.</returns>
        private bool HasInvalidDownloadTimes()
        {
            var hasInvalidStall = IsOutside(DownloadStallTimeout, TimeSpan.FromMilliseconds(100), TimeSpan.FromHours(1));
            var hasInvalidHave = IsOutside(HaveRefreshInterval, TimeSpan.FromMilliseconds(50), TimeSpan.FromMinutes(5));
            var hasInvalidPeers = IsOutside(PeerRefreshInterval, TimeSpan.FromMilliseconds(50), TimeSpan.FromHours(1));
            return hasInvalidStall || hasInvalidHave || hasInvalidPeers;
        }

        /// <summary>Checks the maintenance, bucket refresh and republish intervals.</summary>
        /// <returns>Whether any of these times is out of range.</returns>
        private bool HasInvalidMaintenanceTimes()
        {
            var hasInvalidMaintenance = IsOutside(MaintenanceInterval, TimeSpan.FromSeconds(1), TimeSpan.FromHours(1));
            var hasInvalidRepublish = IsOutside(RepublishInterval, TimeSpan.FromSeconds(1), MaxRepublishInterval);
            var hasInvalidRefresh = IsOutside(BucketRefreshInterval, TimeSpan.FromSeconds(1), TimeSpan.FromHours(24));
            return hasInvalidMaintenance || hasInvalidRefresh || hasInvalidRepublish;
        }

        /// <summary>Checks the NAT traversal, registration and keepalive times.</summary>
        /// <returns>Whether any of these times is out of range or a registration lasts less than three poll intervals.</returns>
        private bool HasInvalidTraversalTimes()
        {
            var hasInvalidTimeout = IsOutside(NatTraversalTimeout, TimeSpan.FromMilliseconds(50), TimeSpan.FromMinutes(2));
            var hasInvalidPoll = IsOutside(NatPollInterval, TimeSpan.FromMilliseconds(50), TimeSpan.FromMinutes(1));
            var hasInvalidRegistration = IsOutside(NatRegistrationLifetime, TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(5))
                || NatRegistrationLifetime.Ticks / 3 < NatPollInterval.Ticks;
            var hasInvalidUpkeep = IsOutside(NatKeepAliveInterval, TimeSpan.FromMilliseconds(50), TimeSpan.FromSeconds(25));
            return hasInvalidTimeout || hasInvalidPoll || hasInvalidRegistration || hasInvalidUpkeep;
        }

        /// <summary>Checks the hosted registration and Traversal node limits.</summary>
        /// <returns>Whether any of these limits is out of range.</returns>
        private bool HasInvalidTraversalLimits()
        {
            var hasInvalidRegistrations = IsOutside(MaxNatRegistrations, 1, 65536);
            var hasInvalidAssistants = IsOutside(MaxTraversalNodes, 1, 16);
            return hasInvalidRegistrations || hasInvalidAssistants;
        }

        /// <summary>Checks whether a number lies outside an inclusive range.</summary>
        /// <param name="value">The number to check.</param>
        /// <param name="minimum">The smallest accepted number.</param>
        /// <param name="maximum">The largest accepted number.</param>
        /// <returns>Whether the number is below the minimum or above the maximum.</returns>
        private static bool IsOutside(long value, long minimum, long maximum)
        {
            return value < minimum || value > maximum;
        }

        /// <summary>Checks whether a duration lies outside an inclusive range.</summary>
        /// <param name="value">The duration to check.</param>
        /// <param name="minimum">The shortest accepted duration.</param>
        /// <param name="maximum">The longest accepted duration.</param>
        /// <returns>Whether the duration is below the minimum or above the maximum.</returns>
        private static bool IsOutside(TimeSpan value, TimeSpan minimum, TimeSpan maximum)
        {
            return value < minimum || value > maximum;
        }

        /// <summary>Checks whether a node can listen on an address.</summary>
        /// <param name="address">The configured address.</param>
        /// <returns>Whether the address is an IPv4 or IPv6 unicast or wildcard address.</returns>
        private static bool IsListenable(IPAddress address)
        {
            var isAcceptedScope = NetworkScope.IsWildcard(address) || NetworkScope.IsUnicast(address);
            var isInternetFamily = address.AddressFamily == AddressFamily.InterNetwork || address.AddressFamily == AddressFamily.InterNetworkV6;
            return isAcceptedScope && isInternetFamily;
        }

        /// <summary>Validates and copies the listener addresses.</summary>
        /// <param name="addresses">The configured listener addresses.</param>
        /// <returns>An owned copy.</returns>
        /// <exception cref="ArgumentException">The list is empty, too long, repeats a family or contains a non-unicast address.</exception>
        private static List<IPAddress> CopyListenAddresses(IList<IPAddress>? addresses)
        {
            if (addresses == null || addresses.Count < 1 || addresses.Count > 2)
            {
                throw new ArgumentException("Provide one listen address, or one IPv4 and one IPv6 address for dual-stack listening.");
            }
            var result = new List<IPAddress>(addresses.Count);
            foreach (var address in addresses)
            {
                if (address == null || !IsListenable(address))
                {
                    throw new ArgumentException("Listen addresses must be IPv4 or IPv6 unicast or wildcard addresses.");
                }
                foreach (var existing in result)
                {
                    if (existing.AddressFamily == address.AddressFamily)
                    {
                        throw new ArgumentException("Configure at most one listen address per address family.");
                    }
                }
                result.Add(NetworkScope.CopyAddress(address));
            }
            return result;
        }

        /// <summary>Validates and copies the bootstrap endpoints.</summary>
        /// <param name="endpoints">The configured endpoints.</param>
        /// <returns>An owned copy.</returns>
        /// <exception cref="ArgumentException">An endpoint is invalid or there are too many endpoints.</exception>
        private static List<IPEndPoint> CopyBootstrapEndpoints(IList<IPEndPoint>? endpoints)
        {
            var result = new List<IPEndPoint>();
            if (endpoints == null)
            {
                return result;
            }
            if (endpoints.Count > MaxBootstrapEndpoints)
            {
                throw new ArgumentException("Configure at most sixteen bootstrap endpoints.");
            }
            foreach (var endpoint in endpoints)
            {
                if (endpoint == null || endpoint.Port < 1 || endpoint.Port > 65535 || !NetworkScope.IsUnicast(endpoint.Address))
                {
                    throw new ArgumentException("Bootstrap endpoints require a unicast address and a non-zero port.");
                }
                result.Add(NetworkScope.CopyEndpoint(endpoint));
            }
            return result;
        }
    }
}
