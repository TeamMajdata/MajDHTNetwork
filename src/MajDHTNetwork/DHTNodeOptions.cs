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
        /// Gets the longest <see cref="RepublishInterval"/>: three quarters of the one-hour lease of a contact whose reachability
        /// is unverified, which the provider claims of its publications carry. It is also the age of a record's last
        /// announcement beyond which its reannouncement stops yielding to publications, so claims are renewed before they lapse.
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
        /// <summary>
        /// Gets or sets whether the application knows that the listeners accept unsolicited packets from other networks, for
        /// example on a fixed public address or behind a router port mapping. The contact then advertises Public reachability
        /// at once and the node skips its own dial-back checks; otherwise reachability is discovered automatically.
        /// </summary>
        public bool PubliclyReachable { get; set; }
        /// <summary>Gets or sets up to sixteen endpoints of existing nodes contacted to join the network.</summary>
        public IList<IPEndPoint> BootstrapEndpoints { get; set; } = new List<IPEndPoint>();
        /// <summary>Gets or sets the TCP port, zero for an assigned port, or null to disable the TCP listener.</summary>
        public int? TcpPort { get; set; } = 0;
        /// <summary>Gets or sets the UDP port, zero for an assigned port, or null to disable the UDP listener.</summary>
        public int? UdpPort { get; set; } = 0;
        /// <summary>Gets or sets the transport to try first before trying the other advertised transport.</summary>
        public DHTTransport PreferredTransport { get; set; } = DHTTransport.Tcp;
        /// <summary>Gets or sets the capabilities advertised and enforced by this node.</summary>
        public DHTCapabilities Capabilities { get; set; } = DHTCapabilities.Download | DHTCapabilities.Provide;
        /// <summary>Gets or sets the maximum entries in each of the 256 XOR distance buckets.</summary>
        public int BucketSize { get; set; } = 8;
        /// <summary>Gets or sets the number of concurrent queries during an iterative lookup.</summary>
        public int LookupParallelism { get; set; } = 3;
        /// <summary>Gets or sets the maximum distinct peers queried during one lookup.</summary>
        public int MaxLookupQueries { get; set; } = 64;
        /// <summary>Gets or sets the maximum simultaneous incoming requests and relay forwards.</summary>
        public int MaxConcurrentRequests { get; set; } = 32;
        /// <summary>Gets or sets the maximum locally indexed publication records.</summary>
        public int MaxRecords { get; set; } = 1024;
        /// <summary>Gets or sets the maximum file length accepted by this node, up to 1 GiB.</summary>
        public long MaxFileSize { get; set; } = 1024L * 1024 * 1024;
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
        /// <summary>Gets or sets the timeout for each transport attempt, including a relay response.</summary>
        public TimeSpan RequestTimeout { get; set; } = TimeSpan.FromSeconds(5);
        /// <summary>Gets or sets the total UDP transmissions per request, including the first transmission.</summary>
        public int UdpAttempts { get; set; } = 3;
        /// <summary>Gets or sets the lease for new publications, from one second to seven days.</summary>
        public TimeSpan RecordLifetime { get; set; } = TimeSpan.FromHours(24);
        /// <summary>
        /// Gets or sets the interval for contact renewal, peer refresh, expiry cleanup and starting a reannouncement of the
        /// local records whose <see cref="RepublishInterval"/> has passed.
        /// </summary>
        public TimeSpan MaintenanceInterval { get; set; } = TimeSpan.FromMinutes(5);
        /// <summary>
        /// Gets or sets how long after a record last reached a remote replica maintenance announces it again, from one second
        /// to 45 minutes. Reannouncements renew the provider claims, which expire with the publisher's contact after one hour
        /// while its reachability is unverified, and reach nodes that joined near the key since. A record is reannounced on
        /// the first maintenance pass after its interval, while no publication is replicating, or once its last announcement
        /// is 45 minutes old.
        /// </summary>
        public TimeSpan RepublishInterval { get; set; } = TimeSpan.FromMinutes(30);
        /// <summary>
        /// Gets or sets whether this node registers with Traversal nodes, opens forwarding sessions with Forwarders, checks its
        /// reachability and attempts assisted direct connections.
        /// </summary>
        public bool EnableNatTraversal { get; set; } = true;
        /// <summary>Gets or sets the total budget for an assisted direct connection or dial-back, from 50 milliseconds to two minutes.</summary>
        public TimeSpan NatTraversalTimeout { get; set; } = TimeSpan.FromSeconds(5);
        /// <summary>Gets or sets the interval for refreshing mappings and receiving introductions, from 50 milliseconds to one minute.</summary>
        public TimeSpan NatPollInterval { get; set; } = TimeSpan.FromSeconds(1);
        /// <summary>
        /// Gets or sets the lease of a traversal registration or forwarding session hosted by this node, at least three poll
        /// intervals and at most five minutes.
        /// </summary>
        public TimeSpan NatRegistrationLifetime { get; set; } = TimeSpan.FromSeconds(30);
        /// <summary>
        /// Gets or sets the longest idle gap a punched TCP or UDP route may have before this node sends an authenticated Ping
        /// over it, so that the NAT mappings, firewall state and TCP session along the route stay open while the route lives;
        /// from 50 milliseconds to 25 seconds, which stays below both common UDP mapping timeouts and the 30-second minimum
        /// idle lifetime of a TCP session.
        /// </summary>
        public TimeSpan NatKeepAliveInterval { get; set; } = TimeSpan.FromSeconds(15);
        /// <summary>Gets or sets the interval between reachability dial-back checks, from one minute to one day.</summary>
        public TimeSpan ReachabilityCheckInterval { get; set; } = TimeSpan.FromMinutes(30);
        /// <summary>
        /// Gets or sets the maximum traversal registrations and, separately, forwarding sessions hosted by this node, and the
        /// maximum retained direct routes.
        /// </summary>
        public int MaxNatRegistrations { get; set; } = 256;
        /// <summary>Gets or sets the maximum Traversal nodes this node stays registered with, from one to sixteen.</summary>
        public int MaxTraversalNodes { get; set; } = 4;
        /// <summary>Gets or sets the maximum Forwarders this node keeps forwarding sessions with, from one to sixteen.</summary>
        public int MaxForwarders { get; set; } = 4;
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
            var hasInvalidTraversal = HasInvalidTraversalTimes() || HasInvalidTraversalLimits();
            if (HasInvalidEndpointsOrRoles() || hasInvalidLimits || HasInvalidRecordTimes() || hasInvalidTraversal)
            {
                throw new ArgumentException("Invalid DHT node port, capability, limit or timeout.");
            }
            var copy = (DHTNodeOptions)MemberwiseClone();
            copy.Logger = Logger ?? NullLogger.Instance;
            copy.ListenAddresses = CopyListenAddresses(ListenAddresses);
            copy.BootstrapEndpoints = CopyBootstrapEndpoints(BootstrapEndpoints);
            return copy;
        }

        /// <summary>Checks the ports, the preferred transport and the capabilities.</summary>
        /// <returns>Whether no port is configured, a port is out of range, or the transport or a capability is unknown.</returns>
        private bool HasInvalidEndpointsOrRoles()
        {
            var hasNoPort = TcpPort == null && UdpPort == null;
            var hasInvalidPort = TcpPort < 0 || TcpPort > 65535 || UdpPort < 0 || UdpPort > 65535;
            var hasInvalidTransport = PreferredTransport != DHTTransport.Tcp && PreferredTransport != DHTTransport.Udp;
            var knownCapabilities = DHTCapabilities.Download | DHTCapabilities.Provide | DHTCapabilities.Traversal | DHTCapabilities.Forwarder;
            var hasUnknownCapabilities = (Capabilities & ~knownCapabilities) != 0;
            return hasNoPort || hasInvalidPort || hasInvalidTransport || hasUnknownCapabilities;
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

        /// <summary>Checks the record, file, block and Merkle leaf limits.</summary>
        /// <returns>Whether any of these limits is out of range.</returns>
        private bool HasInvalidStorageLimits()
        {
            var hasInvalidRecords = IsOutside(MaxRecords, 1, 65536);
            var hasInvalidGeometry = IsOutside(MaxFileSize, 0, 1024L * 1024 * 1024) || IsOutside(BlockSize, 1024, 32768);
            var hasInvalidLeaves = IsOutside(MaxLocalLeaves, 1, 16777216);
            return hasInvalidRecords || hasInvalidGeometry || hasInvalidLeaves;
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

        /// <summary>Checks the record lifetime and the maintenance intervals.</summary>
        /// <returns>Whether any of these times is out of range.</returns>
        private bool HasInvalidRecordTimes()
        {
            var hasInvalidLifetime = IsOutside(RecordLifetime, TimeSpan.FromSeconds(1), TimeSpan.FromDays(7));
            var hasInvalidMaintenance = IsOutside(MaintenanceInterval, TimeSpan.FromSeconds(1), TimeSpan.FromHours(1));
            var hasInvalidRepublish = IsOutside(RepublishInterval, TimeSpan.FromSeconds(1), MaxRepublishInterval);
            return hasInvalidLifetime || hasInvalidMaintenance || hasInvalidRepublish;
        }

        /// <summary>Checks the NAT traversal, registration, keepalive and reachability times.</summary>
        /// <returns>Whether any of these times is out of range or a registration lasts less than three poll intervals.</returns>
        private bool HasInvalidTraversalTimes()
        {
            var hasInvalidTimeout = IsOutside(NatTraversalTimeout, TimeSpan.FromMilliseconds(50), TimeSpan.FromMinutes(2));
            var hasInvalidPoll = IsOutside(NatPollInterval, TimeSpan.FromMilliseconds(50), TimeSpan.FromMinutes(1));
            var hasInvalidRegistration = IsOutside(NatRegistrationLifetime, TimeSpan.FromSeconds(1), TimeSpan.FromMinutes(5))
                || NatRegistrationLifetime.Ticks / 3 < NatPollInterval.Ticks;
            var hasInvalidUpkeep = IsOutside(NatKeepAliveInterval, TimeSpan.FromMilliseconds(50), TimeSpan.FromSeconds(25))
                || IsOutside(ReachabilityCheckInterval, TimeSpan.FromMinutes(1), TimeSpan.FromDays(1));
            return hasInvalidTimeout || hasInvalidPoll || hasInvalidRegistration || hasInvalidUpkeep;
        }

        /// <summary>Checks the hosted registration, Traversal node and Forwarder limits.</summary>
        /// <returns>Whether any of these limits is out of range.</returns>
        private bool HasInvalidTraversalLimits()
        {
            var hasInvalidRegistrations = IsOutside(MaxNatRegistrations, 1, 65536);
            var hasInvalidAssistants = IsOutside(MaxTraversalNodes, 1, 16) || IsOutside(MaxForwarders, 1, 16);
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
