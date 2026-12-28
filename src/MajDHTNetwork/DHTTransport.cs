#nullable enable

namespace MajDHTNetwork
{
    /// <summary>Identifies the preferred transport for outgoing requests.</summary>
    public enum DHTTransport
    {
        /// <summary>Uses length-prefixed TCP requests.</summary>
        Tcp,
        /// <summary>Uses bounded UDP datagrams with request retries.</summary>
        Udp
    }
}
