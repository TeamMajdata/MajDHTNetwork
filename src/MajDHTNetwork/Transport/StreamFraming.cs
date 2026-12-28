using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Protocol;

#nullable enable

namespace MajDHTNetwork.Transport
{
    /// <summary>Reads and writes length-prefixed TCP frames and the visible metadata of the envelopes inside them.</summary>
    internal static class StreamFraming
    {
        /// <summary>The big-endian length prefix size of a TCP frame.</summary>
        internal const int FramePrefixLength = 4;

        /// <summary>Reads an exact byte count without accepting partial or truncated frames.</summary>
        /// <param name="stream">The connected stream.</param>
        /// <param name="bytes">The destination buffer.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>Completion after the buffer is filled.</returns>
        /// <exception cref="EndOfStreamException">The connection ends during a frame.</exception>
        private static async Task ReadExactlyAsync(Stream stream, Memory<byte> bytes, CancellationToken cancellationToken)
        {
            var offset = 0;
            while (offset < bytes.Length)
            {
                var count = await stream.ReadAsync(bytes.Slice(offset), cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    throw new EndOfStreamException("Truncated TCP frame.");
                }
                offset += count;
            }
        }

        /// <summary>Reads a bounded big-endian length-prefixed envelope into an exclusively owned pooled buffer.</summary>
        /// <param name="stream">The connected stream.</param>
        /// <param name="prefix">The caller-owned four-byte prefix buffer, reused across frames of one reader.</param>
        /// <param name="cancellationToken">Cancels the read.</param>
        /// <returns>
        /// The encrypted envelope in a pooled frame, decrypted in place when it is opened and released by whoever consumes it.
        /// </returns>
        /// <exception cref="InvalidDataException">The declared frame size is invalid.</exception>
        /// <exception cref="EndOfStreamException">The frame is truncated.</exception>
        internal static async Task<PooledBuffer> ReadFrameAsync(Stream stream, byte[] prefix, CancellationToken cancellationToken)
        {
            await ReadExactlyAsync(stream, prefix, cancellationToken).ConfigureAwait(false);
            var length = ((uint)prefix[0] << 24) | ((uint)prefix[1] << 16) | ((uint)prefix[2] << 8) | prefix[3];
            if (length == 0 || length > Wire.MaxPacket)
            {
                throw new InvalidDataException("Invalid TCP frame size.");
            }
            var frame = new PooledBuffer((int)length);
            try
            {
                await ReadExactlyAsync(stream, frame.Memory, cancellationToken).ConfigureAwait(false);
                return frame;
            }
            catch
            {
                frame.Dispose();
                throw;
            }
        }

        /// <summary>Writes one big-endian length-prefixed encrypted envelope.</summary>
        /// <param name="stream">The connected stream.</param>
        /// <param name="prefix">The caller-owned four-byte prefix buffer, reused across frames of one serialized writer.</param>
        /// <param name="packet">The encrypted envelope.</param>
        /// <param name="cancellationToken">Cancels the write.</param>
        /// <returns>Completion after the frame is written.</returns>
        /// <exception cref="InvalidDataException">The frame size is invalid.</exception>
        internal static async Task WriteFrameAsync(Stream stream, byte[] prefix, ReadOnlyMemory<byte> packet, CancellationToken cancellationToken)
        {
            var length = packet.Length;
            if (length == 0 || length > Wire.MaxPacket)
            {
                throw new InvalidDataException("Invalid TCP frame size.");
            }
            prefix[0] = (byte)(length >> 24);
            prefix[1] = (byte)(length >> 16);
            prefix[2] = (byte)(length >> 8);
            prefix[3] = (byte)length;
            await stream.WriteAsync(prefix, 0, FramePrefixLength, cancellationToken).ConfigureAwait(false);
            await stream.WriteAsync(packet, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>Reads only bounded envelope metadata to route requests and responses without decrypting.</summary>
        /// <param name="encoded">The opaque frame.</param>
        /// <returns>The untrusted visible kind or null for an alternate frame encoding.</returns>
        internal static byte? ReadEnvelopeKind(ReadOnlyMemory<byte> encoded)
        {
            try
            {
                using var outer = new Wire(encoded);
                var header = outer.Bytes(256);
                var cipher = outer.Bytes(Wire.MaxPacket);
                outer.End();
                using var reader = new Wire(header);
                if (!reader.Tag(ProtocolTags.Envelope))
                {
                    return null;
                }
                var kind = reader.Byte();
                var recipient = reader.Bytes(Crypto.DigestLength * 2);
                var key = reader.Bytes(Crypto.AgreementKeyLength);
                var nonce = reader.Bytes(Crypto.NonceLength);
                reader.End();
                var hasValidLengths = key.Length == Crypto.AgreementKeyLength && nonce.Length == Crypto.NonceLength
                    && cipher.Length >= Crypto.TagLength;
                if ((kind & 0x7f) == 0 || !Crypto.IsHash(recipient.Span) || !hasValidLengths)
                {
                    return null;
                }
                return kind;
            }
            catch (InvalidDataException)
            {
                return null;
            }
        }
    }
}
