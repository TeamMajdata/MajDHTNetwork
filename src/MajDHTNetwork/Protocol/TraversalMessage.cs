using System;
using System.IO;

#nullable enable

namespace MajDHTNetwork.Protocol
{
    /// <summary>
    /// Encodes the Traversal operation, which every node serves for registration and introductions. Every request starts with
    /// a <see cref="TraversalAction"/> byte, read with <see cref="ReadAction"/> before the action's own reader. Readers of
    /// complete bodies reject trailing data; <see cref="ReadIntroduction"/> reads one value inside a larger body.
    /// </summary>
    public static class TraversalMessage
    {
        /// <summary>The introduction ticket length in bytes.</summary>
        public const int TicketLength = 16;

        /// <summary>Reads the action byte that starts every Traversal request body.</summary>
        /// <param name="reader">The request body decoder.</param>
        /// <returns>The action; the caller continues with that action's reader.</returns>
        /// <exception cref="InvalidDataException">The action is unknown.</exception>
        public static TraversalAction ReadAction(Wire reader)
        {
            var action = reader.Byte();
            if (action > (byte)TraversalAction.Introduce)
            {
                throw new InvalidDataException("Invalid traversal action.");
            }
            return (TraversalAction)action;
        }

        /// <summary>Writes a complete <see cref="TraversalAction.Register"/> request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        public static void WriteRegisterRequest(Wire writer)
        {
            writer.PutByte((byte)TraversalAction.Register);
        }

        /// <summary>Reads the remainder of a <see cref="TraversalAction.Register"/> request body, which is empty.</summary>
        /// <param name="reader">The request body decoder after the action byte.</param>
        /// <exception cref="InvalidDataException">The body has trailing data.</exception>
        public static void ReadRegisterRequest(Wire reader)
        {
            reader.End();
        }

        /// <summary>Writes a complete <see cref="TraversalAction.Introduce"/> request body.</summary>
        /// <param name="writer">The request body encoder.</param>
        /// <param name="targetId">The node identifier of the registered peer to be introduced to.</param>
        public static void WriteIntroduceRequest(Wire writer, string targetId)
        {
            writer.PutByte((byte)TraversalAction.Introduce);
            writer.PutText(targetId);
        }

        /// <summary>Reads the remainder of a <see cref="TraversalAction.Introduce"/> request body.</summary>
        /// <param name="reader">The request body decoder after the action byte.</param>
        /// <returns>The target node identifier.</returns>
        /// <exception cref="InvalidDataException">The identifier is not 64 lowercase hexadecimal digits or the body has trailing data.</exception>
        public static string ReadIntroduceRequest(Wire reader)
        {
            var target = reader.Text(Crypto.DigestLength * 2);
            reader.End();
            if (!Crypto.IsHash(target))
            {
                throw new InvalidDataException("Invalid traversal target.");
            }
            return target;
        }

        /// <summary>Writes a successful <see cref="TraversalAction.Register"/> result.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="introduction">The pending introduction for the requester, or null.</param>
        public static void WritePollResponse(Wire writer, TraversalIntroduction? introduction)
        {
            writer.PutByte((byte)(introduction.HasValue ? 1 : 0));
            if (introduction.HasValue)
            {
                WriteIntroduction(writer, introduction.Value);
            }
        }

        /// <summary>Reads a complete <see cref="TraversalAction.Register"/> result.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <returns>The pending introduction, or null; the requester still validates its expiry and peer.</returns>
        /// <exception cref="InvalidDataException">The flag or introduction is malformed, or the result has trailing data.</exception>
        public static TraversalIntroduction? ReadPollResponse(Wire reader)
        {
            var hasIntroduction = reader.Byte();
            if (hasIntroduction > 1)
            {
                throw new InvalidDataException("Invalid traversal poll response.");
            }
            TraversalIntroduction? introduction = hasIntroduction == 0 ? null : ReadIntroduction(reader);
            reader.End();
            return introduction;
        }

        /// <summary>Writes one introduction, which is also the complete successful <see cref="TraversalAction.Introduce"/> result.</summary>
        /// <param name="writer">The result encoder.</param>
        /// <param name="introduction">The introduction.</param>
        public static void WriteIntroduction(Wire writer, TraversalIntroduction introduction)
        {
            writer.Put(introduction.Peer.Encoded);
            ObservedEndpoint.Write(writer, introduction.Endpoint);
            writer.Put(introduction.Ticket.Span);
            writer.PutLong(introduction.ExpiresAt.ToUnixTimeMilliseconds());
        }

        /// <summary>Reads one introduction inside a larger body without rejecting trailing data.</summary>
        /// <param name="reader">The decoder positioned at the introduction.</param>
        /// <returns>The verified contact, observed endpoint, ticket and expiry; the caller validates them against its own state.</returns>
        /// <exception cref="InvalidDataException">The contact, endpoint or ticket is malformed.</exception>
        public static TraversalIntroduction ReadIntroduction(Wire reader)
        {
            var peer = DHTContact.Parse(reader.Bytes(DHTContact.MaxEncodedLength));
            var endpoint = ObservedEndpoint.Read(reader);
            var ticket = reader.Bytes(TicketLength);
            var expiresAt = DateTimeOffset.FromUnixTimeMilliseconds(reader.Long());
            if (ticket.Length != TicketLength)
            {
                throw new InvalidDataException("Invalid traversal introduction ticket.");
            }
            return new TraversalIntroduction(peer, endpoint, ticket, expiresAt);
        }

        /// <summary>Reads a complete <see cref="TraversalAction.Introduce"/> result.</summary>
        /// <param name="reader">The result decoder.</param>
        /// <returns>The introduction to the requested target.</returns>
        /// <exception cref="InvalidDataException">The introduction is malformed or the result has trailing data.</exception>
        public static TraversalIntroduction ReadIntroduceResponse(Wire reader)
        {
            var introduction = ReadIntroduction(reader);
            reader.End();
            return introduction;
        }
    }
}
