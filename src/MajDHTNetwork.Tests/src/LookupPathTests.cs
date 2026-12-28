#nullable enable

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using MajDHTNetwork.Node;
using MajDHTNetwork.Protocol;
using Xunit;

namespace MajDHTNetwork.Tests
{
    /// <summary>Verifies the sliding query window of one lookup path without a network.</summary>
    public sealed class LookupPathTests
    {
        /// <summary>The silence limit used by these tests.</summary>
        private static readonly TimeSpan s_silenceLimit = TimeSpan.FromMilliseconds(150);

        /// <summary>Starts the next query as soon as one of the pending ones is answered.</summary>
        /// <returns>Completion of the path.</returns>
        [Fact]
        public async Task EveryAnswerMakesRoomForTheNextQuery()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var peers = Peers(4);
            var gates = Gates(peers);
            var asked = new List<string>();
            var path = Path(peers, 2, query =>
            {
                lock (asked)
                {
                    asked.Add(query.Peer.NodeId);
                }
                return gates[query.Peer.NodeId].Task;
            });
            var walk = path.RunAsync(timeout.Token);
            Assert.Equal(2, Count(asked));
            gates[asked[0]].SetResult(Answer());
            await WaitUntilAsync(() => Count(asked) == 3, timeout.Token);
            foreach (var gate in gates.Values)
            {
                gate.TrySetResult(Answer());
            }
            var result = await walk;
            Assert.Equal(4, result.Nodes.Count);
            Assert.Empty(path.Unanswered);
        }

        /// <summary>Ends a path after the silence limit although dead nodes occupy its whole initial window.</summary>
        /// <returns>Completion of the path.</returns>
        [Fact]
        public async Task SilentNodesDelayAPathOnlyForTheSilenceLimit()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var peers = Peers(5);
            var silent = new TaskCompletionSource<LookupResult?>();
            var alive = peers[4].NodeId;
            var path = Path(peers, 2, query => query.Peer.NodeId == alive ? Task.FromResult<LookupResult?>(Answer()) : silent.Task);
            var clock = Stopwatch.StartNew();
            var result = await path.RunAsync(timeout.Token);
            Assert.True(clock.Elapsed < TimeSpan.FromSeconds(5), "Silent nodes must not hold the path until their request timeout.");
            Assert.Equal(alive, Assert.Single(result.Nodes).NodeId);
            Assert.Equal(4, path.Unanswered.Count);
            silent.SetResult(null);
        }

        /// <summary>Keeps waiting for silent nodes while nobody has answered, and still uses their late answers.</summary>
        /// <returns>Completion of the path.</returns>
        [Fact]
        public async Task LateAnswersAreUsedWhenNobodyElseAnswers()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var peers = Peers(1);
            var referred = Peers(1)[0];
            var late = new TaskCompletionSource<LookupResult?>();
            var path = Path(peers, 2, query => query.Peer.NodeId == referred.NodeId ? Task.FromResult<LookupResult?>(Answer()) : late.Task);
            var walk = path.RunAsync(timeout.Token);
            await Task.Delay(s_silenceLimit + s_silenceLimit, timeout.Token);
            Assert.False(walk.IsCompleted);
            late.SetResult(Answer(referred));
            Assert.Equal(2, (await walk).Nodes.Count);
        }

        /// <summary>Collects the swarm peers of every answer once and never queries them as nodes.</summary>
        /// <returns>Completion of the path.</returns>
        [Fact]
        public async Task SwarmPeersOfAllAnswersAreCollected()
        {
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            var nodes = Peers(2);
            var swarm = Peers(3);
            var path = Path(nodes, 1, query =>
            {
                var named = query.Peer.NodeId == nodes[0].NodeId ? swarm.GetRange(0, 2) : swarm.GetRange(1, 2);
                return Task.FromResult<LookupResult?>(new LookupResult(new List<DHTPeer>(), named));
            });
            var result = await path.RunAsync(timeout.Token);
            Assert.Equal(3, result.Peers.Count);
            Assert.Equal(2, result.Nodes.Count);
        }

        /// <summary>Abandons the pending queries of a cancelled path.</summary>
        /// <returns>Completion after cancellation.</returns>
        [Fact]
        public async Task CancelledPathsAbandonTheirQueries()
        {
            using var cancellation = new CancellationTokenSource();
            LookupQuery? pending = null;
            var path = Path(Peers(1), 1, async query =>
            {
                pending = query;
                await Task.Delay(Timeout.Infinite, query.Token);
                return null;
            });
            var walk = path.RunAsync(cancellation.Token);
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => walk);
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => pending!.Reply);
            Assert.True(pending!.IsAbandoned);
            Assert.Empty(path.Unanswered);
        }

        /// <summary>Creates a path over a scripted network whose queries count as sent immediately.</summary>
        /// <param name="seeds">The initial nodes.</param>
        /// <param name="parallelism">The window size.</param>
        /// <param name="ask">The scripted network.</param>
        /// <returns>The path.</returns>
        private static LookupPath Path(List<DHTPeer> seeds, int parallelism, Func<LookupQuery, Task<LookupResult?>> ask)
        {
            var options = new DHTNodeOptions { LookupParallelism = parallelism };
            var plan = new LookupPlan(options, TestSupport.NodeHash(), TestSupport.NodeHash(), 1, s_silenceLimit);
            return new LookupPath(plan, 0, seeds, query =>
            {
                query.MarkSent();
                return ask(query);
            }, CancellationToken.None);
        }

        /// <summary>Creates distinct contacts.</summary>
        /// <param name="count">The number of contacts.</param>
        /// <returns>The contacts.</returns>
        private static List<DHTPeer> Peers(int count)
        {
            var result = new List<DHTPeer>();
            for (var index = 0; index < count; index++)
            {
                result.Add(DHTPeer.Create(new DHTIdentity(), IPAddress.Loopback, 1000 + index, 0));
            }
            return result;
        }

        /// <summary>Creates an unanswered reply for every node.</summary>
        /// <param name="peers">The nodes.</param>
        /// <returns>The pending replies by node identifier.</returns>
        private static Dictionary<string, TaskCompletionSource<LookupResult?>> Gates(List<DHTPeer> peers)
        {
            var result = new Dictionary<string, TaskCompletionSource<LookupResult?>>();
            foreach (var peer in peers)
            {
                result[peer.NodeId] = new TaskCompletionSource<LookupResult?>(TaskCreationOptions.RunContinuationsAsynchronously);
            }
            return result;
        }

        /// <summary>Creates an answer naming other nodes.</summary>
        /// <param name="peers">The named nodes.</param>
        /// <returns>The answer.</returns>
        private static LookupResult Answer(params DHTPeer[] peers)
        {
            return new LookupResult(new List<DHTPeer>(peers), new List<DHTPeer>());
        }

        /// <summary>Counts the entries of a list shared with query callbacks.</summary>
        /// <param name="items">The list.</param>
        /// <returns>The count.</returns>
        private static int Count(List<string> items)
        {
            lock (items)
            {
                return items.Count;
            }
        }

        /// <summary>Polls a condition until it holds.</summary>
        /// <param name="condition">The condition.</param>
        /// <param name="token">The test deadline.</param>
        /// <returns>Completion once the condition holds.</returns>
        private static async Task WaitUntilAsync(Func<bool> condition, CancellationToken token)
        {
            while (!condition())
            {
                await Task.Delay(5, token);
            }
        }
    }
}
