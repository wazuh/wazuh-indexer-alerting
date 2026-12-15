/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.util

import org.mockito.Mockito.mock
import org.opensearch.OpenSearchException
import org.opensearch.Version
import org.opensearch.action.bulk.BulkItemResponse
import org.opensearch.action.search.SearchPhaseExecutionException
import org.opensearch.action.search.ShardSearchFailure
import org.opensearch.alerting.AlertService
import org.opensearch.alerting.MonitorRunnerService
import org.opensearch.alerting.model.AlertContext
import org.opensearch.alerting.randomAction
import org.opensearch.alerting.randomBucketLevelTrigger
import org.opensearch.alerting.randomChainedAlertTrigger
import org.opensearch.alerting.randomDocumentLevelMonitor
import org.opensearch.alerting.randomDocumentLevelTrigger
import org.opensearch.alerting.randomQueryLevelTrigger
import org.opensearch.alerting.randomTemplateScript
import org.opensearch.alerting.script.BucketLevelTriggerExecutionContext
import org.opensearch.alerting.script.DocumentLevelTriggerExecutionContext
import org.opensearch.cluster.node.DiscoveryNode
import org.opensearch.cluster.service.ClusterService
import org.opensearch.common.unit.TimeValue
import org.opensearch.commons.alerting.action.DocLevelMonitorFanOutAction
import org.opensearch.commons.alerting.model.Monitor
import org.opensearch.commons.alerting.model.action.ActionExecutionPolicy
import org.opensearch.commons.alerting.model.action.PerAlertActionScope
import org.opensearch.commons.alerting.util.AlertingException
import org.opensearch.core.common.breaker.CircuitBreaker
import org.opensearch.core.common.breaker.CircuitBreakingException
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException
import org.opensearch.core.index.Index
import org.opensearch.core.tasks.TaskCancelledException
import org.opensearch.index.IndexNotFoundException
import org.opensearch.indices.IndexClosedException
import org.opensearch.node.NodeClosedException
import org.opensearch.test.OpenSearchTestCase
import org.opensearch.transport.NodeNotConnectedException
import org.opensearch.transport.RemoteTransportException
import org.opensearch.transport.SendRequestTransportException
import org.opensearch.transport.client.Client
import java.io.IOException
class AlertingUtilsTests : OpenSearchTestCase() {
    fun `test parseSampleDocTags only returns expected tags`() {
        val expectedDocSourceTags = (0..3).map { "field$it" }
        val unexpectedDocSourceTags = ((expectedDocSourceTags.size + 1)..(expectedDocSourceTags.size + 5))
            .map { "field$it" }

        val unexpectedTagsScriptSource = unexpectedDocSourceTags.joinToString { field -> "$field = {{$field}}" }
        val expectedTagsScriptSource = unexpectedTagsScriptSource + """
                ${unexpectedDocSourceTags.joinToString("\n") { field -> "$field = {{$field}}" }}
                {{#alerts}}
                {{#${AlertContext.SAMPLE_DOCS_FIELD}}}
                    ${expectedDocSourceTags.joinToString("\n") { field -> "$field = {{_source.$field}}" }}
                {{/${AlertContext.SAMPLE_DOCS_FIELD}}}
                {{/alerts}}
        """.trimIndent()

        // Action that prints doc source data
        val trigger1 = randomDocumentLevelTrigger(
            actions = listOf(randomAction(template = randomTemplateScript(source = expectedTagsScriptSource)))
        )

        // Action that does not print doc source data
        val trigger2 = randomDocumentLevelTrigger(
            actions = listOf(randomAction(template = randomTemplateScript(source = unexpectedTagsScriptSource)))
        )

        // No actions
        val trigger3 = randomDocumentLevelTrigger(actions = listOf())

        val tags = parseSampleDocTags(listOf(trigger1, trigger2, trigger3))

        assertEquals(expectedDocSourceTags.size, tags.size)
        expectedDocSourceTags.forEach { tag -> assertTrue(tags.contains(tag)) }
        unexpectedDocSourceTags.forEach { tag -> assertFalse(tags.contains(tag)) }
    }

    fun `test printsSampleDocData entire ctx tag returns TRUE`() {
        val tag = "{{ctx}}"
        val triggers = listOf(
            randomBucketLevelTrigger(actions = listOf(randomAction(template = randomTemplateScript(source = tag)))),
            randomDocumentLevelTrigger(actions = listOf(randomAction(template = randomTemplateScript(source = tag))))
        )

        triggers.forEach { trigger -> assertTrue(printsSampleDocData(trigger)) }
    }

    fun `test printsSampleDocData entire alerts tag returns TRUE`() {
        val triggers = listOf(
            randomBucketLevelTrigger(
                actions = listOf(
                    randomAction(
                        template = randomTemplateScript(
                            source = "{{ctx.${BucketLevelTriggerExecutionContext.NEW_ALERTS_FIELD}}}"
                        )
                    )
                )
            ),
            randomDocumentLevelTrigger(
                actions = listOf(
                    randomAction(
                        template = randomTemplateScript(
                            source = "{{ctx.${DocumentLevelTriggerExecutionContext.ALERTS_FIELD}}}"
                        )
                    )
                )
            )
        )

        triggers.forEach { trigger -> assertTrue(printsSampleDocData(trigger)) }
    }

    fun `test printsSampleDocData entire sample_docs tag returns TRUE`() {
        val triggers = listOf(
            randomBucketLevelTrigger(
                actions = listOf(
                    randomAction(
                        template = randomTemplateScript(
                            source = """
                                {{#ctx.${BucketLevelTriggerExecutionContext.NEW_ALERTS_FIELD}}}
                                    {{${AlertContext.SAMPLE_DOCS_FIELD}}}
                                {{/ctx.${BucketLevelTriggerExecutionContext.NEW_ALERTS_FIELD}}}
                            """.trimIndent()
                        )
                    )
                )
            ),
            randomDocumentLevelTrigger(
                actions = listOf(
                    randomAction(
                        template = randomTemplateScript(
                            source = """
                                {{#ctx.${DocumentLevelTriggerExecutionContext.ALERTS_FIELD}}}
                                    {{${AlertContext.SAMPLE_DOCS_FIELD}}}
                                {{/ctx.${DocumentLevelTriggerExecutionContext.ALERTS_FIELD}}}
                            """.trimIndent()
                        )
                    )
                )
            )
        )

        triggers.forEach { trigger -> assertTrue(printsSampleDocData(trigger)) }
    }

    fun `test printsSampleDocData sample_docs iteration block returns TRUE`() {
        val triggers = listOf(
            randomBucketLevelTrigger(
                actions = listOf(
                    randomAction(
                        template = randomTemplateScript(
                            source = """
                                {{#ctx.${BucketLevelTriggerExecutionContext.NEW_ALERTS_FIELD}}}
                                    "{{#${AlertContext.SAMPLE_DOCS_FIELD}}}"
                                        {{_source.field}}
                                    "{{/${AlertContext.SAMPLE_DOCS_FIELD}}}"
                                {{/ctx.${BucketLevelTriggerExecutionContext.NEW_ALERTS_FIELD}}}
                            """.trimIndent()
                        )
                    )
                )
            ),
            randomDocumentLevelTrigger(
                actions = listOf(
                    randomAction(
                        template = randomTemplateScript(
                            source = """
                                {{#ctx.${DocumentLevelTriggerExecutionContext.ALERTS_FIELD}}}
                                    {{#${AlertContext.SAMPLE_DOCS_FIELD}}}
                                        {{_source.field}}
                                    {{/${AlertContext.SAMPLE_DOCS_FIELD}}}
                                {{/ctx.${DocumentLevelTriggerExecutionContext.ALERTS_FIELD}}}
                            """.trimIndent()
                        )
                    )
                )
            )
        )

        triggers.forEach { trigger -> assertTrue(printsSampleDocData(trigger)) }
    }

    fun `test printsSampleDocData unrelated tag returns FALSE`() {
        val tag = "{{ctx.monitor.name}}"
        val triggers = listOf(
            randomBucketLevelTrigger(actions = listOf(randomAction(template = randomTemplateScript(source = tag)))),
            randomDocumentLevelTrigger(actions = listOf(randomAction(template = randomTemplateScript(source = tag))))
        )

        triggers.forEach { trigger -> assertFalse(printsSampleDocData(trigger)) }
    }

    fun `test printsSampleDocData unsupported trigger types return FALSE`() {
        val tag = "{{ctx}}"
        val triggers = listOf(
            randomQueryLevelTrigger(actions = listOf(randomAction(template = randomTemplateScript(source = tag)))),
            randomChainedAlertTrigger(actions = listOf(randomAction(template = randomTemplateScript(source = tag))))
        )

        triggers.forEach { trigger -> assertFalse(printsSampleDocData(trigger)) }
    }

    fun `test getCancelAfterTimeInterval returns -1 when setting is default`() {
        val original = MonitorRunnerService.monitorCtx.cancelAfterTimeInterval
        try {
            MonitorRunnerService.monitorCtx.cancelAfterTimeInterval = TimeValue.timeValueMinutes(-1)
            assertEquals(-1L, getCancelAfterTimeInterval())
        } finally {
            MonitorRunnerService.monitorCtx.cancelAfterTimeInterval = original
        }
    }

    fun `test getCancelAfterTimeInterval returns at least ALERTS_SEARCH_TIMEOUT`() {
        val original = MonitorRunnerService.monitorCtx.cancelAfterTimeInterval
        try {
            // Setting lower than ALERTS_SEARCH_TIMEOUT (5 min) should return 5 min
            MonitorRunnerService.monitorCtx.cancelAfterTimeInterval = TimeValue.timeValueMinutes(1)
            assertEquals(AlertService.ALERTS_SEARCH_TIMEOUT.minutes, getCancelAfterTimeInterval())
        } finally {
            MonitorRunnerService.monitorCtx.cancelAfterTimeInterval = original
        }
    }

    fun `test getCancelAfterTimeInterval returns setting when higher than ALERTS_SEARCH_TIMEOUT`() {
        val original = MonitorRunnerService.monitorCtx.cancelAfterTimeInterval
        try {
            MonitorRunnerService.monitorCtx.cancelAfterTimeInterval = TimeValue.timeValueMinutes(10)
            assertEquals(10L, getCancelAfterTimeInterval())
        } finally {
            MonitorRunnerService.monitorCtx.cancelAfterTimeInterval = original
        }
    }

    fun `test traverseMappingsAndUpdate with nested field type without properties succeeds`() {
        // Verifies fix for https://github.com/opensearch-project/security-analytics/issues/1472
        val docLevelMonitorQueries = DocLevelMonitorQueries(mock(Client::class.java), mock(ClusterService::class.java))
        val mappings = mutableMapOf<String, Any>(
            "message" to mutableMapOf<String, Any>("type" to "text"),
            "http_request_headers" to mutableMapOf<String, Any>("type" to "nested")
        )
        val flattenPaths = mutableMapOf<String, MutableMap<String, Any>>()
        val leafProcessor =
            fun(fieldName: String, _: String, props: MutableMap<String, Any>):
                Triple<String, String, MutableMap<String, Any>> {
                return Triple(fieldName, fieldName, props)
            }

        docLevelMonitorQueries.traverseMappingsAndUpdate(mappings, "", leafProcessor, flattenPaths)

        assertTrue("Expected 'message' in flatten paths", flattenPaths.containsKey("message"))
        assertFalse("Expected nested field to be skipped", flattenPaths.containsKey("http_request_headers"))
    }

    fun `test traverseMappingsAndUpdate with nested field type with properties works`() {
        val docLevelMonitorQueries = DocLevelMonitorQueries(mock(Client::class.java), mock(ClusterService::class.java))
        val mappings = mutableMapOf<String, Any>(
            "message" to mutableMapOf<String, Any>("type" to "text"),
            "dll" to mutableMapOf<String, Any>(
                "type" to "nested",
                "properties" to mutableMapOf<String, Any>(
                    "name" to mutableMapOf<String, Any>("type" to "keyword")
                )
            )
        )
        val flattenPaths = mutableMapOf<String, MutableMap<String, Any>>()
        val leafProcessor =
            fun(fieldName: String, _: String, props: MutableMap<String, Any>):
                Triple<String, String, MutableMap<String, Any>> {
                return Triple(fieldName, fieldName, props)
            }

        docLevelMonitorQueries.traverseMappingsAndUpdate(mappings, "", leafProcessor, flattenPaths)

        assertTrue("Expected 'message' in flatten paths", flattenPaths.containsKey("message"))
        assertTrue("Expected 'dll.name' in flatten paths", flattenPaths.containsKey("dll.name"))
    }

    private fun node() = DiscoveryNode("node", buildNewFakeTransportAddress(), Version.CURRENT)

    fun `test node closed exception is a node unavailable failure`() {
        assertTrue(isNodeUnavailableFailure(NodeClosedException(node())))
    }

    fun `test node not connected exception is a node unavailable failure`() {
        assertTrue(isNodeUnavailableFailure(NodeNotConnectedException(node(), "not connected")))
    }

    fun `test wrapped node closed exception is a node unavailable failure`() {
        // A shutdown seen through a transport hop arrives wrapped; the cause must still be recognised.
        val wrapped = RemoteTransportException("indices:admin/create", NodeClosedException(node()))
        assertTrue(isNodeUnavailableFailure(wrapped))
    }

    fun `test pending request failed by a stopping transport service is a node unavailable failure`() {
        // TransportService.doStop() fails every request still in flight this way, which is what the doc-level
        // monitor's fan-out handlers receive when the node stops mid-run.
        val failed = SendRequestTransportException(node(), DocLevelMonitorFanOutAction.NAME, NodeClosedException(node()))
        assertTrue(isNodeUnavailableFailure(failed))
    }

    fun `test bulk item failed by a closing node is a node unavailable failure`() {
        // A shard bulk rerouted while the node closes fails every one of its items with NodeClosedException.
        val failure = BulkItemResponse.Failure(".opensearch-sap-test-detectors-queries-000001", "id", NodeClosedException(node()))
        assertTrue(isNodeUnavailableFailure(failure.cause))
    }

    fun `test genuine failure is not a node unavailable failure`() {
        // An alert index that cannot be read is a real error and must keep error-level logging.
        assertFalse(isNodeUnavailableFailure(OpenSearchException("all shards failed")))
        assertFalse(isNodeUnavailableFailure(IllegalStateException("boom")))
        assertFalse(isNodeUnavailableFailure(IOException("disk gone")))
    }

    fun `test wrapped genuine failure is not a node unavailable failure`() {
        val wrapped = RemoteTransportException("indices:data/read/search", IllegalStateException("boom"))
        assertFalse(isNodeUnavailableFailure(wrapped))
    }

    fun `test node closed exception already converted to an AlertingException is a node unavailable failure`() {
        // AlertIndices.createIndex() throws AlertingException.wrap(t), so the callers above it never
        // see the NodeClosedException itself: wrap() flattens it to Exception("<class name>: <msg>")
        // and AlertingException is not an OpenSearchWrapperException, so unwrapCause() stops there.
        val converted = AlertingException.wrap(NodeClosedException(node())) as Exception

        assertTrue(isNodeUnavailableFailure(converted))
    }

    fun `test converted node closed exception is recognised through a transport hop`() {
        val converted = AlertingException.wrap(NodeClosedException(node())) as Exception
        val wrapped = RemoteTransportException("indices:admin/create", converted)

        assertTrue(isNodeUnavailableFailure(wrapped))
    }

    fun `test converted genuine failure is not a node unavailable failure`() {
        val converted = AlertingException.wrap(IllegalStateException("boom")) as Exception

        assertFalse(isNodeUnavailableFailure(converted))
    }

    fun `test node closed exception seen through a transport hop survives wrapKeepingNodeUnavailableCause`() {
        // A GET on a closing node fails this way. Plain wrap() records only the transport wrapper, whose message
        // is just the node, address and action, so the shutdown is lost for every caller above.
        val failed = RemoteTransportException("indices:data/read/get[s]", NodeClosedException(node()))
        assertFalse(isNodeUnavailableFailure(AlertingException.wrap(failed)))

        assertTrue(isNodeUnavailableFailure(wrapKeepingNodeUnavailableCause(failed)))
    }

    fun `test wrapKeepingNodeUnavailableCause converts any other failure as wrap does`() {
        val failed = RemoteTransportException("indices:data/read/get[s]", IllegalStateException("boom"))

        val converted = wrapKeepingNodeUnavailableCause(failed)

        assertEquals(AlertingException.wrap(failed).message, converted.message)
        assertEquals(AlertingException.wrap(failed).cause?.message, converted.cause?.message)
        assertFalse(isNodeUnavailableFailure(converted))
    }

    fun `test wrapKeepingNodeUnavailableCause leaves an already converted failure untouched`() {
        val converted = AlertingException.wrap(NodeClosedException(node())) as Exception

        assertSame(converted, wrapKeepingNodeUnavailableCause(converted))
    }

    fun `test node closed exception that failed every shard of a search survives wrapKeepingNodeUnavailableCause`() {
        // A search on a closing node fails this way: every shard request is refused, and the search says only
        // "all shards failed", which is all plain wrap() records.
        val failed = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            arrayOf(
                ShardSearchFailure(
                    SendRequestTransportException(node(), "indices:data/read/search[phase/query]", NodeClosedException(node())),
                    null
                )
            )
        )
        assertTrue(isNodeUnavailableFailure(failed))
        assertFalse(isNodeUnavailableFailure(AlertingException.wrap(failed)))

        assertTrue(isNodeUnavailableFailure(wrapKeepingNodeUnavailableCause(failed)))
    }

    fun `test wrapKeepingNodeUnavailableCause converts any other search failure as wrap does`() {
        val failed = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            arrayOf(ShardSearchFailure(IllegalStateException("boom"), null))
        )

        val converted = wrapKeepingNodeUnavailableCause(failed)

        assertEquals(AlertingException.wrap(failed).message, converted.message)
        assertEquals(AlertingException.wrap(failed).cause?.message, converted.cause?.message)
        assertFalse(isNodeUnavailableFailure(converted))
    }

    /**
     * The shape a search cancelled by `SearchBackpressureService` reaches the doc-level monitor in: the
     * per-shard causes carry the cancellation, the top-level message is only "all shards failed", and
     * `runPercolateQueryOnTransformedDocs` wraps the whole thing in an `IllegalStateException`.
     */
    private fun cancelledPercolateSearch(docCount: Int): Exception {
        val cancelled = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            arrayOf(ShardSearchFailure(TaskCancelledException("cancelled task with reason: heap usage exceeded")))
        )
        return IllegalStateException(
            "Monitor cTQAX6AByhfuyTxXQx58: Failed to run percolate search for sourceIndex " +
                "[.ds-wazuh-events-v5-cloud-services-000001] and queryIndex " +
                "[.opensearch-sap-wazuh-generic-1-detectors-queries-optimized-b533ad98-000002] " +
                "for $docCount document(s)",
            cancelled
        )
    }

    fun `test cancelled task is a transient failure`() {
        assertTrue(isTransientFailure(TaskCancelledException("cancelled task with reason: heap usage exceeded")))
    }

    fun `test rejected execution is a transient failure`() {
        assertTrue(isTransientFailure(OpenSearchRejectedExecutionException("rejected")))
    }

    fun `test tripped circuit breaker is a transient failure`() {
        val tripped = CircuitBreakingException("[parent] Data too large", 1024, 512, CircuitBreaker.Durability.TRANSIENT)
        assertTrue(isTransientFailure(tripped))
    }

    fun `test backpressure cancellation is recognised through the percolate search wrapper`() {
        // The whole point of the fix: this is what the monitor actually catches, and it must be retried
        // at a smaller batch size rather than having the batch discarded.
        assertTrue(isTransientFailure(cancelledPercolateSearch(40000)))
    }

    fun `test all shards failed without a cancellation is not a transient failure`() {
        // "all shards failed" on its own says nothing about resources, so it must not trigger a retry.
        val failed = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            arrayOf(ShardSearchFailure(IllegalArgumentException("bad query")))
        )
        assertFalse(isTransientFailure(failed))
    }

    fun `test genuine failure is not a transient failure`() {
        assertFalse(isTransientFailure(OpenSearchException("query index missing")))
        assertFalse(isTransientFailure(IllegalStateException("boom")))
        assertFalse(isTransientFailure(IOException("disk gone")))
    }

    fun `test cancellation already converted to an AlertingException is a transient failure`() {
        // wrap() flattens the cause to Exception("<class name>: <msg>"), so the class name is all that is left.
        val converted = AlertingException.wrap(TaskCancelledException("cancelled task")) as Exception
        assertTrue(isTransientFailure(converted))
    }

    fun `test a cancellation on a later shard is still a transient failure`() {
        // Only the first shard failure is wired into the cause chain, so the scan over all of them matters.
        val failed = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            arrayOf(
                ShardSearchFailure(IllegalArgumentException("bad query")),
                ShardSearchFailure(TaskCancelledException("cancelled task with reason: heap usage exceeded"))
            )
        )
        assertTrue(isTransientFailure(failed))
    }

    fun `test closed index is a transient failure`() {
        // An operator can reopen a closed index, so the documents are worth holding for the next run
        // rather than abandoning.
        assertTrue(isTransientFailure(IndexClosedException(Index("some-index", "uuid"))))
    }

    fun `test missing index is a transient failure`() {
        assertTrue(isTransientFailure(IndexNotFoundException("some-index")))
    }

    fun `test a backpressure cancellation is a memory refusal`() {
        assertTrue(isMemoryRefusal(TaskCancelledException("cancelled task with reason: heap usage exceeded")))
        assertTrue(isMemoryRefusal(cancelledPercolateSearch(5000)))
    }

    fun `test a tripped circuit breaker is a memory refusal`() {
        val tripped = CircuitBreakingException("[parent] Data too large", 1024, 512, CircuitBreaker.Durability.TRANSIENT)
        assertTrue(isMemoryRefusal(tripped))
    }

    fun `test a cancelled shard read is a memory refusal`() {
        // What the shard read of a doc-level monitor throws when search backpressure cancels it.
        val failed = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            arrayOf(ShardSearchFailure(TaskCancelledException("cancelled task with reason: heap usage exceeded")))
        )
        assertTrue(isMemoryRefusal(failed))
    }

    fun `test a converted cancellation is a memory refusal`() {
        assertTrue(isMemoryRefusal(AlertingException.wrap(TaskCancelledException("cancelled task")) as Exception))
    }

    fun `test transient failures that do not depend on the search size are not memory refusals`() {
        // A smaller search does not help a full queue or a missing index, so they must not halve the batches.
        assertFalse(isMemoryRefusal(OpenSearchRejectedExecutionException("rejected")))
        assertFalse(isMemoryRefusal(IndexClosedException(Index("some-index", "uuid"))))
        assertFalse(isMemoryRefusal(IndexNotFoundException("some-index")))
        assertFalse(isMemoryRefusal(IllegalStateException("boom")))
    }

    fun `test closed query index is transient through the percolate search wrapper`() {
        // The shape that reaches the monitor when the detector query index is closed: the batch must be
        // deferred, not abandoned, so reopening the index does not cost the documents indexed meanwhile.
        val wrapped = IllegalStateException(
            "Monitor abc: Failed to run percolate search for sourceIndex [src] and queryIndex [q] for 1 document(s)",
            IndexClosedException(Index("q", "uuid"))
        )
        assertTrue(isTransientFailure(wrapped))
    }

    fun `test a query defect is not a transient failure`() {
        // Would fail identically on every run, so deferring it would stall the monitor forever.
        val defect = IllegalStateException(
            "Monitor abc: Failed to run percolate search for sourceIndex [src] and queryIndex [q] for 1 document(s)",
            IllegalArgumentException("failed to parse query")
        )
        assertFalse(isTransientFailure(defect))
    }

    fun `test transient classification terminates on a self-referencing cause`() {
        val looping = object : RuntimeException("looping") {
            override val cause: Throwable get() = this
        }
        assertFalse(isTransientFailure(looping))
    }

    fun `test rootCauseMessage names the real reason without a trace`() {
        // What the log line for a deferred batch has to carry: SearchPhaseExecutionException wires its
        // first shard failure into its cause chain, so this reaches the cancellation and its reason.
        val summary = rootCauseMessage(cancelledPercolateSearch(50000))

        assertEquals("TaskCancelledException: cancelled task with reason: heap usage exceeded", summary)
        assertFalse("Must not carry a stack trace", summary.contains("\n"))
    }

    fun `test rootCauseMessage unwraps to the deepest cause`() {
        val breaker = CircuitBreakingException("[parent] Data too large", 1024, 512, CircuitBreaker.Durability.TRANSIENT)
        val wrapped = IllegalStateException("percolate failed", RemoteTransportException("hop", breaker))

        assertEquals("CircuitBreakingException: [parent] Data too large", rootCauseMessage(wrapped))
    }

    fun `test rootCauseMessage terminates on a self-referencing cause`() {
        val looping = object : RuntimeException("looping") {
            override val cause: Throwable get() = this
        }
        assertEquals("looping", rootCauseMessage(looping).substringAfter(": "))
    }

    fun `test active response monitor never defaults to per execution`() {
        val monitor = randomDocumentLevelMonitor().copy(monitorType = Monitor.MonitorType.ACTIVE_RESPONSE_MONITOR.value)

        assertFalse(defaultToPerExecutionAction(50L, monitor, "trigger", 100, null))
        assertFalse(defaultToPerExecutionAction(50L, monitor, "trigger", 1, IOException("boom")))
    }

    fun `test document level monitor defaults to per execution above the cap or on error`() {
        val monitor = randomDocumentLevelMonitor()

        assertFalse(defaultToPerExecutionAction(50L, monitor, "trigger", 50, null))
        assertTrue(defaultToPerExecutionAction(50L, monitor, "trigger", 51, null))
        assertFalse(defaultToPerExecutionAction(-1L, monitor, "trigger", 1000, null))
        assertTrue(defaultToPerExecutionAction(50L, monitor, "trigger", 1, IOException("boom")))
    }

    fun `test active response monitor action without a policy defaults to per alert`() {
        val monitor = randomDocumentLevelMonitor().copy(monitorType = Monitor.MonitorType.ACTIVE_RESPONSE_MONITOR.value)
        val policy = randomAction().getActionExecutionPolicy(monitor)

        assertEquals(ActionExecutionPolicy.getDefaultConfigurationForDocumentLevelMonitor(), policy)
        assertTrue(policy!!.actionExecutionScope is PerAlertActionScope)
    }
}
