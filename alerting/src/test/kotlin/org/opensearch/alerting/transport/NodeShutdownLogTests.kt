/*
 * Copyright (C) 2026, Wazuh Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.transport

import com.carrotsearch.randomizedtesting.ThreadFilter
import com.carrotsearch.randomizedtesting.annotations.ThreadLeakFilters
import kotlinx.coroutines.runBlocking
import org.apache.logging.log4j.Level
import org.apache.logging.log4j.LogManager
import org.apache.logging.log4j.core.LogEvent
import org.junit.After
import org.junit.Before
import org.mockito.Mockito.mock
import org.mockito.invocation.InvocationOnMock
import org.opensearch.Version
import org.opensearch.action.DocWriteResponse
import org.opensearch.action.get.GetResponse
import org.opensearch.action.index.IndexResponse
import org.opensearch.action.support.ActionFilters
import org.opensearch.action.support.WriteRequest.RefreshPolicy
import org.opensearch.action.support.replication.ClusterStateCreationUtils
import org.opensearch.action.support.replication.ReplicationResponse.ShardInfo
import org.opensearch.alerting.MonitorMetadataService
import org.opensearch.alerting.core.JobRunner
import org.opensearch.alerting.core.JobSweeper
import org.opensearch.alerting.core.NodeShutdown
import org.opensearch.alerting.core.ScheduledJobIndices
import org.opensearch.alerting.core.lock.LockService
import org.opensearch.alerting.core.schedule.JobScheduler
import org.opensearch.alerting.core.settings.ScheduledJobSettings
import org.opensearch.alerting.randomQueryLevelMonitor
import org.opensearch.alerting.randomWorkflow
import org.opensearch.alerting.service.DeleteMonitorService
import org.opensearch.alerting.settings.AlertingSettings
import org.opensearch.alerting.settings.DestinationSettings
import org.opensearch.alerting.util.DocLevelMonitorQueries
import org.opensearch.alerting.util.IndexUtils
import org.opensearch.cluster.node.DiscoveryNode
import org.opensearch.cluster.service.ClusterService
import org.opensearch.common.lifecycle.AbstractLifecycleComponent
import org.opensearch.common.logging.Loggers
import org.opensearch.common.settings.ClusterSettings
import org.opensearch.common.settings.Setting
import org.opensearch.common.settings.Settings
import org.opensearch.commons.alerting.action.DeleteMonitorResponse
import org.opensearch.commons.alerting.action.IndexMonitorRequest
import org.opensearch.commons.alerting.action.IndexMonitorResponse
import org.opensearch.commons.alerting.action.IndexWorkflowRequest
import org.opensearch.commons.alerting.action.IndexWorkflowResponse
import org.opensearch.commons.alerting.model.ScheduledJob
import org.opensearch.core.action.ActionListener
import org.opensearch.core.common.io.stream.NamedWriteableRegistry
import org.opensearch.core.index.shard.ShardId
import org.opensearch.core.xcontent.NamedXContentRegistry
import org.opensearch.node.NodeClosedException
import org.opensearch.rest.RestRequest
import org.opensearch.test.ClusterServiceUtils
import org.opensearch.test.MockLogAppender
import org.opensearch.test.OpenSearchTestCase
import org.opensearch.threadpool.TestThreadPool
import org.opensearch.threadpool.ThreadPool
import org.opensearch.transport.TransportService
import org.opensearch.transport.client.AdminClient
import org.opensearch.transport.client.Client
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.TimeUnit

/**
 * Fails one request of the creation of a monitor or a workflow, of the deletion of a monitor and of the job sweep, with
 * the same exception while the node runs and while it stops (wazuh/wazuh-indexer#2249). A peer that leaves gives that
 * exception too, so only the stop of this node takes the failure out of the ERROR lines.
 *
 * Only the client is fake: the node stops the way a real one does, through the lifecycle of its cluster service.
 */
@ThreadLeakFilters(filters = [NodeShutdownLogTests.CoroutineThreads::class])
class NodeShutdownLogTests : OpenSearchTestCase() {

    /** The actions run in the shared coroutine dispatcher, whose idle threads outlive the test. */
    class CoroutineThreads : ThreadFilter {
        override fun reject(thread: Thread): Boolean = thread.name.startsWith("DefaultDispatcher-worker")
    }

    private lateinit var threadPool: ThreadPool
    private lateinit var clusterService: ClusterService

    /** The answer to each request, by the name of the client method. Anything not listed fails as a leaving node does. */
    private val answers = mutableMapOf<String, ArrayDeque<Any>>()
    private lateinit var client: Client

    private fun node() = DiscoveryNode("node", buildNewFakeTransportAddress(), Version.CURRENT)

    @Before
    fun startNode() {
        threadPool = TestThreadPool(testName)
        val settings = hashSetOf<Setting<*>>()
        settings.addAll(ClusterSettings.BUILT_IN_CLUSTER_SETTINGS)
        settings.addAll(
            listOf(
                AlertingSettings.ALERTING_MAX_MONITORS, AlertingSettings.MAX_TRIGGERS_PER_MONITOR, AlertingSettings.REQUEST_TIMEOUT,
                AlertingSettings.INDEX_TIMEOUT, AlertingSettings.MAX_ACTION_THROTTLE_VALUE, AlertingSettings.FILTER_BY_BACKEND_ROLES,
                DestinationSettings.ALLOW_LIST, ScheduledJobSettings.SWEEP_PERIOD, ScheduledJobSettings.SWEEPER_ENABLED,
                ScheduledJobSettings.SWEEP_BACKOFF_MILLIS, ScheduledJobSettings.SWEEP_BACKOFF_RETRY_COUNT,
                ScheduledJobSettings.SWEEP_PAGE_SIZE, ScheduledJobSettings.REQUEST_TIMEOUT
            )
        )
        clusterService = ClusterServiceUtils.createClusterService(threadPool, node(), ClusterSettings(Settings.EMPTY, settings))
        ClusterServiceUtils.setState(
            clusterService, ClusterStateCreationUtils.stateWithActivePrimary(ScheduledJob.SCHEDULED_JOBS_INDEX, true, 0)
        )
        IndexUtils.scheduledJobIndexUpdated()
        client = mock(Client::class.java) { invocation ->
            when {
                invocation.method.name == "threadPool" -> threadPool
                invocation.arguments.lastOrNull() is ActionListener<*> -> invocation.answer(next(invocation.method.name))
                // The sweep waits for the search instead of passing a listener.
                invocation.method.name == "search" -> throw next("search") as Exception
                else -> null
            }
        }
        NodeShutdown.watch(clusterService)
        MonitorMetadataService.initialize(client, clusterService, NamedXContentRegistry.EMPTY, Settings.EMPTY)
        DeleteMonitorService.initialize(client, LockService(client, clusterService))
    }

    /** The flag is JVM-wide: leaves a running node behind for the tests that follow. */
    @After
    fun forgetNode() {
        clusterService.close()
        NodeShutdown.watch(mock(ClusterService::class.java))
        ThreadPool.terminate(threadPool, 10, TimeUnit.SECONDS)
    }

    fun `test the level drops only once the node starts stopping and a new node starts anew`() {
        var whileStopping: Level? = null
        val component = object : AbstractLifecycleComponent() {
            override fun doStart() {}
            override fun doStop() {
                whileStopping = NodeShutdown.levelFor(Level.ERROR)
            }
            override fun doClose() {}
        }
        NodeShutdown.watch(component)
        component.start()
        assertEquals(Level.ERROR, NodeShutdown.levelFor(Level.ERROR))
        component.stop()
        assertEquals("the requests are cut during the stop", Level.DEBUG, whileStopping)
        NodeShutdown.watch(mock(ClusterService::class.java))
        assertEquals(Level.ERROR, NodeShutdown.levelFor(Level.ERROR))
    }

    fun `test a monitor whose metadata cannot be created`() = assertLevelFollowsTheNode(
        listOf(
            "failed to create metadata for monitor $ID. deleting monitor",
            "Failed to clean up monitor after monitor creation request partial failure"
        ),
        TransportIndexMonitorAction::class.java
    ) {
        answers["index"] = ArrayDeque(listOf(indexed()))
        createMonitor()
    }

    fun `test a monitor whose queries cannot be indexed`() = assertLevelFollowsTheNode(
        listOf(
            "failed to index doc level queries monitor $ID. deleting monitor",
            "Failed to clean up monitor after monitor creation request partial failure"
        ),
        TransportIndexMonitorAction::class.java
    ) {
        // The monitor and its metadata are stored, and the update of that metadata after the queries fails.
        answers["index"] = ArrayDeque(listOf(indexed(), indexed()))
        answers["get"] = ArrayDeque(listOf(mock(GetResponse::class.java)))
        createMonitor()
    }

    fun `test a workflow that cannot be indexed`() = assertLevelFollowsTheNode(
        listOf("Failed to index workflow"), TransportIndexWorkflowAction::class.java
    ) {
        val action = TransportIndexWorkflowAction(
            mock(TransportService::class.java), client, ActionFilters(emptySet()), ScheduledJobIndices(mock(AdminClient::class.java), clusterService),
            clusterService, Settings.EMPTY, NamedXContentRegistry.EMPTY, NamedWriteableRegistry(emptyList())
        )
        val request = IndexWorkflowRequest(
            "", 0, 0, RefreshPolicy.NONE, RestRequest.Method.POST, randomWorkflow(monitorIds = listOf("monitor"))
        )
        failureOf<IndexWorkflowResponse> { action.IndexWorkflowHandler(client, it, request, null).resolveUserAndStart() }
    }

    fun `test a monitor that cannot be deleted`() = assertLevelFollowsTheNode(
        listOf("Failed to delete monitor $ID"), TransportDeleteMonitorAction::class.java
    ) {
        val action = TransportDeleteMonitorAction(
            mock(TransportService::class.java), client, ActionFilters(emptySet()), clusterService, Settings.EMPTY,
            NamedXContentRegistry.EMPTY
        )
        failureOf<DeleteMonitorResponse> {
            runBlocking { action.DeleteMonitorHandler(client, it, null, ID).resolveUserAndStart(RefreshPolicy.NONE) }
        }
    }

    fun `test a job sweep that cannot search its shard`() = assertLevelFollowsTheNode(
        listOf("Aborting sweep of shard [${ScheduledJob.SCHEDULED_JOBS_INDEX}][0], will retry on next sweep cycle."),
        JobSweeper::class.java
    ) {
        val sweeper = JobSweeper(
            Settings.EMPTY, client, clusterService, threadPool, NamedXContentRegistry.EMPTY,
            JobScheduler(threadPool, mock(JobRunner::class.java)), listOf("monitor")
        )
        sweeper.afterStart()
        // Closing the sweeper lets the sweep already submitted finish.
        sweeper.beforeClose()
    }

    /**
     * Runs [block], which fails a request, with the node running and with the node stopping, and checks that [messages]
     * are the ERROR lines of [source] in the first case, and DEBUG lines in the second, with no ERROR or WARN left.
     */
    private fun assertLevelFollowsTheNode(messages: List<String>, source: Class<*>, block: () -> Unit) {
        val logger = LogManager.getLogger(source)
        val previousLevel = logger.level
        Loggers.setLevel(logger, Level.DEBUG)
        try {
            assertEquals(messages, logged(source, messages, block).filter { it.first == Level.ERROR }.map { it.second })

            clusterService.stop()

            val stopping = logged(source, messages, block)
            assertEquals(emptyList<String>(), stopping.filter { it.first.isMoreSpecificThan(Level.WARN) }.map { it.second })
            assertEquals(messages, stopping.filter { it.first == Level.DEBUG && it.second in messages }.map { it.second })
        } finally {
            Loggers.setLevel(logger, previousLevel)
        }
    }

    /** What [source] logs while [block] runs, once every one of [messages] is there, whatever its level. */
    private fun logged(source: Class<*>, messages: List<String>, block: () -> Unit): List<Pair<Level, String>> {
        answers.clear()
        val events = CopyOnWriteArrayList<Pair<Level, String>>()
        MockLogAppender.createForLoggers(LogManager.getLogger(source)).use { appender ->
            appender.addExpectation(object : MockLogAppender.LoggingExpectation {
                override fun match(event: LogEvent) {
                    events.add(event.level to event.message.formattedMessage)
                }

                override fun assertMatched() {}
            })
            block()
            assertBusy { assertTrue(events.toString(), events.map { it.second }.containsAll(messages)) }
        }
        return events
    }

    private fun createMonitor() {
        val action = TransportIndexMonitorAction(
            mock(TransportService::class.java), client, ActionFilters(emptySet()), ScheduledJobIndices(mock(AdminClient::class.java), clusterService),
            DocLevelMonitorQueries(client, clusterService), LockService(client, clusterService), clusterService, Settings.EMPTY,
            NamedXContentRegistry.EMPTY, NamedWriteableRegistry(emptyList())
        )
        val monitor = randomQueryLevelMonitor(inputs = emptyList(), triggers = emptyList())
        val request = IndexMonitorRequest("", 0, 0, RefreshPolicy.NONE, RestRequest.Method.POST, monitor)
        failureOf<IndexMonitorResponse> { action.IndexMonitorHandler(client, it, request, null, true).resolveUserAndStart() }
    }

    /** Waits for the failure that [call] gives its listener: the level of the line does not change the answer. */
    private fun <T> failureOf(call: (ActionListener<T>) -> Unit) {
        val failure = CompletableFuture<Exception?>()
        call(ActionListener.wrap({ failure.complete(null) }, { failure.complete(it) }))
        assertNotNull("the request did not fail", failure.get(30, TimeUnit.SECONDS))
    }

    private fun next(method: String): Any = answers[method]?.removeFirstOrNull() ?: NodeClosedException(node())

    private fun indexed(): IndexResponse {
        val response = IndexResponse(ShardId(ScheduledJob.SCHEDULED_JOBS_INDEX, "uuid", 0), ID, 0, 1, 1, true)
        response.shardInfo = ShardInfo(1, 1)
        assertEquals(DocWriteResponse.Result.CREATED, response.result)
        return response
    }

    /** Answers the action listener of a mocked client call. */
    private fun InvocationOnMock.answer(answer: Any): Any? {
        val listener = getArgument<ActionListener<Any>>(arguments.size - 1)
        if (answer is Exception) listener.onFailure(answer) else listener.onResponse(answer)
        return null
    }

    companion object {
        private const val ID = "monitor-id"
    }
}
