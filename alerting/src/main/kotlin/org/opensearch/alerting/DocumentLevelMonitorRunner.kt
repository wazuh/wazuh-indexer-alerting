/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting

import org.apache.logging.log4j.LogManager
import org.opensearch.ExceptionsHelper
import org.opensearch.Version
import org.opensearch.action.ActionListenerResponseHandler
import org.opensearch.action.get.GetRequest
import org.opensearch.action.get.GetResponse
import org.opensearch.action.support.GroupedActionListener
import org.opensearch.alerting.opensearchapi.suspendUntil
import org.opensearch.alerting.util.IndexUtils
import org.opensearch.alerting.util.ScheduledJobUtils
import org.opensearch.alerting.util.docLevelQueriesChanged
import org.opensearch.alerting.util.isNodeUnavailableFailure
import org.opensearch.alerting.util.mergeRunCheckpoints
import org.opensearch.alerting.util.queryInputs
import org.opensearch.cluster.metadata.IndexMetadata
import org.opensearch.cluster.node.DiscoveryNode
import org.opensearch.cluster.routing.ShardRouting
import org.opensearch.cluster.service.ClusterService
import org.opensearch.commons.alerting.action.DocLevelMonitorFanOutAction
import org.opensearch.commons.alerting.action.DocLevelMonitorFanOutRequest
import org.opensearch.commons.alerting.action.DocLevelMonitorFanOutResponse
import org.opensearch.commons.alerting.model.ActionRunResult
import org.opensearch.commons.alerting.model.DocLevelMonitorInput
import org.opensearch.commons.alerting.model.DocLevelQuery
import org.opensearch.commons.alerting.model.DocumentLevelTriggerRunResult
import org.opensearch.commons.alerting.model.IndexExecutionContext
import org.opensearch.commons.alerting.model.InputRunResults
import org.opensearch.commons.alerting.model.Monitor
import org.opensearch.commons.alerting.model.MonitorMetadata
import org.opensearch.commons.alerting.model.MonitorRunResult
import org.opensearch.commons.alerting.model.ScheduledJob
import org.opensearch.commons.alerting.model.WorkflowRunContext
import org.opensearch.commons.alerting.util.AlertingException
import org.opensearch.core.action.ActionListener
import org.opensearch.core.common.breaker.CircuitBreakingException
import org.opensearch.core.common.io.stream.Writeable
import org.opensearch.core.rest.RestStatus
import org.opensearch.index.IndexNotFoundException
import org.opensearch.node.NodeClosedException
import org.opensearch.transport.ActionNotFoundTransportException
import org.opensearch.transport.ConnectTransportException
import org.opensearch.transport.ReceiveTimeoutTransportException
import org.opensearch.transport.RemoteTransportException
import org.opensearch.transport.TransportException
import org.opensearch.transport.TransportRequestOptions
import org.opensearch.transport.TransportService
import java.io.IOException
import java.time.Instant
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine
import kotlin.math.max

/** How many times a run tries to store its checkpoint before failing. */
private const val MAX_CHECKPOINT_WRITE_ATTEMPTS = 3

open class DocumentLevelMonitorRunner : MonitorRunner() {
    private val logger = LogManager.getLogger(javaClass)
    private var totalTimeTakenStat = 0L

    override suspend fun runMonitor(
        monitor: Monitor,
        monitorCtx: MonitorRunnerExecutionContext,
        periodStart: Instant,
        periodEnd: Instant,
        dryrun: Boolean,
        workflowRunContext: WorkflowRunContext?,
        executionId: String,
        transportService: TransportService
    ): MonitorRunResult<DocumentLevelTriggerRunResult> {
        logger.debug("Document-level-monitor is running ...")
        val startTime = System.currentTimeMillis()
        val isTempMonitor = dryrun || monitor.id == Monitor.NO_ID
        var monitorResult = MonitorRunResult<DocumentLevelTriggerRunResult>(monitor.name, periodStart, periodEnd)
        monitorCtx.findingsToTriggeredQueries = mutableMapOf()

        try {
            monitorCtx.alertIndices!!.createOrUpdateAlertIndex(monitor.dataSources)
            monitorCtx.alertIndices!!.createOrUpdateInitialAlertHistoryIndex(monitor.dataSources)
            monitorCtx.alertIndices!!.createOrUpdateInitialFindingHistoryIndex(monitor.dataSources)
        } catch (e: Exception) {
            val id = if (monitor.id.trim().isEmpty()) "_na_" else monitor.id
            val unwrappedException = ExceptionsHelper.unwrapCause(e)
            if (unwrappedException is IllegalArgumentException && unwrappedException.message?.contains("Limit of total fields") == true) {
                val errorMessage =
                    "Monitor [$id] can't process index [$monitor.dataSources] due to field mapping limit"
                logger.error("Exception: ${unwrappedException.message}")
                monitorResult = monitorResult.copy(error = AlertingException(errorMessage, RestStatus.INTERNAL_SERVER_ERROR, e))
            } else if (isNodeUnavailableFailure(e)) {
                // The node is shutting down or a peer has gone away: the run is abandoned, not failed.
                logger.debug("Skipped setting up alerts and findings indices for monitor $id: node is closing", e)
                monitorResult = monitorResult.copy(error = AlertingException.wrap(e))
            } else {
                logger.error("Error setting up alerts and findings indices for monitor: $id", e)
                monitorResult = monitorResult.copy(error = AlertingException.wrap(e))
            }
        }
        try {
            validate(monitor)
        } catch (e: Exception) {
            logger.error("Failed to start Document-level-monitor. Error: ${e.message}")
            monitorResult = monitorResult.copy(error = AlertingException.wrap(e))
        }

        var (monitorMetadata, _) = MonitorMetadataService.getOrCreateMetadata(
            monitor = monitor,
            createWithRunContext = false,
            skipIndex = isTempMonitor,
            workflowRunContext?.workflowMetadataId
        )

        val docLevelMonitorInput = monitor.inputs[0] as DocLevelMonitorInput

        val queries: List<DocLevelQuery> = docLevelMonitorInput.queries

        val lastRunContext = if (monitorMetadata.lastRunContext.isNullOrEmpty()) mutableMapOf()
        else monitorMetadata.lastRunContext.toMutableMap() as MutableMap<String, MutableMap<String, Any>>

        val updatedLastRunContext = lastRunContext.toMutableMap()

        try {
            // Resolve all passed indices to concrete indices
            val allConcreteIndices = IndexUtils.resolveAllIndices(
                docLevelMonitorInput.indices,
                monitorCtx.clusterService!!,
                monitorCtx.indexNameExpressionResolver!!
            )
            if (allConcreteIndices.isEmpty()) {
                logger.error("indices not found-${docLevelMonitorInput.indices.joinToString(",")}")
                throw IndexNotFoundException(docLevelMonitorInput.indices.joinToString(","))
            }

            monitorCtx.docLevelMonitorQueries!!.initDocLevelQueryIndex(monitor.dataSources)
            monitorCtx.docLevelMonitorQueries!!.indexDocLevelQueries(
                monitor = monitor,
                monitorId = monitor.id,
                monitorMetadata,
                indexTimeout = monitorCtx.indexTimeout!!,
                // Wazuh: a scheduled run keeps the queries indexed by a previous run while they are current. A dry
                // run or a temporary monitor has its queries deleted at the end, so it always indexes them.
                reuseIndexedQueries = !isTempMonitor
            )

            // cleanup old indices that are not monitored anymore from the same monitor
            val runContextKeys = updatedLastRunContext.keys.toMutableSet()
            for (ind in runContextKeys) {
                if (!allConcreteIndices.contains(ind)) {
                    updatedLastRunContext.remove(ind)
                }
            }

            // Map of document ids per index when monitor is workflow delegate and has chained findings
            val matchingDocIdsPerIndex = workflowRunContext?.matchingDocIdsPerIndex
            val findingIdsForMatchingDocIds = if (workflowRunContext?.findingIds != null) {
                workflowRunContext.findingIds
            } else {
                listOf()
            }

            val concreteIndicesSeenSoFar = mutableListOf<String>()
            val updatedIndexNames = mutableListOf<String>()
            val docLevelMonitorFanOutResponses: MutableList<DocLevelMonitorFanOutResponse> = mutableListOf()
            docLevelMonitorInput.indices.forEach { indexName ->
                var concreteIndices = IndexUtils.resolveAllIndices(
                    listOf(indexName),
                    monitorCtx.clusterService!!,
                    monitorCtx.indexNameExpressionResolver!!
                )
                var lastWriteIndex: String? = null
                if (IndexUtils.isAlias(indexName, monitorCtx.clusterService!!.state()) ||
                    IndexUtils.isDataStream(indexName, monitorCtx.clusterService!!.state())
                ) {
                    lastWriteIndex = concreteIndices.find { lastRunContext.containsKey(it) }
                    if (lastWriteIndex != null) {
                        val lastWriteIndexCreationDate =
                            IndexUtils.getCreationDateForIndex(lastWriteIndex, monitorCtx.clusterService!!.state())
                        concreteIndices = IndexUtils.getNewestIndicesByCreationDate(
                            concreteIndices,
                            monitorCtx.clusterService!!.state(),
                            lastWriteIndexCreationDate
                        )
                    }
                }
                concreteIndicesSeenSoFar.addAll(concreteIndices)
                val updatedIndexName = indexName.replace("*", "_")
                updatedIndexNames.add(updatedIndexName)
                val conflictingFields = monitorCtx.docLevelMonitorQueries!!.getAllConflictingFields(
                    monitorCtx.clusterService!!.state(),
                    concreteIndices,
                    queries
                )

                concreteIndices.forEach { concreteIndexName ->
                    // Prepare lastRunContext for each index
                    val indexLastRunContext = lastRunContext.getOrPut(concreteIndexName) {
                        val isIndexCreatedRecently = createdRecently(
                            monitor,
                            periodStart,
                            periodEnd,
                            monitorCtx.clusterService!!.state().metadata.index(concreteIndexName)
                        )
                        MonitorMetadataService.createRunContextForIndex(concreteIndexName, isIndexCreatedRecently)
                    }
                    val shardCount: Int = getShardsCount(monitorCtx.clusterService!!, concreteIndexName)
                    // Prepare updatedLastRunContext for each index
                    val indexUpdatedRunContext = initializeNewLastRunContext(
                        indexLastRunContext.toMutableMap(),
                        concreteIndexName,
                        shardCount
                    ) as MutableMap<String, Any>
                    if (IndexUtils.isAlias(indexName, monitorCtx.clusterService!!.state()) ||
                        IndexUtils.isDataStream(indexName, monitorCtx.clusterService!!.state())
                    ) {
                        if (concreteIndexName == IndexUtils.getWriteIndex(
                                indexName,
                                monitorCtx.clusterService!!.state()
                            )
                        ) {
                            updatedLastRunContext.remove(lastWriteIndex)
                            updatedLastRunContext[concreteIndexName] = indexUpdatedRunContext
                        }
                    } else {
                        updatedLastRunContext[concreteIndexName] = indexUpdatedRunContext
                    }

                    val count: Int = indexLastRunContext["shards_count"] as Int
                    for (i: Int in 0 until count) {
                        val shard = i.toString()

                        // update lastRunContext if its a temp monitor as we only want to view the last bit of data then
                        // TODO: If dryrun, we should make it so we limit the search as this could still potentially give us lots of data
                        if (isTempMonitor) {
                            indexLastRunContext[shard] = if (indexLastRunContext.containsKey(shard)) {
                                if (indexLastRunContext[shard] is Long) {
                                    max(-1L, indexUpdatedRunContext[shard] as Long - 10L)
                                } else if (indexLastRunContext[shard] is Int) {
                                    max(-1L, (indexUpdatedRunContext[shard] as Int).toLong() - 10L)
                                } else -1L
                            } else {
                                -1L
                            }
                        }
                    }
                    val indexExecutionContext = IndexExecutionContext(
                        queries,
                        indexLastRunContext,
                        indexUpdatedRunContext,
                        updatedIndexName,
                        concreteIndexName,
                        updatedIndexNames,
                        concreteIndices,
                        conflictingFields.toList(),
                        matchingDocIdsPerIndex?.get(concreteIndexName),
                        findingIdsForMatchingDocIds
                    )

                    val shards = mutableSetOf<String>()
                    shards.addAll(indexUpdatedRunContext.keys)
                    shards.remove("index")
                    shards.remove("shards_count")

                    /**
                     * if fanout flag is disabled and force assign all shards to local node
                     * thus effectively making the fan-out a single node operation.
                     * This is done to avoid de-dupe Alerts generated by Aggregation Sigma Rules
                     **/
                    val clusterService = monitorCtx.clusterService!!
                    val localNode = clusterService.localNode()
                    val nodeMap: Map<String, DiscoveryNode> = if (docLevelMonitorInput?.fanoutEnabled == true) {
                        getNodes(monitorCtx)
                    } else {
                        logger.debug("Fan-out is disabled for chained findings monitor ${monitor.id}")
                        mapOf(localNode.id to localNode)
                    }

                    val nodeShardAssignments = distributeShards(
                        monitorCtx.totalNodesFanOut,
                        nodeMap.keys.toList(),
                        shards.toList(),
                        monitorCtx.clusterService!!.state().metadata.index(concreteIndexName).index
                    )

                    val responses: Collection<DocLevelMonitorFanOutResponse> = suspendCoroutine { cont ->
                        val listener = GroupedActionListener(
                            object : ActionListener<Collection<DocLevelMonitorFanOutResponse>> {
                                override fun onResponse(response: Collection<DocLevelMonitorFanOutResponse>) {
                                    cont.resume(response)
                                }

                                override fun onFailure(e: Exception) {
                                    if (e.cause is Exception)
                                        cont.resumeWithException(e.cause as Exception)
                                    else
                                        cont.resumeWithException(e)
                                }
                            },
                            nodeShardAssignments.size
                        )
                        val responseReader = Writeable.Reader {
                            DocLevelMonitorFanOutResponse(it)
                        }
                        for (node in nodeMap) {
                            if (nodeShardAssignments.containsKey(node.key)) {
                                val docLevelMonitorFanOutRequest = DocLevelMonitorFanOutRequest(
                                    monitor,
                                    dryrun,
                                    monitorMetadata,
                                    executionId,
                                    indexExecutionContext,
                                    nodeShardAssignments[node.key]!!.toList(),
                                    concreteIndicesSeenSoFar,
                                    workflowRunContext
                                )

                                transportService.sendRequest(
                                    node.value,
                                    DocLevelMonitorFanOutAction.NAME,
                                    docLevelMonitorFanOutRequest,
                                    TransportRequestOptions
                                        .builder()
                                        .withTimeout(monitorCtx.docLevelMonitorExecutionMaxDuration)
                                        .build(),
                                    object : ActionListenerResponseHandler<DocLevelMonitorFanOutResponse>(
                                        listener,
                                        responseReader
                                    ) {
                                        override fun handleException(e: TransportException) {
                                            if (
                                                e is ReceiveTimeoutTransportException
                                            ) {
                                                logger.warn(
                                                    "fan_out timed out in node ${localNode.id} for doc level monitor ${monitor.id}," +
                                                        " attempting to collect partial results from other nodes. ExecutionId: $executionId"
                                                )
                                                listener.onResponse(
                                                    DocLevelMonitorFanOutResponse(
                                                        localNode.id,
                                                        executionId,
                                                        monitor.id,
                                                        mutableMapOf()
                                                    )
                                                )
                                                return
                                            }
                                            val cause = e.unwrapCause()
                                            if (cause is ConnectTransportException ||
                                                (
                                                    e is RemoteTransportException &&
                                                        (
                                                            cause is NodeClosedException ||
                                                                cause is CircuitBreakingException ||
                                                                cause is ActionNotFoundTransportException
                                                            )
                                                    )
                                            ) {
                                                val localNode = monitorCtx.clusterService!!.localNode()
                                                // retry in local node
                                                transportService.sendRequest(
                                                    localNode,
                                                    DocLevelMonitorFanOutAction.NAME,
                                                    docLevelMonitorFanOutRequest,
                                                    TransportRequestOptions
                                                        .builder()
                                                        .withTimeout(monitorCtx.docLevelMonitorExecutionMaxDuration)
                                                        .build(),
                                                    object :
                                                        ActionListenerResponseHandler<DocLevelMonitorFanOutResponse>(
                                                            listener,
                                                            responseReader
                                                        ) {
                                                        override fun handleException(e: TransportException) {
                                                            if (isNodeUnavailableFailure(e)) {
                                                                // The node is shutting down: the run is abandoned, not failed.
                                                                logger.debug(
                                                                    "Fan out retry in node ${localNode.id} did not complete: node is closing",
                                                                    e
                                                                )
                                                            } else {
                                                                logger.error("Fan out retry failed in node ${localNode.id}", e)
                                                            }
                                                            listener.onResponse(
                                                                DocLevelMonitorFanOutResponse(
                                                                    "",
                                                                    "",
                                                                    "",
                                                                    mutableMapOf(),
                                                                    exception = if (e.cause is AlertingException) {
                                                                        e.cause as AlertingException
                                                                    } else {
                                                                        AlertingException.wrap(e) as AlertingException
                                                                    }
                                                                )
                                                            )
                                                        }

                                                        override fun handleResponse(response: DocLevelMonitorFanOutResponse) {
                                                            listener.onResponse(response)
                                                        }
                                                    }
                                                )
                                            } else {
                                                if (isNodeUnavailableFailure(e)) {
                                                    // The node is shutting down or a peer has gone away: the run is abandoned, not failed.
                                                    logger.debug("Fan out in node ${node.key} did not complete: node is closing", e)
                                                } else {
                                                    logger.error("Fan out failed in node ${node.key}", e)
                                                }
                                                listener.onResponse(
                                                    DocLevelMonitorFanOutResponse(
                                                        "",
                                                        "",
                                                        "",
                                                        mutableMapOf(),
                                                        exception = if (e.cause is AlertingException) {
                                                            e.cause as AlertingException
                                                        } else {
                                                            AlertingException.wrap(e) as AlertingException
                                                        }
                                                    )
                                                )
                                            }
                                        }

                                        override fun handleResponse(response: DocLevelMonitorFanOutResponse) {
                                            listener.onResponse(response)
                                        }
                                    }
                                )
                            }
                        }
                    }
                    docLevelMonitorFanOutResponses.addAll(responses)
                }
            }

            val isFanOutSuccessful = checkAndThrowExceptionIfAllFanOutsFailed(docLevelMonitorFanOutResponses)
            if (isFanOutSuccessful != null) {
                throw isFanOutSuccessful
            }
            updateLastRunContextFromFanOutResponses(docLevelMonitorFanOutResponses, updatedLastRunContext)
            val triggerResults = buildTriggerResults(docLevelMonitorFanOutResponses)
            val inputRunResults = buildInputRunResults(docLevelMonitorFanOutResponses)
            if (!isTempMonitor) {
                // Each reason to discard the checkpoint is reported where it is known, at the level
                // it warrants. Only this run's own write is left to decide here.
                if (!shouldDiscardCheckpoint(monitor, monitorCtx)) {
                    upsertRunCheckpoint(monitor, monitorMetadata, updatedLastRunContext, workflowRunContext)
                }
            } else {
                // Clean up any queries created by the dry run monitor
                monitorCtx.docLevelMonitorQueries!!.deleteDocLevelQueriesOnDryRun(monitorMetadata)
            }

            // TODO: Update the Document as part of the Trigger and return back the trigger action result
            return monitorResult.copy(triggerResults = triggerResults, inputResults = inputRunResults)
        } catch (e: Exception) {
            val errorMessage = ExceptionsHelper.detailedMessage(e)
            if (isNodeUnavailableFailure(e)) {
                // The node is shutting down or a peer has gone away: the run is abandoned, not failed, so it gets
                // no error alert. Writing one would fail on a closing node anyway.
                logger.debug("Document-level-monitor ${monitor.name} run did not complete: node is closing", e)
            } else {
                if (false == dryrun) {
                    monitorCtx.alertService!!.upsertMonitorErrorAlert(monitor, errorMessage, executionId, workflowRunContext)
                }
                logger.error("Failed running Document-level-monitor ${monitor.name}", e)
            }
            val alertingException = AlertingException(
                errorMessage,
                RestStatus.INTERNAL_SERVER_ERROR,
                e
            )
            return monitorResult.copy(error = alertingException, inputResults = InputRunResults(emptyList(), alertingException))
        } finally {
            val endTime = System.currentTimeMillis()
            totalTimeTakenStat = endTime - startTime
            logger.debug(
                "Monitor {} Time spent on monitor run: {}",
                monitor.id,
                totalTimeTakenStat
            )
        }
    }

    /**
     * Re-reads the monitor and returns true if this run's checkpoint must be dropped: its queries
     * changed, the monitor is gone, or it could not be read at all, which reprocesses rather than
     * risk losing documents. Each case is logged here, where the reason is known.
     */
    private suspend fun shouldDiscardCheckpoint(monitor: Monitor, monitorCtx: MonitorRunnerExecutionContext): Boolean {
        return try {
            val getRequest = GetRequest(ScheduledJob.SCHEDULED_JOBS_INDEX, monitor.id).routing(monitor.id)
            val getResponse: GetResponse = monitorCtx.client!!.suspendUntil { get(getRequest, it) }
            if (!getResponse.isExists) {
                logger.warn("Monitor ${monitor.name} (${monitor.id}): no longer in the job index. Discarding this run's checkpoint.")
                return true
            }
            val currentMonitor =
                ScheduledJobUtils.parseMonitorFromScheduledJobDocSource(monitorCtx.xContentRegistry!!, getResponse)
            val changed = docLevelQueriesChanged(monitor, currentMonitor)
            if (changed) {
                // The designed outcome of an update landing inside a run: nothing is lost, the next
                // run reprocesses the documents against the new queries.
                logger.info(
                    "Monitor {} ({}): its queries were replaced while this run was in flight " +
                        "(queries or indices changed: {}, data sources changed: {}). " +
                        "Discarding the run's checkpoint so the next run reprocesses the same documents.",
                    monitor.name,
                    monitor.id,
                    monitor.queryInputs() != currentMonitor.queryInputs(),
                    monitor.dataSources != currentMonitor.dataSources
                )
            }
            changed
        } catch (e: Exception) {
            val message = "Monitor ${monitor.name} (${monitor.id}): could not re-read the monitor to check whether its " +
                "queries changed. Discarding this run's checkpoint."
            if (isNodeUnavailableFailure(e)) {
                // The node is shutting down or a peer has gone away: expected during a restart.
                logger.debug(message, e)
            } else {
                logger.warn(message, e)
            }
            true
        }
    }

    /**
     * Stores this run's checkpoint. If another writer updated the metadata in the meantime, re-reads
     * it, merges the checkpoint into it and retries instead of failing the run.
     */
    private suspend fun upsertRunCheckpoint(
        monitor: Monitor,
        readMetadata: MonitorMetadata,
        updatedLastRunContext: MutableMap<String, MutableMap<String, Any>>,
        workflowRunContext: WorkflowRunContext?,
    ) {
        var metadata = readMetadata.copy(lastRunContext = updatedLastRunContext)
        for (attempt in 1..MAX_CHECKPOINT_WRITE_ATTEMPTS) {
            if (MonitorMetadataService.upsertMetadataUnlessConflicting(metadata) != null) {
                return
            }
            if (attempt == MAX_CHECKPOINT_WRITE_ATTEMPTS) {
                break
            }
            val current = MonitorMetadataService.getMetadata(monitor, workflowRunContext?.workflowMetadataId)
            if (current == null) {
                val reason = "Monitor ${monitor.name} (${monitor.id}): could not store the run's checkpoint, " +
                    "its metadata document no longer exists"
                throw AlertingException(reason, RestStatus.NOT_FOUND, IllegalStateException(reason))
            }
            // Keep the other writer's query index mapping, adding only the source indices this run registered.
            // Always from the run's own mapping, so a later attempt does not restore entries of an earlier one.
            val mergedQueryIndexMapping = LinkedHashMap(current.sourceToQueryIndexMapping)
            readMetadata.sourceToQueryIndexMapping.forEach { (sourceIndex, queryIndex) ->
                mergedQueryIndexMapping.putIfAbsent(sourceIndex, queryIndex)
            }
            metadata = current.copy(
                lastRunContext = mergeRunCheckpoints(readMetadata.lastRunContext, updatedLastRunContext, current.lastRunContext),
                sourceToQueryIndexMapping = mergedQueryIndexMapping
            )
            logger.debug(
                "Monitor {} ({}): metadata moved under this run, merging and retrying the checkpoint write ({}/{})",
                monitor.name,
                monitor.id,
                attempt,
                MAX_CHECKPOINT_WRITE_ATTEMPTS
            )
        }
        val reason = "Monitor ${monitor.name} (${monitor.id}): could not store the run's checkpoint, the metadata document " +
            "kept changing after $MAX_CHECKPOINT_WRITE_ATTEMPTS attempts"
        throw AlertingException(reason, RestStatus.CONFLICT, IllegalStateException(reason))
    }

    private fun updateLastRunContextFromFanOutResponses(
        docLevelMonitorFanOutResponses: MutableList<DocLevelMonitorFanOutResponse>,
        updatedLastRunContext: MutableMap<String, MutableMap<String, Any>>,
    ) {

        // Prepare updatedLastRunContext for each index
        for (indexName in updatedLastRunContext.keys) {
            for (fanOutResponse in docLevelMonitorFanOutResponses) {
                if (fanOutResponse.exception == null) {
                    // fanOutResponse.lastRunContexts //updatedContexts for relevant shards
                    val indexLastRunContext = updatedLastRunContext[indexName] as MutableMap<String, Any>

                    if (fanOutResponse.lastRunContexts.contains("index") && fanOutResponse.lastRunContexts["index"] == indexName) {
                        fanOutResponse.lastRunContexts.keys.forEach {

                            val seq_no = fanOutResponse.lastRunContexts[it].toString().toLongOrNull()
                            if (
                                it != "shards_count" &&
                                it != "index" &&
                                seq_no != null &&
                                seq_no >= 0
                            ) {
                                indexLastRunContext[it] = seq_no
                            }
                        }
                    }
                }
            }
        }
    }

    private fun checkAndThrowExceptionIfAllFanOutsFailed(
        docLevelMonitorFanOutResponses: MutableList<DocLevelMonitorFanOutResponse>
    ): AlertingException? {
        val exceptions = mutableListOf<AlertingException>()
        for (res in docLevelMonitorFanOutResponses) {
            if (res.exception == null) {
                return null
            } else {
                exceptions.add(res.exception!!)
            }
        }
        return AlertingException.merge(*exceptions.toTypedArray())
    }

    private fun buildTriggerResults(
        docLevelMonitorFanOutResponses: MutableList<DocLevelMonitorFanOutResponse>,
    ): MutableMap<String, DocumentLevelTriggerRunResult> {
        val triggerResults = mutableMapOf<String, DocumentLevelTriggerRunResult>()
        val triggerErrorMap = mutableMapOf<String, MutableList<AlertingException>>()
        for (res in docLevelMonitorFanOutResponses) {
            if (res.exception == null) {
                for (triggerId in res.triggerResults.keys) {
                    val documentLevelTriggerRunResult = res.triggerResults[triggerId]
                    if (documentLevelTriggerRunResult != null) {
                        if (false == triggerResults.contains(triggerId)) {
                            triggerResults[triggerId] = documentLevelTriggerRunResult
                            triggerErrorMap[triggerId] = if (documentLevelTriggerRunResult.error != null) {
                                val error = if (documentLevelTriggerRunResult.error is AlertingException) {
                                    documentLevelTriggerRunResult.error as AlertingException
                                } else {
                                    AlertingException.wrap(documentLevelTriggerRunResult.error!!) as AlertingException
                                }
                                mutableListOf(error)
                            } else {
                                mutableListOf()
                            }
                        } else {
                            val currVal = triggerResults[triggerId]
                            val newTriggeredDocs = mutableListOf<String>()
                            newTriggeredDocs.addAll(currVal!!.triggeredDocs)
                            newTriggeredDocs.addAll(documentLevelTriggerRunResult.triggeredDocs)
                            val newActionResults = mutableMapOf<String, MutableMap<String, ActionRunResult>>()
                            newActionResults.putAll(currVal.actionResultsMap)
                            newActionResults.putAll(documentLevelTriggerRunResult.actionResultsMap)
                            triggerResults[triggerId] = currVal.copy(
                                triggeredDocs = newTriggeredDocs,
                                actionResultsMap = newActionResults
                            )

                            if (documentLevelTriggerRunResult.error != null) {
                                triggerErrorMap[triggerId]!!.add(documentLevelTriggerRunResult.error as AlertingException)
                            }
                        }
                    }
                }
            }
        }

        triggerErrorMap.forEach { triggerId, errorList ->
            if (errorList.isNotEmpty()) {
                triggerResults[triggerId]!!.error = AlertingException.merge(*errorList.toTypedArray())
            }
        }
        return triggerResults
    }

    private fun buildInputRunResults(docLevelMonitorFanOutResponses: MutableList<DocLevelMonitorFanOutResponse>): InputRunResults {
        val inputRunResults = mutableMapOf<String, MutableSet<String>>()
        val errors: MutableList<AlertingException> = mutableListOf()
        for (response in docLevelMonitorFanOutResponses) {
            if (response.exception == null) {
                if (response.inputResults.error != null) {
                    if (response.inputResults.error is AlertingException) {
                        errors.add(response.inputResults.error as AlertingException)
                    } else {
                        errors.add(AlertingException.wrap(response.inputResults.error as Exception) as AlertingException)
                    }
                }
                val partialResult = response.inputResults.results
                for (result in partialResult) {
                    for (id in result.keys) {
                        inputRunResults.getOrPut(id) { mutableSetOf() }.addAll(result[id] as Collection<String>)
                    }
                }
            }
        }
        return InputRunResults(listOf(inputRunResults), if (!errors.isEmpty()) AlertingException.merge(*errors.toTypedArray()) else null)
    }

    private fun validate(monitor: Monitor) {
        if (monitor.inputs.size > 1) {
            throw IOException("Only one input is supported with document-level-monitor.")
        }

        if (monitor.inputs[0].name() != DocLevelMonitorInput.DOC_LEVEL_INPUT_FIELD) {
            throw IOException("Invalid input with document-level-monitor.")
        }

        if ((monitor.inputs[0] as DocLevelMonitorInput).indices.isEmpty()) {
            throw IllegalArgumentException("DocLevelMonitorInput has no indices")
        }
    }

    // Checks if the index was created from the last execution run or when the monitor was last updated to ensure that
    // new index is monitored from the beginning of that index
    private fun createdRecently(
        monitor: Monitor,
        periodStart: Instant,
        periodEnd: Instant,
        indexMetadata: IndexMetadata
    ): Boolean {
        val lastExecutionTime = if (periodStart == periodEnd) monitor.lastUpdateTime else periodStart
        val indexCreationDate = indexMetadata.settings.get("index.creation_date")?.toLong() ?: 0L
        return indexCreationDate > lastExecutionTime.toEpochMilli()
    }

    private fun getShardsCount(clusterService: ClusterService, index: String): Int {
        val allShards: List<ShardRouting> = clusterService!!.state().routingTable().allShards(index)
        return allShards.filter { it.primary() }.size
    }

    private fun getNodes(monitorCtx: MonitorRunnerExecutionContext): Map<String, DiscoveryNode> {
        return monitorCtx.clusterService!!.state().nodes.dataNodes.filter { it.value.version >= Version.CURRENT }
    }
}
