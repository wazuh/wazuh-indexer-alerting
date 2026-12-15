/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.util

import org.apache.logging.log4j.LogManager
import org.opensearch.ExceptionsHelper
import org.opensearch.OpenSearchException
import org.opensearch.action.search.SearchPhaseExecutionException
import org.opensearch.alerting.AlertService
import org.opensearch.alerting.MonitorRunnerService
import org.opensearch.alerting.model.AlertContext
import org.opensearch.alerting.model.destination.Destination
import org.opensearch.alerting.script.BucketLevelTriggerExecutionContext
import org.opensearch.alerting.script.DocumentLevelTriggerExecutionContext
import org.opensearch.alerting.settings.DestinationSettings
import org.opensearch.cluster.service.ClusterService
import org.opensearch.common.settings.Settings
import org.opensearch.common.util.concurrent.ThreadContext
import org.opensearch.common.xcontent.LoggingDeprecationHandler
import org.opensearch.common.xcontent.XContentFactory
import org.opensearch.common.xcontent.XContentHelper
import org.opensearch.common.xcontent.XContentType
import org.opensearch.commons.alerting.model.AggregationResultBucket
import org.opensearch.commons.alerting.model.BucketLevelTrigger
import org.opensearch.commons.alerting.model.BucketLevelTriggerRunResult
import org.opensearch.commons.alerting.model.DocLevelMonitorInput
import org.opensearch.commons.alerting.model.DocumentLevelTrigger
import org.opensearch.commons.alerting.model.Monitor
import org.opensearch.commons.alerting.model.MonitorMetadata
import org.opensearch.commons.alerting.model.ScheduledJob
import org.opensearch.commons.alerting.model.Trigger
import org.opensearch.commons.alerting.model.action.Action
import org.opensearch.commons.alerting.model.action.ActionExecutionPolicy
import org.opensearch.commons.alerting.model.action.ActionExecutionScope
import org.opensearch.commons.alerting.util.AlertingException
import org.opensearch.commons.alerting.util.isBucketLevelMonitor
import org.opensearch.commons.alerting.util.isMonitorOfStandardType
import org.opensearch.core.common.breaker.CircuitBreakingException
import org.opensearch.core.common.bytes.BytesReference
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException
import org.opensearch.core.rest.RestStatus
import org.opensearch.core.tasks.TaskCancelledException
import org.opensearch.core.xcontent.NamedXContentRegistry
import org.opensearch.core.xcontent.ToXContent
import org.opensearch.index.IndexNotFoundException
import org.opensearch.indices.IndexClosedException
import org.opensearch.node.NodeClosedException
import org.opensearch.script.Script
import org.opensearch.transport.NodeNotConnectedException
import java.util.Locale
import kotlin.math.max

private val logger = LogManager.getLogger("AlertingUtils")

val MAX_SEARCH_SIZE = 10000

/**
 * RFC 5322 compliant pattern matching: https://www.ietf.org/rfc/rfc5322.txt
 * Regex was based off of this post: https://stackoverflow.com/a/201378
 */
fun isValidEmail(email: String): Boolean {
    val validEmailPattern = Regex(
        "(?:[a-z0-9!#\$%&'*+\\/=?^_`{|}~-]+(?:\\.[a-z0-9!#\$%&'*+\\/=?^_`{|}~-]+)*" +
            "|\"(?:[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x21\\x23-\\x5b\\x5d-\\x7f]|\\\\[\\x01-\\x09\\x0b\\x0c\\x0e-\\x7f])*\")" +
            "@(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\\.)+[a-z0-9](?:[a-z0-9-]*[a-z0-9])?" +
            "|\\[(?:(?:(2(5[0-5]|[0-4][0-9])|1[0-9][0-9]|[1-9]?[0-9]))\\.){3}" +
            "(?:(2(5[0-5]|[0-4][0-9])|1[0-9][0-9]|[1-9]?[0-9])|[a-z0-9-]*[a-z0-9]:" +
            "(?:[\\x01-\\x08\\x0b\\x0c\\x0e-\\x1f\\x21-\\x5a\\x53-\\x7f]|\\\\[\\x01-\\x09\\x0b\\x0c\\x0e-\\x7f])+)\\])",
        RegexOption.IGNORE_CASE
    )

    return validEmailPattern.matches(email)
}

fun getRoleFilterEnabled(clusterService: ClusterService, settings: Settings, settingPath: String): Boolean {
    var adBackendRoleFilterEnabled: Boolean
    val metaData = clusterService.state().metadata()

    // get default value for setting
    if (clusterService.clusterSettings.get(settingPath) != null) {
        adBackendRoleFilterEnabled = clusterService.clusterSettings.get(settingPath).getDefault(settings) as Boolean
    } else {
        // default setting doesn't exist, so returning false as it means AD plugins isn't in cluster anyway
        return false
    }

    // Transient settings are prioritized so those are checked first.
    return if (metaData.transientSettings().get(settingPath) != null) {
        metaData.transientSettings().getAsBoolean(settingPath, adBackendRoleFilterEnabled)
    } else if (metaData.persistentSettings().get(settingPath) != null) {
        metaData.persistentSettings().getAsBoolean(settingPath, adBackendRoleFilterEnabled)
    } else {
        adBackendRoleFilterEnabled
    }
}

/** Allowed Destinations are ones that are specified in the [DestinationSettings.ALLOW_LIST] setting. */
fun Destination.isAllowed(allowList: List<String>): Boolean = allowList.contains(this.type.value)

fun Destination.isTestAction(): Boolean = this.type == DestinationType.TEST_ACTION

fun Monitor.isDocLevelMonitor(): Boolean =
    this.isMonitorOfStandardType() &&
        Monitor.MonitorType.valueOf(this.monitorType.uppercase(Locale.ROOT)) == Monitor.MonitorType.DOC_LEVEL_MONITOR

fun Monitor.isQueryLevelMonitor(): Boolean =
    this.isMonitorOfStandardType() &&
        Monitor.MonitorType.valueOf(this.monitorType.uppercase(Locale.ROOT)) == Monitor.MonitorType.QUERY_LEVEL_MONITOR

fun Monitor.isActiveResponseMonitor(): Boolean =
    this.isMonitorOfStandardType() &&
        Monitor.MonitorType.valueOf(this.monitorType.uppercase(Locale.ROOT)) == Monitor.MonitorType.ACTIVE_RESPONSE_MONITOR

/**
 * Since buckets can have multi-value keys, this converts the bucket key values to a string that can be used
 * as the key for a HashMap to easily retrieve [AggregationResultBucket] based on the bucket key values.
 */
fun AggregationResultBucket.getBucketKeysHash(): String = getBucketKeysHash(this.bucketKeys)

fun getBucketKeysHash(bucketKeys: List<String>): String = bucketKeys.joinToString(separator = "#")

fun Action.getActionExecutionPolicy(monitor: Monitor): ActionExecutionPolicy? {
    // When the ActionExecutionPolicy is null for an Action, the default is resolved at runtime
    // so it can be chosen based on the Monitor type at that time.
    // The Action config is not aware of the Monitor type which is why the default was not stored during
    // the parse.
    return this.actionExecutionPolicy ?: if (monitor.isBucketLevelMonitor()) {
        ActionExecutionPolicy.getDefaultConfigurationForBucketLevelMonitor()
    } else if (monitor.isDocLevelMonitor() || monitor.isActiveResponseMonitor()) {
        ActionExecutionPolicy.getDefaultConfigurationForDocumentLevelMonitor()
    } else {
        null
    }
}

fun BucketLevelTriggerRunResult.getCombinedTriggerRunResult(
    prevTriggerRunResult: BucketLevelTriggerRunResult?
): BucketLevelTriggerRunResult {
    if (prevTriggerRunResult == null) return this

    // The aggregation results and action results across to two trigger run results should not have overlapping keys
    // since they represent different pages of aggregations so a simple concatenation will combine them
    val mergedAggregationResultBuckets = prevTriggerRunResult.aggregationResultBuckets + this.aggregationResultBuckets
    val mergedActionResultsMap = (prevTriggerRunResult.actionResultsMap + this.actionResultsMap).toMutableMap()

    // Update to the most recent error if it's not null, otherwise keep the old one
    val error = this.error ?: prevTriggerRunResult.error

    return this.copy(aggregationResultBuckets = mergedAggregationResultBuckets, actionResultsMap = mergedActionResultsMap, error = error)
}

/**
 * Active response actions carry a single `<doc_id>|<index>` per message, so they always run per alert:
 * falling back to one execution for the whole run would answer only the first matched event.
 * Every other monitor type follows [defaultToPerExecutionAction].
 */
fun defaultToPerExecutionAction(
    maxActionableAlertCount: Long,
    monitor: Monitor,
    triggerId: String,
    totalActionableAlertCount: Int,
    monitorOrTriggerError: Exception?
): Boolean {
    if (monitor.isActiveResponseMonitor()) {
        if (monitorOrTriggerError != null) {
            logger.warn(
                "Trigger [$triggerId] in active response monitor [${monitor.id}] encountered an error. " +
                    "Still running actions per alert for [$totalActionableAlertCount] alerts.",
                monitorOrTriggerError
            )
        }
        return false
    }
    return defaultToPerExecutionAction(
        maxActionableAlertCount,
        monitorId = monitor.id,
        triggerId = triggerId,
        totalActionableAlertCount = totalActionableAlertCount,
        monitorOrTriggerError = monitorOrTriggerError
    )
}

fun defaultToPerExecutionAction(
    maxActionableAlertCount: Long,
    monitorId: String,
    triggerId: String,
    totalActionableAlertCount: Int,
    monitorOrTriggerError: Exception?
): Boolean {
    // If the monitorId or triggerResult has an error, then also default to PER_EXECUTION to communicate the error
    if (monitorOrTriggerError != null) {
        logger.debug(
            "Trigger [$triggerId] in monitor [$monitorId] encountered an error. Defaulting to " +
                "[${ActionExecutionScope.Type.PER_EXECUTION}] for action execution to communicate error."
        )
        return true
    }

    // If the MAX_ACTIONABLE_ALERT_COUNT is set to -1, consider it unbounded and proceed regardless of actionable Alert count
    if (maxActionableAlertCount < 0) return false

    // If the total number of Alerts to execute Actions on exceeds the MAX_ACTIONABLE_ALERT_COUNT setting then default to
    // PER_EXECUTION for less intrusive Actions
    if (totalActionableAlertCount > maxActionableAlertCount) {
        logger.debug(
            "The total actionable alerts for trigger [$triggerId] in monitor [$monitorId] is [$totalActionableAlertCount] " +
                "which exceeds the maximum of [$maxActionableAlertCount]. " +
                "Defaulting to [${ActionExecutionScope.Type.PER_EXECUTION}] for action execution."
        )
        return true
    }

    return false
}

/**
 * Executes the given [block] function on this resource and then closes it down correctly whether an exception
 * is thrown or not.
 *
 * In case if the resource is being closed due to an exception occurred in [block], and the closing also fails with an exception,
 * the latter is added to the [suppressed][java.lang.Throwable.addSuppressed] exceptions of the former.
 *
 * @param block a function to process this [AutoCloseable] resource.
 * @return the result of [block] function invoked on this resource.
 */
inline fun <T : ThreadContext.StoredContext, R> T.use(block: (T) -> R): R {
    var exception: Throwable? = null
    try {
        return block(this)
    } catch (e: Throwable) {
        exception = e
        throw e
    } finally {
        closeFinally(exception)
    }
}

fun getCancelAfterTimeInterval(): Long {
    // The default value for the cancelAfterTimeInterval is -1 and so, in this case
    // we should ignore processing on the value
    val givenInterval = MonitorRunnerService.monitorCtx.cancelAfterTimeInterval!!.minutes
    if (givenInterval == -1L) {
        return givenInterval
    }
    return max(givenInterval, AlertService.ALERTS_SEARCH_TIMEOUT.minutes)
}

/**
 * Closes this [AutoCloseable], suppressing possible exception or error thrown by [AutoCloseable.close] function when
 * it's being closed due to some other [cause] exception occurred.
 *
 * The suppressed exception is added to the list of suppressed exceptions of [cause] exception.
 */
fun ThreadContext.StoredContext.closeFinally(cause: Throwable?) = when (cause) {
    null -> close()
    else -> try {
        close()
    } catch (closeException: Throwable) {
        cause.addSuppressed(closeException)
    }
}

/**
 * Mustache template supports iterating through a list using a `{{#listVariable}}{{/listVariable}}` block.
 * https://mustache.github.io/mustache.5.html
 *
 * This function looks for `{{#${[AlertContext.SAMPLE_DOCS_FIELD]}}}{{/${[AlertContext.SAMPLE_DOCS_FIELD]}}}` blocks,
 * and parses the contents for tags, which we interpret as fields within the sample document.
 *
 * @return a [Set] of [String]s indicating fields within a document.
 */
fun parseSampleDocTags(messageTemplate: Script): Set<String> {
    val sampleBlockPrefix = "{{#${AlertContext.SAMPLE_DOCS_FIELD}}}"
    val sampleBlockSuffix = "{{/${AlertContext.SAMPLE_DOCS_FIELD}}}"
    val sourcePrefix = "_source."
    val tagRegex = Regex("\\{\\{([^{}]+)}}")
    val tags = mutableSetOf<String>()
    try {
        // Identify the start and end points of the sample block
        var blockStart = messageTemplate.idOrCode.indexOf(sampleBlockPrefix)
        var blockEnd = messageTemplate.idOrCode.indexOf(sampleBlockSuffix, blockStart)

        // Sample start/end of -1 indicates there are no more complete sample blocks
        while (blockStart != -1 && blockEnd != -1) {
            // Isolate the sample block
            val sampleBlock = messageTemplate.idOrCode.substring(blockStart, blockEnd)
                // Remove the iteration wrapper tags
                .removePrefix(sampleBlockPrefix)
                .removeSuffix(sampleBlockSuffix)

            // Search for each tag
            tagRegex.findAll(sampleBlock).forEach { match ->
                // Parse the field name from the tag (e.g., `{{_source.timestamp}}` becomes `timestamp`)
                var docField = match.groupValues[1].trim()
                if (docField.startsWith(sourcePrefix)) {
                    docField = docField.removePrefix(sourcePrefix)
                    if (docField.isNotEmpty()) tags.add(docField)
                }
            }

            // Identify any subsequent sample blocks
            blockStart = messageTemplate.idOrCode.indexOf(sampleBlockPrefix, blockEnd)
            blockEnd = messageTemplate.idOrCode.indexOf(sampleBlockSuffix, blockStart)
        }
    } catch (e: Exception) {
        logger.warn("Failed to parse sample document fields.", e)
    }
    return tags
}

fun parseSampleDocTags(triggers: List<Trigger>): Set<String> {
    return triggers.flatMap { trigger ->
        trigger.actions.flatMap { action -> parseSampleDocTags(action.messageTemplate) }
    }.toSet()
}

/**
 * Checks the `message_template.source` in the [Script] for each [Action] in the [Trigger] for
 * any instances of [AlertContext.SAMPLE_DOCS_FIELD] tags.
 * This indicates the message is expected to print data from the sample docs, so we need to collect the samples.
 */
fun printsSampleDocData(trigger: Trigger): Boolean {
    return trigger.actions.any { action ->
        val alertsField = when (trigger) {
            is BucketLevelTrigger -> "{{ctx.${BucketLevelTriggerExecutionContext.NEW_ALERTS_FIELD}}}"
            is DocumentLevelTrigger -> "{{ctx.${DocumentLevelTriggerExecutionContext.ALERTS_FIELD}}}"
            // Only bucket, and document level monitors are supported currently.
            else -> return false
        }

        // TODO: Consider excluding the following tags from TRUE criteria (especially for bucket-level triggers) as
        //  printing all of the sample documents could make the notification message too large to send.
        //  1. {{ctx}} - prints entire ctx object in the message string
        //  2. {{ctx.<alertsField>}} - prints entire alerts array in the message string, which includes the sample docs
        //  3. {{AlertContext.SAMPLE_DOCS_FIELD}} - prints entire sample docs array in the message string
        val validTags = listOfNotNull(
            "{{ctx}}",
            alertsField,
            AlertContext.SAMPLE_DOCS_FIELD
        )
        validTags.any { tag -> action.messageTemplate.idOrCode.contains(tag) }
    }
}

/**
 * Class names recorded by `AlertingException.wrap()` when it flattens a cause into
 * `Exception("<class name>: <message>")`. The original exception type does not survive that
 * flattening, so for a caller above the first conversion the recorded name is the only signal left.
 */
private val NODE_UNAVAILABLE_EXCEPTION_NAMES = setOf(
    NodeClosedException::class.java.name,
    NodeNotConnectedException::class.java.name
)

/** Guards against a self-referencing or pathologically deep cause chain. */
private const val MAX_CAUSE_CHAIN_DEPTH = 10

/**
 * Returns true when [e], or any cause it wraps, means the local node is shutting down or a peer has
 * gone away, rather than a genuine failure of the operation being attempted.
 *
 * Such a failure is a normal outcome of a restart: the run is abandoned and retried on the next
 * schedule, so it does not warrant error-level logging.
 *
 * The whole chain is walked rather than just `ExceptionsHelper.unwrapCause()`, because
 * `AlertingException` is not an `OpenSearchWrapperException` -- unwrapping stops at it -- and it
 * flattens its cause, so a shutdown that has already been converted once is only recognisable by
 * the class name that conversion recorded.
 */
fun isNodeUnavailableFailure(e: Exception): Boolean {
    var cause: Throwable? = e
    var depth = 0
    while (cause != null && depth++ < MAX_CAUSE_CHAIN_DEPTH) {
        if (cause is NodeClosedException || cause is NodeNotConnectedException) {
            return true
        }
        val message = cause.message
        if (message != null && NODE_UNAVAILABLE_EXCEPTION_NAMES.any { message.startsWith("$it:") }) {
            return true
        }
        val next = cause.cause
        cause = if (next === cause) null else next
    }
    return false
}

/**
 * `AlertingException.wrap()` that keeps a node-unavailable failure recognisable by [isNodeUnavailableFailure].
 *
 * `wrap()` records only the class name and message of the exception it is given. A shutdown seen through a
 * transport hop arrives as a `RemoteTransportException` whose message is just the node, address and action, so
 * wrapping it as is loses the `NodeClosedException` for every caller above. A shutdown that fails every shard of a
 * search is lost the same way: the search says only "all shards failed" and carries the first shard failure as its
 * cause. For such a failure the transport wrapper or the search is unwrapped first; any other failure is converted
 * exactly as `wrap()` would.
 */
fun wrapKeepingNodeUnavailableCause(e: Exception): OpenSearchException {
    val cause = ExceptionsHelper.unwrapCause(e)
    val shardCause = (e as? SearchPhaseExecutionException)?.cause
    return if (cause !== e && cause is Exception && isNodeUnavailableFailure(cause)) {
        AlertingException.wrap(cause)
    } else if (shardCause is Exception && isNodeUnavailableFailure(shardCause)) {
        wrapKeepingNodeUnavailableCause(shardCause)
    } else {
        AlertingException.wrap(e)
    }
}

/** The failures [isMemoryRefusal] accepts: the node refused the work for want of memory. */
private val MEMORY_REFUSAL_TYPES = listOf(
    TaskCancelledException::class.java,
    CircuitBreakingException::class.java
)

/** The failures [isTransientFailure] accepts. */
private val TRANSIENT_FAILURE_TYPES = MEMORY_REFUSAL_TYPES + listOf(
    OpenSearchRejectedExecutionException::class.java,
    IndexClosedException::class.java,
    IndexNotFoundException::class.java
)

/**
 * The deepest cause of [e] rendered as `SimpleName: message`.
 *
 * Lets a failure be reported on one line, naming the real reason without attaching a stack trace. For a
 * search cancelled by backpressure this reaches the `TaskCancelledException` and its reason, because
 * `SearchPhaseExecutionException` wires its first shard failure's cause into its own cause chain.
 */
fun rootCauseMessage(e: Throwable): String {
    var cause: Throwable = e
    var depth = 0
    while (depth++ < MAX_CAUSE_CHAIN_DEPTH) {
        val next = cause.cause ?: break
        if (next === cause) break
        cause = next
    }
    return "${cause.javaClass.simpleName}: ${cause.message}"
}

/**
 * Returns true when [e], or any cause it wraps, describes a condition that may simply not be there next
 * time, rather than a defect in the request itself. Two families qualify:
 *
 * - the cluster refused to finish the work for want of resources -- `SearchBackpressureService` cancelling
 *   the task in enforced mode, a tripped circuit breaker, a rejected execution;
 * - an index the work needs is closed or missing, which an operator can undo by reopening or recreating it.
 *
 * Neither says the work is invalid, so the caller can leave it for the next run instead of discarding it. A
 * defect that would fail identically forever -- a mapping conflict, an unparseable query -- must not be
 * classified here, or the work would be retried indefinitely and never make progress.
 *
 * A cancelled search reaches the client as a `SearchPhaseExecutionException` ("all shards failed") whose
 * per-shard causes carry the real reason. Only the *first* shard failure is wired into the exception's own
 * cause chain, so every shard failure is inspected too: the cancelled shard need not be the first one.
 */
fun isTransientFailure(e: Throwable): Boolean = hasFailureOfType(e, TRANSIENT_FAILURE_TYPES)

/**
 * Returns true when [e], or any cause it wraps, says the node refused the work for want of memory:
 * `SearchBackpressureService` cancelled the task in enforced mode, or a circuit breaker tripped. Unlike the
 * other failures [isTransientFailure] accepts, these depend on the size of the work, so a smaller search may
 * get through where this one did not.
 */
fun isMemoryRefusal(e: Throwable): Boolean = hasFailureOfType(e, MEMORY_REFUSAL_TYPES)

/**
 * Returns true when [e], any cause it wraps, or any shard failure of a search it wraps is one of [types].
 *
 * A failure already converted by `AlertingException.wrap()` is recognised by the class name that conversion
 * recorded at the start of its message, for the same reason [NODE_UNAVAILABLE_EXCEPTION_NAMES] exists: the
 * original type does not survive flattening.
 */
private fun hasFailureOfType(e: Throwable, types: List<Class<out Throwable>>): Boolean {
    var cause: Throwable? = e
    var depth = 0
    while (cause != null && depth++ < MAX_CAUSE_CHAIN_DEPTH) {
        val current = cause
        if (types.any { it.isInstance(current) }) {
            return true
        }
        val message = current.message
        if (message != null && types.any { message.startsWith("${it.name}:") }) {
            return true
        }
        if (current is SearchPhaseExecutionException &&
            current.shardFailures().any { failure -> failure.cause?.let { hasFailureOfType(it, types) } == true }
        ) {
            return true
        }
        val next = current.cause
        cause = if (next === current) null else next
    }
    return false
}

/**
 * Returns true when updating [currentMonitor] to [updatedMonitor] changes its doc-level queries, that is,
 * the indices and queries of its inputs or the query index they are written to. An input's description
 * is left out: Security Analytics sets it to the detector name, so a rename does not count. Shared by the
 * update path, which only rewrites the queries when this is true, and the monitor run, which discards its
 * checkpoint when it is.
 */
fun docLevelQueriesChanged(currentMonitor: Monitor, updatedMonitor: Monitor): Boolean =
    currentMonitor.queryInputs() != updatedMonitor.queryInputs() || currentMonitor.dataSources != updatedMonitor.dataSources

/** The part of each input the doc-level queries are built from. */
internal fun Monitor.queryInputs(): List<Any> =
    inputs.map { input -> (input as? DocLevelMonitorInput)?.let { it.indices to it.queries } ?: input }

/**
 * Returns [monitor] as it reads back once stored, so it can be compared with a monitor parsed from the
 * job index without serialization differences counting as changes.
 */
fun storedForm(monitor: Monitor, xContentRegistry: NamedXContentRegistry): Monitor {
    val source = BytesReference.bytes(
        monitor.toXContentWithUser(XContentFactory.jsonBuilder(), ToXContent.MapParams(mapOf("with_type" to "true")))
    )
    XContentHelper.createParser(xContentRegistry, LoggingDeprecationHandler.INSTANCE, source, XContentType.JSON).use { xcp ->
        return ScheduledJob.parse(xcp, monitor.id, monitor.version) as Monitor
    }
}

/**
 * Merges the checkpoint a doc-level run produced ([ours]) into the one stored after another writer
 * ([theirs]), given what the run read when it started ([base]):
 *
 * - indices in both keep the highest sequence number per shard;
 * - indices only in [theirs] are added, unless the run dropped them on purpose (they are in [base]),
 *   as it does with a data stream's previous write index after a rollover.
 */
fun mergeRunCheckpoints(base: Map<String, Any>, ours: Map<String, Any>, theirs: Map<String, Any>): Map<String, Any> {
    val merged = LinkedHashMap<String, Any>(ours)
    theirs.forEach { (indexName, theirCheckpoints) ->
        val ourCheckpoints = merged[indexName]
        if (ourCheckpoints == null) {
            if (!base.containsKey(indexName)) {
                merged[indexName] = theirCheckpoints
            }
            return@forEach
        }
        if (ourCheckpoints is Map<*, *> && theirCheckpoints is Map<*, *>) {
            merged[indexName] = mergeShardCheckpoints(ourCheckpoints, theirCheckpoints)
        }
    }
    return merged
}

/**
 * Keeps the highest sequence number for each shard of one index. Non-numeric keys (`index`,
 * `shards_count`) keep [ours].
 */
fun mergeShardCheckpoints(ours: Map<*, *>, theirs: Map<*, *>): MutableMap<String, Any> {
    val merged = LinkedHashMap<String, Any>()
    ours.forEach { (key, value) -> if (key is String && value != null) merged[key] = value }
    theirs.forEach { (key, theirValue) ->
        if (key !is String || theirValue == null) {
            return@forEach
        }
        val ourValue = merged[key]
        if (ourValue == null) {
            merged[key] = theirValue
            return@forEach
        }
        if (key.toIntOrNull() == null) {
            return@forEach
        }
        val ourSeqNo = (ourValue as? Number)?.toLong()
        val theirSeqNo = (theirValue as? Number)?.toLong()
        if (ourSeqNo != null && theirSeqNo != null && theirSeqNo > ourSeqNo) {
            merged[key] = theirValue
        }
    }
    return merged
}

/**
 * A copy of this metadata with a query index mapping of its own: indexing a monitor's queries updates the
 * mapping in place, and [MonitorMetadata.copy] shares it.
 */
fun MonitorMetadata.withOwnQueryIndexMapping(): MonitorMetadata =
    copy(sourceToQueryIndexMapping = LinkedHashMap(sourceToQueryIndexMapping))

/**
 * Re-applies the change an index monitor or index workflow request made to a monitor's metadata on top of the
 * copy stored now ([current]), after another writer, normally a run checkpointing it, moved the document
 * between the request's read ([base]) and its write ([update], computed from [base]):
 *
 * - the run context is [update]'s when [resetRunContext] is set (the monitor or workflow was re-enabled and
 *   starts again from the current documents); otherwise it is [current]'s, which holds the runs' progress,
 *   plus the indices the request added, that is, those in [update] and not in [base];
 * - the query index mapping is [current]'s with the entries the request added, changed or removed relative
 *   to [base] applied on top.
 *
 * Everything else, including the document's sequence number, is [current]'s.
 */
fun reapplyMetadataUpdate(
    current: MonitorMetadata,
    base: MonitorMetadata,
    update: MonitorMetadata,
    resetRunContext: Boolean
): MonitorMetadata {
    val lastRunContext = if (resetRunContext) {
        update.lastRunContext
    } else {
        val merged = LinkedHashMap(current.lastRunContext)
        update.lastRunContext.forEach { (indexName, checkpoints) ->
            if (!base.lastRunContext.containsKey(indexName)) {
                merged.putIfAbsent(indexName, checkpoints)
            }
        }
        merged
    }
    val queryIndexMapping = LinkedHashMap(current.sourceToQueryIndexMapping)
    update.sourceToQueryIndexMapping.forEach { (sourceIndex, queryIndex) ->
        if (base.sourceToQueryIndexMapping[sourceIndex] != queryIndex) {
            queryIndexMapping[sourceIndex] = queryIndex
        }
    }
    base.sourceToQueryIndexMapping.keys
        .filterNot { update.sourceToQueryIndexMapping.containsKey(it) }
        .forEach { queryIndexMapping.remove(it) }
    return current.copy(lastRunContext = lastRunContext, sourceToQueryIndexMapping = queryIndexMapping)
}

/**
 * Writes the metadata an index monitor or index workflow request computed ([update]) without failing the
 * request when a run checkpointed the same document in the meantime (wazuh/wazuh-indexer#2108).
 *
 * [write] returns null on a version conflict. On a conflict the stored copy is read again with [read], the
 * request's change is re-applied on top of it with [reapply] and the write is retried, up to [maxAttempts]
 * writes. When the stored copy already holds the change, nothing is written and the stored copy is returned.
 */
suspend fun writeMetadataReapplyingOnConflict(
    update: MonitorMetadata,
    maxAttempts: Int,
    write: suspend (MonitorMetadata) -> MonitorMetadata?,
    read: suspend () -> MonitorMetadata?,
    reapply: (MonitorMetadata) -> MonitorMetadata
): MonitorMetadata {
    var metadata = update
    for (attempt in 1..maxAttempts) {
        write(metadata)?.let { return it }
        if (attempt == maxAttempts) {
            break
        }
        val current = read()
        if (current == null) {
            val reason = "Could not store the metadata ${update.id}: the document no longer exists"
            throw AlertingException(reason, RestStatus.NOT_FOUND, IllegalStateException(reason))
        }
        metadata = reapply(current)
        if (metadata.lastRunContext == current.lastRunContext &&
            metadata.sourceToQueryIndexMapping == current.sourceToQueryIndexMapping
        ) {
            logger.debug("Metadata {} moved under the update and already holds its change; not writing it", update.id)
            return current
        }
        logger.debug("Metadata {} moved under the update, re-applying the change and retrying ({}/{})", update.id, attempt, maxAttempts)
    }
    val reason = "Could not store the metadata ${update.id}: the document kept changing after $maxAttempts attempts"
    throw AlertingException(reason, RestStatus.CONFLICT, IllegalStateException(reason))
}
