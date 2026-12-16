/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.util

import kotlinx.coroutines.delay
import org.apache.logging.log4j.LogManager
import org.opensearch.ExceptionsHelper
import org.opensearch.OpenSearchStatusException
import org.opensearch.ResourceAlreadyExistsException
import org.opensearch.action.DocWriteResponse
import org.opensearch.action.admin.indices.alias.Alias
import org.opensearch.action.admin.indices.create.CreateIndexRequest
import org.opensearch.action.admin.indices.create.CreateIndexResponse
import org.opensearch.action.admin.indices.delete.DeleteIndexRequest
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsRequest
import org.opensearch.action.admin.indices.exists.indices.IndicesExistsResponse
import org.opensearch.action.admin.indices.mapping.put.PutMappingRequest
import org.opensearch.action.admin.indices.rollover.RolloverRequest
import org.opensearch.action.admin.indices.rollover.RolloverResponse
import org.opensearch.action.admin.indices.settings.get.GetSettingsRequest
import org.opensearch.action.admin.indices.settings.get.GetSettingsResponse
import org.opensearch.action.admin.indices.settings.put.UpdateSettingsRequest
import org.opensearch.action.bulk.BulkRequest
import org.opensearch.action.bulk.BulkResponse
import org.opensearch.action.index.IndexRequest
import org.opensearch.action.search.SearchRequest
import org.opensearch.action.search.SearchResponse
import org.opensearch.action.support.IndicesOptions
import org.opensearch.action.support.WriteRequest.RefreshPolicy
import org.opensearch.action.support.clustermanager.AcknowledgedResponse
import org.opensearch.alerting.MonitorRunnerService.monitorCtx
import org.opensearch.alerting.opensearchapi.suspendUntil
import org.opensearch.cluster.ClusterState
import org.opensearch.cluster.metadata.IndexMetadata
import org.opensearch.cluster.service.ClusterService
import org.opensearch.common.settings.Settings
import org.opensearch.common.unit.TimeValue
import org.opensearch.common.xcontent.XContentType
import org.opensearch.commons.alerting.model.DataSources
import org.opensearch.commons.alerting.model.DocLevelMonitorInput
import org.opensearch.commons.alerting.model.DocLevelQuery
import org.opensearch.commons.alerting.model.Monitor
import org.opensearch.commons.alerting.model.MonitorMetadata
import org.opensearch.commons.alerting.model.ScheduledJob
import org.opensearch.commons.alerting.util.AlertingException
import org.opensearch.core.action.ActionListener
import org.opensearch.core.rest.RestStatus
import org.opensearch.index.mapper.MapperService.INDEX_MAPPING_TOTAL_FIELDS_LIMIT_SETTING
import org.opensearch.index.query.Operator
import org.opensearch.index.query.QueryBuilders
import org.opensearch.index.reindex.BulkByScrollResponse
import org.opensearch.index.reindex.DeleteByQueryAction
import org.opensearch.index.reindex.DeleteByQueryRequestBuilder
import org.opensearch.indices.IndicesModule
import org.opensearch.search.builder.SearchSourceBuilder
import org.opensearch.transport.client.Client
import java.util.regex.PatternSyntaxException
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlin.coroutines.suspendCoroutine

private val log = LogManager.getLogger(DocLevelMonitorQueries::class.java)

class DocLevelMonitorQueries(private val client: Client, private val clusterService: ClusterService) {
    companion object {

        const val PROPERTIES = "properties"
        const val NESTED = "nested"
        const val TYPE = "type"
        const val OBJECT = "object"
        const val DYNAMIC = "dynamic"
        const val DYNAMIC_TEMPLATES = "dynamic_templates"
        const val INDEX_PATTERN_SUFFIX = "-000001"
        const val FIELDS = "fields"
        const val IGNORE_ABOVE = "ignore_above"
        const val QUERY_INDEX_BASE_FIELDS_COUNT = 9 // 4 fields we defined and 5 builtin additional metadata fields

        /**
         * Field mapped in the query index but never present in a percolated document.
         *
         * Clauses over a field that the source index neither maps nor declares in a dynamic template are
         * pointed at it so that the percolator can parse them (see [transformAbsentFieldQuery]).
         */
        const val ABSENT_FIELD_SENTINEL = "wazuh_absent_field_sentinel"

        /**
         * Metadata fields such as `_id` and `_index`. No index maps them, yet they are present in every
         * document, so the absent-field rewrite must leave them alone.
         */
        private val METADATA_FIELDS: Set<String> = IndicesModule.getBuiltInMetadataFields()

        /** A quoted value, a regular expression or an escaped character of a `query_string` query. */
        private val QUERY_LITERAL = Regex("\"(?:\\\\.|[^\"\\\\])*\"|/(?:\\\\.|[^/\\\\])*/|\\\\.")

        /** A field name in a field position: `field:`. */
        private val FIELD_BEFORE_COLON = Regex("(?<![\\w.@-])([\\w@][\\w.@-]*):")

        /** The field of an `_exists_:field` clause. */
        private val EXISTS_FIELD = Regex("_exists_:([\\w@][\\w.@-]*)")

        /** The values of `dynamic` under which an index applies its dynamic templates to a new field. */
        private val DYNAMIC_WITH_TEMPLATES = setOf("true", "strict_allow_templates", "false_allow_templates")

        /**
         * The placeholders a dynamic template fills from the document, so its mapping is not known before one arrives.
         * `{dynamicType}` is the older spelling of `{dynamic_type}`, which OpenSearch still fills.
         */
        private val TEMPLATE_PLACEHOLDERS = listOf("{name}", "{dynamic_type}", "{dynamicType}")

        /** The field of a query that the query index refused because it has no mapping for it. */
        private val NO_FIELD_MAPPING = Regex("No field mapping can be found for the field with name \\[([^\\]]*)]")

        @JvmStatic
        fun docLevelQueriesMappings(): String {
            return DocLevelMonitorQueries::class.java.classLoader.getResource("mappings/doc-level-queries.json").readText()
        }
        fun docLevelQueriesSettings(): Settings {
            return Settings.builder().loadFromSource(
                DocLevelMonitorQueries::class.java.classLoader.getResource("settings/doc-level-queries.json").readText(),
                XContentType.JSON
            ).build()
        }
    }

    // Wazuh: the queries indexed by scheduled runs, see indexDocLevelQueries.
    internal val indexedQueries = IndexedQueriesRegistry()

    suspend fun initDocLevelQueryIndex(): Boolean {
        if (!docLevelQueryIndexExists()) {
            // Since we changed queryIndex to be alias now, for backwards compatibility, we have to delete index with same name
            // as our alias, to avoid name clash.
            if (clusterService.state().metadata.hasIndex(ScheduledJob.DOC_LEVEL_QUERIES_INDEX)) {
                val acknowledgedResponse: AcknowledgedResponse = client.suspendUntil {
                    admin().indices().delete(DeleteIndexRequest(ScheduledJob.DOC_LEVEL_QUERIES_INDEX), it)
                }
                if (!acknowledgedResponse.isAcknowledged) {
                    val errorMessage = "Deletion of old queryIndex [${ScheduledJob.DOC_LEVEL_QUERIES_INDEX}] index is not acknowledged!"
                    log.error(errorMessage)
                    throw AlertingException.wrap(OpenSearchStatusException(errorMessage, RestStatus.INTERNAL_SERVER_ERROR))
                }
            }
            val alias = ScheduledJob.DOC_LEVEL_QUERIES_INDEX
            val indexPattern = ScheduledJob.DOC_LEVEL_QUERIES_INDEX + INDEX_PATTERN_SUFFIX
            val indexRequest = CreateIndexRequest(indexPattern)
                .mapping(docLevelQueriesMappings())
                .alias(Alias(alias))
                .settings(docLevelQueriesSettings())
            return try {
                val createIndexResponse: CreateIndexResponse = client.suspendUntil { client.admin().indices().create(indexRequest, it) }
                createIndexResponse.isAcknowledged
            } catch (t: Exception) {
                if (ExceptionsHelper.unwrapCause(t) is ResourceAlreadyExistsException) {
                    true
                } else {
                    throw t
                }
            }
        }
        return true
    }
    suspend fun initDocLevelQueryIndex(dataSources: DataSources): Boolean {
        if (dataSources.queryIndex == ScheduledJob.DOC_LEVEL_QUERIES_INDEX) {
            return initDocLevelQueryIndex()
        }
        // Since we changed queryIndex to be alias now, for backwards compatibility, we have to delete index with same name
        // as our alias, to avoid name clash.
        if (clusterService.state().metadata.hasIndex(dataSources.queryIndex)) {
            val acknowledgedResponse: AcknowledgedResponse = client.suspendUntil {
                admin().indices().delete(DeleteIndexRequest(dataSources.queryIndex), it)
            }
            if (!acknowledgedResponse.isAcknowledged) {
                log.warn("Deletion of old queryIndex [${dataSources.queryIndex}] index is not acknowledged!")
            }
        }
        val alias = dataSources.queryIndex
        val indexPattern = dataSources.queryIndex + INDEX_PATTERN_SUFFIX
        if (!clusterService.state().metadata.hasAlias(alias)) {
            val indexRequest = CreateIndexRequest(indexPattern)
                .mapping(docLevelQueriesMappings())
                .alias(Alias(alias))
                .settings(
                    Settings.builder().put("index.hidden", true)
                        .put(IndexMetadata.SETTING_NUMBER_OF_SHARDS, 1)
                        .put(IndexMetadata.SETTING_AUTO_EXPAND_REPLICAS, "0-1")
                        .build()
                )
            return try {
                val createIndexResponse: CreateIndexResponse = client.suspendUntil { client.admin().indices().create(indexRequest, it) }
                createIndexResponse.isAcknowledged
            } catch (t: Exception) {
                if (ExceptionsHelper.unwrapCause(t) is ResourceAlreadyExistsException) {
                    true
                } else {
                    throw t
                }
            }
        }
        return true
    }

    suspend fun deleteDocLevelQueriesOnDryRun(monitorMetadata: MonitorMetadata) {
        try {
            monitorMetadata.sourceToQueryIndexMapping.forEach { (_, queryIndex) ->
                val indicesExistsResponse: IndicesExistsResponse =
                    client.suspendUntil {
                        client.admin().indices().exists(IndicesExistsRequest(queryIndex), it)
                    }
                if (indicesExistsResponse.isExists == false) {
                    return
                }

                val queryBuilder = QueryBuilders.boolQuery()
                    .must(QueryBuilders.existsQuery("monitor_id"))
                    .mustNot(QueryBuilders.wildcardQuery("monitor_id", "*"))

                val response: BulkByScrollResponse = suspendCoroutine { cont ->
                    DeleteByQueryRequestBuilder(client, DeleteByQueryAction.INSTANCE)
                        .source(queryIndex)
                        .filter(queryBuilder)
                        .refresh(true)
                        .execute(
                            object : ActionListener<BulkByScrollResponse> {
                                override fun onResponse(response: BulkByScrollResponse) = cont.resume(response)
                                override fun onFailure(t: Exception) = cont.resumeWithException(t)
                            }
                        )
                }
                response.bulkFailures.forEach {
                    log.error("Failed deleting queries while removing dry run queries: [${it.id}] cause: [${it.cause}] ")
                }
            }
        } catch (e: Exception) {
            log.error("Failed to delete doc level queries on dry run", e)
        }
    }

    suspend fun deleteDocLevelQueryIndex(dataSources: DataSources): Boolean {
        val ack: AcknowledgedResponse = client.suspendUntil {
            client.admin().indices().delete(
                DeleteIndexRequest(dataSources.queryIndex).indicesOptions(IndicesOptions.LENIENT_EXPAND_OPEN_HIDDEN),
                it
            )
        }
        return ack.isAcknowledged
    }

    fun docLevelQueryIndexExists(dataSources: DataSources): Boolean {
        val clusterState = clusterService.state()
        return clusterState.metadata.hasAlias(dataSources.queryIndex)
    }

    fun docLevelQueryIndexExists(): Boolean {
        val clusterState = clusterService.state()
        return clusterState.metadata.hasAlias(ScheduledJob.DOC_LEVEL_QUERIES_INDEX)
    }

    /**
     * Does a DFS traversal of index mappings tree.
     * Calls processLeafFn on every leaf node.
     * Populates flattenPaths list with full paths of leaf nodes
     * @param node current node which we're visiting
     * @param currentPath current node path from root node
     * @param processLeafFn leaf processor function which is called on every leaf discovered
     * @param flattenPaths list of full paths of all leaf nodes relative to root
     */
    fun traverseMappingsAndUpdate(
        node: MutableMap<String, Any>,
        currentPath: String,
        processLeafFn: (String, String, MutableMap<String, Any>) -> Triple<String, String, MutableMap<String, Any>>,
        flattenPaths: MutableMap<String, MutableMap<String, Any>>
    ) {
        // If node contains "properties" property then it is internal(non-leaf) node
        log.debug("Node in traverse: $node")
        // newNodes will hold list of updated leaf properties
        var newNodes = ArrayList<Triple<String, String, Any>>(node.size)
        node.entries.forEach {
            // Compute full path relative to root
            val fullPath = if (currentPath.isEmpty()) it.key
            else "$currentPath.${it.key}"
            val nodeProps = it.value as MutableMap<String, Any>
            // If it has type property and type is not "nested" then this is a leaf
            if (nodeProps.containsKey(TYPE) && nodeProps[TYPE] != NESTED) {
                // At this point we know full path of node, so we add it to output array
                flattenPaths.put(fullPath, nodeProps)
                // Calls processLeafFn and gets old node name, new node name and new properties of node.
                // This is all information we need to update this node
                val (oldName, newName, props) = processLeafFn(it.key, fullPath, it.value as MutableMap<String, Any>)
                newNodes.add(Triple(oldName, newName, props))
            } else if (nodeProps.containsKey(PROPERTIES) && nodeProps[PROPERTIES] != null) {
                // Internal(non-leaf) node - visit children
                traverseMappingsAndUpdate(nodeProps[PROPERTIES] as MutableMap<String, Any>, fullPath, processLeafFn, flattenPaths)
            }
        }
        // Here we can update all processed leaves in tree
        newNodes.forEach {
            // If we renamed leaf, we have to remove it first
            if (it.first != it.second) {
                node.remove(it.first)
            }
            // Put new properties of leaf
            node.put(it.second, it.third)
        }
    }

    /**
     * Indexes the queries of [monitor] in its query index, after mapping the fields of its source indices there.
     *
     * Wazuh: with [reuseIndexedQueries], a source index whose queries this node already indexed is skipped
     * while nothing they are built from changed (see [IndexedQueriesState]) and their documents are still in
     * the query index. Scheduled runs pass it: indexing the same queries again on every run costs about
     * 10 ms per query, also when no document arrived.
     */
    suspend fun indexDocLevelQueries(
        monitor: Monitor,
        monitorId: String,
        monitorMetadata: MonitorMetadata,
        refreshPolicy: RefreshPolicy = RefreshPolicy.IMMEDIATE,
        indexTimeout: TimeValue,
        reuseIndexedQueries: Boolean = false
    ) {
        val docLevelMonitorInput = monitor.inputs[0] as DocLevelMonitorInput
        val queries: List<DocLevelQuery> = docLevelMonitorInput.queries

        val indices = docLevelMonitorInput.indices
        val clusterState = clusterService.state()
        // Every source index of this monitor resolves the same queryIndex alias, so once the alias is known to
        // be unresolvable there is no point in paying the retry delay again for each remaining source index.
        val queryIndexResolver = QueryIndexWriteIndexResolver()
        // Wazuh: the query documents of this monitor, once every source index has been handled, to delete the others.
        val currentQueries = CurrentQueryDocs()
        // Wazuh: the sub-fields the query index mappings configure, and the fields each one is named on.
        val subFieldNames = subFieldNamesOf(monitor.dataSources)
        val subFieldsByPath = subFieldReferencesIn(queries, subFieldNames)
        // Wazuh: the fields the queries name, to take the ones a source index only declares as mapped.
        val fieldNames = queryFieldNamesOf(queries, subFieldNames)

        // Run through each backing index and apply appropriate mappings to query index
        indices.forEach { indexName ->
            var concreteIndices = IndexUtils.resolveAllIndices(
                listOf(indexName),
                monitorCtx.clusterService!!,
                monitorCtx.indexNameExpressionResolver!!
            )
            if (IndexUtils.isAlias(indexName, monitorCtx.clusterService!!.state()) ||
                IndexUtils.isDataStream(indexName, monitorCtx.clusterService!!.state())
            ) {
                val lastWriteIndex = concreteIndices.find { monitorMetadata.lastRunContext.containsKey(it) }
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
            val updatedIndexName = indexName.replace("*", "_")
            // Wazuh: nothing to do for a source index whose queries are indexed and current.
            val alreadyIndexed = if (reuseIndexedQueries) {
                queriesAlreadyIndexed(monitor, monitorId, monitorMetadata, updatedIndexName, concreteIndices, clusterState)
            } else {
                null
            }
            if (alreadyIndexed != null) {
                currentQueries.add(alreadyIndexed.state.queryIndex, alreadyIndexed.docIds)
                return@forEach
            }
            val updatedProperties = mutableMapOf<String, Any>()
            val allFlattenPaths = mutableSetOf<Pair<String, String>>()
            var sourceIndexFieldLimit = 0L
            val conflictingFields = getAllConflictingFields(clusterState, concreteIndices, queries, subFieldNames)

            concreteIndices.forEach { concreteIndexName ->
                if (clusterState.routingTable.hasIndex(concreteIndexName)) {
                    val indexMetadata = clusterState.metadata.index(concreteIndexName)
                    val properties = sourceProperties(indexMetadata.mapping()?.sourceAsMap, fieldNames)
                    if (properties != null) {
                        // Node processor function is used to process leaves of index mappings tree
                        //
                        val leafNodeProcessor =
                            fun(fieldName: String, fullPath: String, props: MutableMap<String, Any>):
                                Triple<String, String, MutableMap<String, Any>> {
                                val newProps = props.toMutableMap()
                                if (monitor.dataSources.queryIndexMappingsByType.isNotEmpty()) {
                                    val mappingsByType = monitor.dataSources.queryIndexMappingsByType
                                    if (props.containsKey("type") && mappingsByType.containsKey(props["type"]!!)) {
                                        val parameters = mappingsByType.getValue(props["type"] as String)
                                        DataSources.fieldParameters(parameters).forEach { (key, value) -> newProps[key] = value }
                                        // Wazuh: the sub-fields the queries name on this field, such as the case-preserving one.
                                        subFieldMappings(props, parameters, subFieldsByPath[fullPath])?.let { newProps[FIELDS] = it }
                                    }
                                }

                                return if (conflictingFields.contains(fullPath)) {
                                    if (props.containsKey("path")) {
                                        newProps["path"] = "${props["path"]}_${concreteIndexName}_$monitorId"
                                    }
                                    Triple(fieldName, "${fieldName}_${concreteIndexName}_$monitorId", newProps)
                                } else {
                                    if (props.containsKey("path")) {
                                        newProps["path"] = "${props["path"]}_${updatedIndexName}_$monitorId"
                                    }
                                    Triple(fieldName, "${fieldName}_${updatedIndexName}_$monitorId", newProps)
                                }
                            }
                        // Traverse and update index mappings here while extracting flatten field paths
                        val flattenPaths = mutableMapOf<String, MutableMap<String, Any>>()
                        traverseMappingsAndUpdate(properties, "", leafNodeProcessor, flattenPaths)
                        flattenPaths.keys.forEach { allFlattenPaths.add(Pair(it, concreteIndexName)) }
                        // Updated mappings ready to be applied on queryIndex
                        properties.forEach {
                            if (
                                it.value is Map<*, *> &&
                                (it.value as Map<String, Any>).containsKey("type") &&
                                (it.value as Map<String, Any>)["type"] == NESTED
                            ) {
                            } else {
                                if (updatedProperties.containsKey(it.key) && updatedProperties[it.key] != it.value) {
                                    val mergedField = mergeConflictingFields(
                                        updatedProperties[it.key] as Map<String, Any>,
                                        it.value as Map<String, Any>
                                    )
                                    updatedProperties[it.key] = mergedField
                                } else {
                                    updatedProperties[it.key] = it.value
                                }
                            }
                        }
                        sourceIndexFieldLimit += checkMaxFieldLimit(concreteIndexName)
                    }
                }
            }
            // Keep the sentinel mapped on pre-existing query indices too: the base mappings only
            // apply to a query index created from scratch.
            updatedProperties[ABSENT_FIELD_SENTINEL] = mapOf(TYPE to "keyword")
            // Wazuh: a scheduled run tells which queries are left on the sentinel, once while they are the same.
            if (reuseIndexedQueries) {
                val mappedPaths = allFlattenPaths.mapTo(mutableSetOf()) { it.first }
                undeclaredFieldsMessage(monitorId, indexName, updatedIndexName, queries, mappedPaths, subFieldNames)?.let { log.info(it) }
            }

            // Updates mappings of concrete queryIndex. This can rollover queryIndex if field mapping limit is reached.
            val (updateMappingResponse, concreteQueryIndex) = updateQueryIndexMappings(
                monitor,
                monitorMetadata,
                updatedIndexName,
                sourceIndexFieldLimit,
                updatedProperties,
                indexTimeout,
                queryIndexResolver
            )

            var indexedDocs: IndexedQueryDocs? = null
            if (updateMappingResponse.isAcknowledged) {
                indexedDocs = doIndexAllQueries(
                    concreteQueryIndex,
                    updatedIndexName,
                    monitorId,
                    queries,
                    allFlattenPaths,
                    conflictingFields,
                    refreshPolicy,
                    indexTimeout,
                    subFieldNames
                )
            }
            // Wazuh: remember what the queries were built from, only when every one of them was indexed.
            if (reuseIndexedQueries) {
                if (indexedDocs != null) {
                    val state = IndexedQueriesState.of(monitor, concreteIndices, concreteQueryIndex, indexedDocs.queryIndexUuid, clusterState)
                    indexedQueries.put(monitorId, updatedIndexName, IndexedQueries(state, indexedDocs.docIds))
                    currentQueries.add(concreteQueryIndex, indexedDocs.docIds, indexed = true)
                } else {
                    indexedQueries.remove(monitorId, updatedIndexName)
                    currentQueries.unknown()
                }
            }
        }
        // Wazuh: once the queries are indexed again, the documents of queries the monitor no longer lists go.
        // Not when every source index was skipped, which keeps such a run free of index requests.
        if (reuseIndexedQueries && currentQueries.complete && currentQueries.indexed) {
            deleteUnlistedQueries(monitorId, currentQueries.queryIndices, currentQueries.docIds)
        }
    }

    /** Wazuh: the query documents of a monitor that indexDocLevelQueries indexed or found current, by query index. */
    private class CurrentQueryDocs {
        val queryIndices = mutableSetOf<String>()
        val docIds = mutableSetOf<String>()

        /** False when the documents of a source index are not known, for example after a failed bulk item. */
        var complete = true
            private set

        /** True when the queries of a source index were indexed by this call. */
        var indexed = false
            private set

        fun add(queryIndex: String, ids: Set<String>, indexed: Boolean = false) {
            queryIndices.add(queryIndex)
            docIds.addAll(ids)
            if (indexed) this.indexed = true
        }

        fun unknown() {
            complete = false
        }
    }

    /**
     * Wazuh: deletes from [queryIndices] the query documents of [monitorId] other than [docIds].
     *
     * An update of a monitor deletes its query documents before indexing the new ones, but a run of the
     * previous version still in flight can index the previous queries again after that, and runs only add
     * documents. Those queries stayed for good, and a match of any of them failed every run
     * (wazuh/wazuh-indexer#2105). A failure here is logged and leaves them for the next time. Internal, not
     * private, for UnlistedQueriesTests.
     */
    internal suspend fun deleteUnlistedQueries(monitorId: String, queryIndices: Set<String>, docIds: Set<String>) {
        if (queryIndices.isEmpty()) return
        val unlisted = QueryBuilders.boolQuery()
            .filter(QueryBuilders.matchQuery("monitor_id", monitorId).operator(Operator.AND))
            .mustNot(QueryBuilders.idsQuery().addIds(*docIds.toTypedArray()))
        try {
            val response: BulkByScrollResponse = suspendCoroutine { cont ->
                DeleteByQueryRequestBuilder(client, DeleteByQueryAction.INSTANCE)
                    .source(*queryIndices.toTypedArray())
                    .filter(unlisted)
                    .refresh(true)
                    .execute(
                        object : ActionListener<BulkByScrollResponse> {
                            override fun onResponse(response: BulkByScrollResponse) = cont.resume(response)
                            override fun onFailure(t: Exception) = cont.resumeWithException(t)
                        }
                    )
            }
            if (response.deleted > 0) {
                log.info("Monitor $monitorId: deleted ${response.deleted} query documents of queries it no longer lists from $queryIndices")
            }
            response.bulkFailures.forEach {
                log.debug("Monitor $monitorId: could not delete the query document [${it.id}]: ${it.cause}")
            }
        } catch (e: Exception) {
            val message = "Monitor $monitorId: could not delete the query documents of queries it no longer lists from $queryIndices"
            if (isNodeUnavailableFailure(e)) log.debug(message, e) else log.warn(message, e)
        }
    }

    /**
     * Wazuh: the [IndexedQueries] when this node already indexed the queries of [monitor] for [sourceIndex], from the same
     * monitor, source index mappings and query index, and their documents are still there, null otherwise. Internal, not
     * private, for IndexedQueriesTests.
     */
    internal suspend fun queriesAlreadyIndexed(
        monitor: Monitor,
        monitorId: String,
        monitorMetadata: MonitorMetadata,
        sourceIndex: String,
        concreteIndices: List<String>,
        clusterState: ClusterState
    ): IndexedQueries? {
        val indexed = indexedQueries.get(monitorId, sourceIndex) ?: return null
        // The fan-out percolates against the query index of the metadata: no entry, no queries.
        val queryIndex = monitorMetadata.sourceToQueryIndexMapping[sourceIndex + monitor.id] ?: return null
        // updateQueryIndexMappings moves such a monitor to the current write index of its query index alias.
        if (
            queryIndex != monitor.dataSources.queryIndex &&
            monitor.deleteQueryIndexInEveryRun == true &&
            getWriteIndexNameForAlias(monitor.dataSources.queryIndex) != queryIndex
        ) {
            return null
        }
        val queryIndexUuid = clusterState.metadata.indicesLookup[queryIndex]?.writeIndex?.indexUUID ?: return null
        if (indexed.state != IndexedQueriesState.of(monitor, concreteIndices, queryIndex, queryIndexUuid, clusterState)) {
            return null
        }
        // Their documents can be deleted without the monitor changing, for example by a failed update of the monitor.
        val found = countQueryDocs(queryIndex, indexed.docIds)
        if (found != indexed.docIds.size.toLong()) {
            log.debug(
                "Monitor $monitorId: $found of the ${indexed.docIds.size} queries of [$sourceIndex] found in " +
                    "[$queryIndex]. Indexing them again."
            )
            return null
        }
        log.debug("Monitor $monitorId: the ${indexed.docIds.size} queries of [$sourceIndex] are indexed and current in [$queryIndex]")
        return indexed
    }

    /**
     * Wazuh: how many of the documents [docIds] the query index [queryIndex] holds, or -1 when it cannot be
     * told: the queries are then indexed again, as they were before this check existed.
     */
    private suspend fun countQueryDocs(queryIndex: String, docIds: Set<String>): Long {
        val request = SearchRequest(queryIndex).source(
            SearchSourceBuilder().size(0).trackTotalHits(true).query(QueryBuilders.idsQuery().addIds(*docIds.toTypedArray()))
        )
        return try {
            val response: SearchResponse = client.suspendUntil { search(request, it) }
            response.hits.totalHits?.value ?: -1L
        } catch (e: Exception) {
            log.debug("Could not count the queries in [$queryIndex]", e)
            -1L
        }
    }

    /** Wazuh: forgets the queries [monitorId] indexed, so that its next run indexes them again. */
    fun forgetIndexedQueries(monitorId: String) = indexedQueries.forget(monitorId)

    // Wazuh: internal, not private, so that DocLevelMonitorQueriesTests can check the queries it indexes.
    // Returns the documents written when every query was indexed, and null otherwise.
    internal suspend fun doIndexAllQueries(
        concreteQueryIndex: String,
        sourceIndex: String,
        monitorId: String,
        queries: List<DocLevelQuery>,
        flattenPaths: MutableSet<Pair<String, String>>,
        conflictingPaths: Set<String>,
        refreshPolicy: RefreshPolicy,
        indexTimeout: TimeValue,
        subFieldNames: Set<String> = emptySet()
    ): IndexedQueryDocs? {
        val indexRequests = mutableListOf<IndexRequest>()
        val conflictingPathToConcreteIndices = mutableMapOf<String, MutableSet<String>>()
        flattenPaths.forEach { fieldPath ->
            if (conflictingPaths.contains(fieldPath.first)) {
                if (conflictingPathToConcreteIndices.containsKey(fieldPath.first)) {
                    val concreteIndexSet = conflictingPathToConcreteIndices[fieldPath.first]
                    concreteIndexSet!!.add(fieldPath.second)
                    conflictingPathToConcreteIndices[fieldPath.first] = concreteIndexSet
                } else {
                    val concreteIndexSet = mutableSetOf<String>()
                    concreteIndexSet.add(fieldPath.second)
                    conflictingPathToConcreteIndices[fieldPath.first] = concreteIndexSet
                }
            }
        }

        val newQueries = mutableListOf<DocLevelQuery>()
        // Wazuh: the query of the monitor that each new query comes from, by new query id, to name it if it is refused.
        val monitorQueryIds = mutableMapOf<String, String>()
        queries.forEach {
            val filteredConcreteIndices = mutableSetOf<String>()
            var query = it.query
            // Wazuh: the fields the absent-field rewrite below checks. A query without field names, such
            // as a Security Analytics rule that also matches a keyword in any field, still names fields
            // in its text (wazuh/wazuh-indexer-plugins#1747). Read from the query before any rename.
            val fieldNames = fieldNamesOf(it, subFieldNames)
            conflictingPaths.forEach { conflictingPath ->
                if (query.contains(conflictingPath)) {
                    query = transformExistsQuery(query, conflictingPath, "<index>", monitorId)
                    query = renameField(query, conflictingPath, "${conflictingPath}_<index>_$monitorId", subFieldNames)
                    filteredConcreteIndices.addAll(conflictingPathToConcreteIndices[conflictingPath]!!)
                }
            }

            if (filteredConcreteIndices.isNotEmpty()) {
                filteredConcreteIndices.forEach { filteredConcreteIndex ->
                    val newQuery = it.copy(
                        id = "${it.id}_$filteredConcreteIndex",
                        query = query.replace("<index>", filteredConcreteIndex),
                        queryFieldNames = fieldNames
                    )
                    newQueries.add(newQuery)
                    monitorQueryIds[newQuery.id] = it.id
                }
            } else {
                val newQuery = it.copy(id = "${it.id}_$sourceIndex", queryFieldNames = fieldNames)
                newQueries.add(newQuery)
                monitorQueryIds[newQuery.id] = it.id
            }
        }

        val mappedPaths = flattenPaths.mapTo(mutableSetOf()) { it.first }.apply { addAll(conflictingPaths) }

        newQueries.forEach {
            var query = it.query
            flattenPaths.forEach { fieldPath ->
                if (!conflictingPaths.contains(fieldPath.first)) {
                    query = transformExistsQuery(query, fieldPath.first, sourceIndex, monitorId)
                    query = renameField(query, fieldPath.first, "${fieldPath.first}_${sourceIndex}_$monitorId", subFieldNames)
                }
            }
            query = transformAbsentFieldQuery(query, undeclaredFieldsOf(it.queryFieldNames, mappedPaths), subFieldNames)
            val indexRequest = IndexRequest(concreteQueryIndex)
                .id(it.id + "_$monitorId")
                .source(
                    mapOf(
                        "query" to mapOf("query_string" to mapOf("query" to query, "fields" to it.fields)),
                        "monitor_id" to monitorId,
                        "index" to sourceIndex
                    )
                )
            indexRequests.add(indexRequest)
            log.debug("query $query added for execution of monitor $monitorId on index $sourceIndex")
        }
        log.debug("bulk inserting percolate [${queries.size}] queries")
        if (indexRequests.isNotEmpty()) {
            val bulkResponse: BulkResponse = client.suspendUntil {
                client.bulk(
                    BulkRequest().setRefreshPolicy(refreshPolicy).timeout(indexTimeout).add(indexRequests), it
                )
            }
            // Wazuh: the queries refused for a field the query index has no mapping for, and that field, by query id.
            val refused = mutableMapOf<String, String>()
            bulkResponse.forEach { bulkItemResponse ->
                if (bulkItemResponse.isFailed) {
                    val failureMessage = bulkItemResponse.failureMessage
                    val unmappedField = failureMessage?.let { NO_FIELD_MAPPING.find(it)?.groupValues?.get(1) }
                    if (unmappedField != null) {
                        // A field of the query that was neither mapped nor pointed at the sentinel: reported below.
                        val queryId = bulkItemResponse.id.removeSuffix("_$monitorId")
                        refused[monitorQueryIds[queryId] ?: queryId] = unmappedField
                        log.debug(failureMessage)
                    } else if (isNodeUnavailableFailure(bulkItemResponse.failure.cause)) {
                        // The node is shutting down or a peer has gone away: the queries are indexed again on the next run.
                        log.debug(failureMessage)
                    } else {
                        log.error(failureMessage)
                    }
                }
            }
            refusedQueriesMessage(monitorId, sourceIndex, queries.size, refused)?.let { log.warn(it) }
            if (!bulkResponse.hasFailures()) {
                // Wazuh: the concrete index behind the query index alias is read from the responses.
                val queryIndexUuid = bulkResponse.items.mapTo(mutableSetOf()) { it.getResponse<DocWriteResponse>().shardId.index.uuid }.singleOrNull()
                if (queryIndexUuid != null) {
                    return IndexedQueryDocs(queryIndexUuid, indexRequests.mapTo(mutableSetOf()) { it.id() })
                }
            }
        }
        return null
    }

    /**
     * Transforms the query if it includes an _exists_ clause to append the index name and the monitor id to the field value
     */
    private fun transformExistsQuery(query: String, conflictingPath: String, indexName: String, monitorId: String): String {
        return query
            .replace("_exists_: ", "_exists_:") // remove space to read exists query as one string
            .split("\\s+".toRegex())
            .joinToString(separator = " ") { segment ->
                if (segment.contains("_exists_:")) {
                    val trimSegement = segment.trim { it == '(' || it == ')' } // remove any delimiters from ends
                    val (_, value) = trimSegement.split(":", limit = 2) // split into key and value
                    val newString = if (value == conflictingPath)
                        segment.replace(conflictingPath, "${conflictingPath}_${indexName}_$monitorId") else segment
                    newString
                } else {
                    segment
                }
            }
    }

    /**
     * Points clauses over fields that the source index neither maps nor declares at [ABSENT_FIELD_SENTINEL].
     *
     * The percolator refuses to parse a query that references an unmapped field ("No field mapping
     * can be found for the field with name [...]"), so a single such clause silently drops the whole
     * rule and it never produces a finding. That is unrecoverable for a rule whose purpose is to
     * detect a *missing* field: the field never reaches a document, so the source index never maps
     * it, so the rule can never be indexed (wazuh/wazuh-indexer-plugins#1518).
     *
     * A field the index has no mapping for, neither in its `properties` nor in a dynamic template (see
     * [sourceProperties]), is absent from every document it can map. Pointing the clause at a field that
     * is mapped in the query index but never present in a percolated document preserves that meaning:
     * `<absent field>: <anything>` and `_exists_:<absent field>` are false, `NOT _exists_:<absent field>`
     * is true. If the source index maps the field later, its mapping version changes and the queries are
     * indexed again, renamed like any mapped field.
     */
    internal fun transformAbsentFieldQuery(
        query: String,
        absentFields: Collection<String>,
        subFieldNames: Set<String> = emptySet()
    ): String {
        if (absentFields.isEmpty()) return query
        // Read `_exists_: field` as a single token, the same way transformExistsQuery does.
        var transformed = query.replace("_exists_: ", "_exists_:")
        absentFields.forEach { field ->
            transformed = transformed.replace(valueClauseOf(field, subFieldNames), ABSENT_FIELD_SENTINEL)
            transformed = transformed.replace(existsClauseOf(field), ABSENT_FIELD_SENTINEL)
        }
        return transformed
    }

    // Only whole field names in a field position, so that neither the `name` of `user.name` nor a
    // `user.name` inside a matched value is rewritten. Wazuh: a clause over a sub-field of the field
    // (`field.<sub>:`) is a clause over the field, so it goes with it.
    private fun valueClauseOf(field: String, subFieldNames: Set<String> = emptySet()) =
        Regex("(?<![\\w.])${Regex.escape(field)}${subFieldSuffixPattern(subFieldNames)}(?=:)")
    private fun existsClauseOf(field: String) = Regex("(?<=_exists_:)${Regex.escape(field)}(?![\\w.])")

    /** Wazuh: an optional `.<sub>` for one of [subFieldNames], as a regular expression. */
    private fun subFieldSuffixPattern(subFieldNames: Set<String>): String =
        if (subFieldNames.isEmpty()) "" else subFieldNames.joinToString("|", "(?:\\.(?:", "))?") { Regex.escape(it) }

    /**
     * Wazuh: renames the clauses over [field] in [query] to [newName], and the clauses over its sub-fields to the
     * same sub-fields of [newName]: `field:` and `field.<sub>:`.
     */
    private fun renameField(query: String, field: String, newName: String, subFieldNames: Set<String>): String {
        var renamed = query.replace("$field:", "$newName:")
        subFieldNames.forEach { sub -> renamed = renamed.replace("$field.$sub:", "$newName.$sub:") }
        return renamed
    }

    /** Wazuh: the names of the sub-fields that the query index mappings of [dataSources] configure. */
    internal fun subFieldNamesOf(dataSources: DataSources): Set<String> =
        dataSources.queryIndexMappingsByType.values.flatMapTo(sortedSetOf()) { DataSources.subFieldParameters(it).keys }

    /**
     * Wazuh: the sub-fields that [queries] name, by the path of the field they belong to: `a.b.cased:` names the
     * `cased` sub-field of `a.b`. Only these fields get the sub-field in the query index, so a monitor whose rules
     * never ask for one indexes each value once.
     */
    internal fun subFieldReferencesIn(queries: List<DocLevelQuery>, subFieldNames: Set<String>): Map<String, Set<String>> {
        if (subFieldNames.isEmpty()) return emptyMap()
        val references = mutableMapOf<String, MutableSet<String>>()
        queries.forEach { query ->
            val masked = query.query.replace(QUERY_LITERAL, " ")
            FIELD_BEFORE_COLON.findAll(masked).forEach { match ->
                val name = match.groupValues[1]
                subFieldNames.firstOrNull { name.endsWith(".$it") }?.let { sub ->
                    references.getOrPut(name.removeSuffix(".$sub")) { sortedSetOf() }.add(sub)
                }
            }
        }
        return references
    }

    /**
     * Wazuh: the `fields` of a query index field whose source mapping is [props], with the sub-fields of
     * [referenced] that [parameters] configure, or null when it adds none.
     *
     * A sub-field has the type of the field and the parameters configured for it. It keeps the field's
     * `ignore_above`, so both forms index the same values.
     */
    @Suppress("UNCHECKED_CAST")
    internal fun subFieldMappings(
        props: Map<String, Any>,
        parameters: Map<String, String>,
        referenced: Set<String>?
    ): MutableMap<String, Any>? {
        if (referenced.isNullOrEmpty()) return null
        val configured = DataSources.subFieldParameters(parameters)
        val fields = (props[FIELDS] as? Map<String, Any>)?.toMutableMap() ?: mutableMapOf()
        var added = false
        referenced.forEach { sub ->
            val subParameters = configured[sub] ?: return@forEach
            val mapping = mutableMapOf<String, Any>(TYPE to props.getValue(TYPE))
            mapping.putAll(subParameters)
            props[IGNORE_ABOVE]?.let { mapping[IGNORE_ABOVE] = it }
            fields[sub] = mapping
            added = true
        }
        return if (added) fields else null
    }

    /**
     * Gives the field names a `query_string` query refers to: the names before a `:` and the names after
     * `_exists_:`.
     *
     * Quoted values, regular expressions and escaped characters are skipped, so a `:` inside a matched
     * value is not read as a field. A term with no field, such as `"DataError"`, names none.
     */
    internal fun fieldNamesIn(query: String, subFieldNames: Set<String> = emptySet()): Set<String> {
        val masked = query.replace(QUERY_LITERAL, " ").replace("_exists_: ", "_exists_:")
        val names = mutableSetOf<String>()
        // Wazuh: a sub-field (`field.<sub>`) names its field.
        FIELD_BEFORE_COLON.findAll(masked).forEach { match ->
            val name = match.groupValues[1]
            names.add(subFieldNames.firstOrNull { name.endsWith(".$it") }?.let { name.removeSuffix(".$it") } ?: name)
        }
        EXISTS_FIELD.findAll(masked).forEach { names.add(it.groupValues[1]) }
        names.remove("_exists_")
        return names
    }

    /** Wazuh: the fields [query] refers to: its field names, or the names in its text when it carries none. */
    private fun fieldNamesOf(query: DocLevelQuery, subFieldNames: Set<String> = emptySet()): List<String> =
        query.queryFieldNames.ifEmpty { fieldNamesIn(query.query, subFieldNames).toList() }

    /** Wazuh: the fields [queries] refer to, without the metadata fields, which no index maps. */
    fun queryFieldNamesOf(queries: List<DocLevelQuery>, subFieldNames: Set<String> = emptySet()): Set<String> =
        queries.flatMapTo(mutableSetOf()) { fieldNamesOf(it, subFieldNames) }.apply { removeAll(METADATA_FIELDS) }

    /** Wazuh: the ones of [fieldNames] that [transformAbsentFieldQuery] points at the sentinel, given the mapped paths. */
    private fun undeclaredFieldsOf(fieldNames: Collection<String>, mappedPaths: Set<String>): List<String> =
        fieldNames.filterNot { mappedPaths.contains(it) || METADATA_FIELDS.contains(it) }

    /**
     * Wazuh: the `properties` of a source index [mapping], plus the leaf its dynamic templates declare for
     * each of [fieldNames] that it does not map yet. Null when the index has no field at all.
     *
     * Event indices are `strict_allow_templates`: a dynamic template declares each field, and the index
     * maps it when the first document carries it. A query over a field not mapped yet was pointed at
     * [ABSENT_FIELD_SENTINEL] and could not match: on a new index, and again after every rollover, until a
     * later run indexed the queries again (wazuh/wazuh-indexer-alerting#195). The template already gives
     * the mapping the field will have, so the field counts as mapped from the start, and the first
     * document that carries it is evaluated against the real query.
     */
    @Suppress("UNCHECKED_CAST")
    internal fun sourceProperties(mapping: Map<String, Any>?, fieldNames: Collection<String>): MutableMap<String, Any>? {
        val properties = mapping?.get(PROPERTIES) as? MutableMap<String, Any>
        val templates = mapping?.get(DYNAMIC_TEMPLATES) as? List<*>
        if (templates.isNullOrEmpty() || fieldNames.isEmpty()) return properties
        val declared = properties ?: mutableMapOf()
        fieldNames.forEach { declareField(declared, it, mapping?.get(DYNAMIC), templates) }
        return declared.takeIf { properties != null || it.isNotEmpty() }
    }

    /**
     * Wazuh: adds to [properties] the leaf that [templates] declare for [field], unless the index maps the
     * field already or could not map it: under a field that is not an object, under a nested or disabled
     * object, or where `dynamic` does not let templates apply.
     */
    @Suppress("UNCHECKED_CAST")
    private fun declareField(properties: MutableMap<String, Any>, field: String, rootDynamic: Any?, templates: List<*>) {
        val path = field.split(".")
        if (path.any { it.isEmpty() }) return
        var dynamic = rootDynamic
        var children: Map<String, Any>? = properties
        for (name in path.dropLast(1)) {
            val parent = children?.get(name) as? Map<String, Any>
            if (parent != null) {
                val type = parent[TYPE]
                if ((type != null && type != OBJECT) || parent["enabled"] == false) return
                dynamic = parent[DYNAMIC] ?: dynamic
            }
            children = parent?.get(PROPERTIES) as? Map<String, Any>
        }
        if (children?.containsKey(path.last()) == true) return
        if (dynamic != null && dynamic.toString() !in DYNAMIC_WITH_TEMPLATES) return
        val leaf = declaredLeaf(field, templates) ?: return

        var target = properties
        for (name in path.dropLast(1)) {
            val parent = target.getOrPut(name) { mutableMapOf<String, Any>() } as MutableMap<String, Any>
            // An object without fields is rendered as {"type": "object"}, which the traversal reads as a leaf.
            parent.remove(TYPE)
            target = parent.getOrPut(PROPERTIES) { mutableMapOf<String, Any>() } as MutableMap<String, Any>
        }
        target[path.last()] = leaf
    }

    /**
     * Wazuh: the mapping that the first of [dynamicTemplates] to match [field] gives it, or null when none
     * matches or when its mapping cannot be told before a document arrives.
     *
     * The templates are tried in order and the first match decides, as when a document is indexed. One
     * that depends on the value (`match_mapping_type`), fills its mapping from the document or maps an
     * object ends the search with no mapping. A later template is not tried: a query stored against a
     * type the source index then contradicts would break the mapping of the query index.
     */
    @Suppress("UNCHECKED_CAST")
    internal fun declaredLeaf(field: String, dynamicTemplates: List<*>): MutableMap<String, Any>? {
        val name = field.substringAfterLast('.')
        for (entry in dynamicTemplates) {
            val template = (entry as? Map<*, *>)?.values?.firstOrNull() as? Map<String, Any> ?: continue
            val regex = template["match_pattern"] == "regex"
            fun matches(key: String, value: String): Boolean? = (template[key] as? String)?.let {
                if (regex) Regex(it).matches(value) else org.opensearch.common.regex.Regex.simpleMatch(it, value)
            }
            try {
                if (matches("path_match", field) == false || matches("match", name) == false) continue
                if (matches("path_unmatch", field) == true || matches("unmatch", name) == true) continue
            } catch (e: PatternSyntaxException) {
                // An index created before such patterns were refused: whether it applies cannot be told.
                return null
            }

            val mapping = template["mapping"] as? Map<String, Any> ?: return null
            val type = mapping[TYPE] as? String ?: return null
            val fromDocument = template.containsKey("match_mapping_type") || TEMPLATE_PLACEHOLDERS.any { mapping.toString().contains(it) }
            return if (fromDocument || type == OBJECT || type == NESTED) null else mapping.toMutableMap()
        }
        return null
    }

    /**
     * Wazuh: the log line for the queries of [monitorId] that name a field [sourceIndex] neither maps nor
     * declares, or null when they are the ones last reported for [sourceIndexKey] or there is none.
     *
     * Such a clause is stored against [ABSENT_FIELD_SENTINEL] and matches no document, which looks the same
     * as a query with nothing to match. Internal, not private, for DocLevelMonitorQueriesTests.
     */
    internal fun undeclaredFieldsMessage(
        monitorId: String,
        sourceIndex: String,
        sourceIndexKey: String,
        queries: List<DocLevelQuery>,
        mappedPaths: Set<String>,
        subFieldNames: Set<String> = emptySet()
    ): String? {
        val undeclared = queries.associate { query ->
            // The field names of a query can be the ones of the whole monitor: only those it has a clause over count.
            val text = query.query.replace("_exists_: ", "_exists_:")
            query.id to undeclaredFieldsOf(fieldNamesOf(query, subFieldNames), mappedPaths)
                .filter { valueClauseOf(it, subFieldNames).containsMatchIn(text) || existsClauseOf(it).containsMatchIn(text) }
                .sorted()
        }.filterValues { it.isNotEmpty() }
        if (!indexedQueries.undeclaredFieldsChanged(monitorId, sourceIndexKey, undeclared) || undeclared.isEmpty()) return null
        return "Monitor $monitorId: ${undeclared.size} of its ${queries.size} queries name fields that [$sourceIndex] neither maps " +
            "nor declares in a dynamic template. Their clauses over those fields match no document until it does: " +
            undeclared.entries.joinToString("; ") { "${it.key} ${it.value}" }
    }

    /**
     * Wazuh: the log line for the queries of [monitorId] over [sourceIndex] that the query index refused because they
     * name a field it has no mapping for, given by query id in [refused], or null when they are the ones last reported
     * for [sourceIndex] or there is none.
     *
     * Every field read from a query is mapped in the query index or pointed at [ABSENT_FIELD_SENTINEL], so a refused
     * field is one that was missed. The query is not stored and matches no document. While one is refused, every run
     * indexes the queries again, so the line is logged only when the refused queries change. Internal, not private,
     * for DocLevelMonitorQueriesTests.
     */
    internal fun refusedQueriesMessage(monitorId: String, sourceIndex: String, queryCount: Int, refused: Map<String, String>): String? {
        if (!indexedQueries.refusedQueriesChanged(monitorId, sourceIndex, refused) || refused.isEmpty()) return null
        return "Monitor $monitorId: the query index refused ${refused.size} of its $queryCount queries over [$sourceIndex], which " +
            "name a field it has no mapping for. They match no document: " +
            refused.toSortedMap().entries.joinToString("; ") { "${it.key} [${it.value}]" }
    }

    private suspend fun updateQueryIndexMappings(
        monitor: Monitor,
        monitorMetadata: MonitorMetadata,
        sourceIndex: String,
        sourceIndexFieldLimit: Long,
        updatedProperties: MutableMap<String, Any>,
        indexTimeout: TimeValue,
        queryIndexResolver: QueryIndexWriteIndexResolver = QueryIndexWriteIndexResolver()
    ): Pair<AcknowledgedResponse, String> {
        var targetQueryIndex = monitorMetadata.sourceToQueryIndexMapping[sourceIndex + monitor.id]
        if (
            targetQueryIndex == null || (
                targetQueryIndex != monitor.dataSources.queryIndex &&
                    monitor.deleteQueryIndexInEveryRun == true
                )
        ) {
            // queryIndex is alias which will always have only 1 backing index which is writeIndex
            // This is due to a fact that that _rollover API would maintain only single index under alias
            // if you don't add is_write_index setting when creating index initially
            targetQueryIndex = queryIndexResolver.resolve(monitor.dataSources.queryIndex)
            if (targetQueryIndex == null) {
                // The alias' write-index metadata can lag briefly behind an index creation/rollover on this
                // node's local cluster state view. Skip this run instead of failing the whole monitor; the
                // next scheduled run will pick it up once the cluster state has caught up.
                //
                // Drop any previously mapped concrete index for this source index: no queries were indexed for
                // it in this run, and the mapping may point at an index that was just deleted and recreated.
                // Leaving it in place would make the fan-out percolate against a stale or missing index.
                monitorMetadata.sourceToQueryIndexMapping.remove(sourceIndex + monitor.id)
                log.warn(
                    "Monitor ${monitor.id}: write index for queryIndex alias:${monitor.dataSources.queryIndex} " +
                        "not resolved after retries. Skipping this run for source index [$sourceIndex]."
                )
                return Pair(AcknowledgedResponse(false), "")
            }
            monitorMetadata.sourceToQueryIndexMapping[sourceIndex + monitor.id] = targetQueryIndex
        }
        val updateMappingRequest = PutMappingRequest(targetQueryIndex)
        updateMappingRequest.source(mapOf<String, Any>("properties" to updatedProperties))
        var updateMappingResponse = AcknowledgedResponse(false)
        try {
            // Adjust max field limit in mappings for query index, if needed.
            adjustMaxFieldLimitForQueryIndex(sourceIndexFieldLimit, targetQueryIndex)
            updateMappingResponse = client.suspendUntil {
                client.admin().indices().putMapping(updateMappingRequest, it)
            }
            return Pair(updateMappingResponse, targetQueryIndex)
        } catch (e: Exception) {
            val unwrappedException = ExceptionsHelper.unwrapCause(e) as Exception
            log.debug("exception after rollover queryIndex index: $targetQueryIndex exception: ${unwrappedException.message}")
            // If we reached limit for total number of fields in mappings, do a rollover here
            if (unwrappedException.message?.contains("Limit of total fields") == true) {
                try {
                    // Do queryIndex rollover
                    targetQueryIndex = rolloverQueryIndex(monitor)
                    // Adjust max field limit in mappings for new index.
                    adjustMaxFieldLimitForQueryIndex(sourceIndexFieldLimit, targetQueryIndex)
                    // PUT mappings to newly created index
                    val updateMappingRequest = PutMappingRequest(targetQueryIndex)
                    updateMappingRequest.source(mapOf<String, Any>("properties" to updatedProperties))
                    updateMappingResponse = client.suspendUntil {
                        client.admin().indices().putMapping(updateMappingRequest, it)
                    }
                } catch (e: Exception) {
                    // If we reached limit for total number of fields in mappings after rollover
                    // it means that source index has more then (FIELD_LIMIT - 3) fields (every query index has 3 fields defined)
                    // TODO maybe split queries/mappings between multiple query indices?
                    val unwrappedException = ExceptionsHelper.unwrapCause(e) as Exception
                    log.debug("exception after rollover queryIndex index: $targetQueryIndex exception: ${unwrappedException.message}")
                    if (unwrappedException.message?.contains("Limit of total fields") == true) {
                        val errorMessage =
                            "Monitor [${monitorMetadata.monitorId}] can't process index [$sourceIndex] due to field mapping limit"
                        log.error(errorMessage)
                        throw AlertingException(errorMessage, RestStatus.INTERNAL_SERVER_ERROR, e)
                    } else {
                        throw AlertingException.wrap(e)
                    }
                }
            } else if (isNodeUnavailableFailure(e)) {
                // The node is shutting down or a peer has gone away. Rebuilding the query index cannot help: the run is
                // abandoned and retried on the next schedule, not failed.
                log.debug(
                    "Doc level monitor ${monitor.id}: PUT mapping on queryIndex: $targetQueryIndex did not complete: node is closing",
                    e
                )
                throw AlertingException.wrap(unwrappedException)
            } else {
                // retry with deleting query index
                if (monitor.deleteQueryIndexInEveryRun == true) {
                    try {
                        log.error(
                            "unknown exception during PUT mapping on queryIndex: $targetQueryIndex, " +
                                "retrying with deletion of query index",
                            e
                        )
                        if (docLevelQueryIndexExists(monitor.dataSources)) {
                            val ack = monitorCtx.docLevelMonitorQueries!!.deleteDocLevelQueryIndex(monitor.dataSources)
                            if (!ack) {
                                log.error(
                                    "Deletion of concrete queryIndex:${monitor.dataSources.queryIndex} is not ack'd! " +
                                        "for monitor ${monitor.id}"
                                )
                            }
                        }
                        initDocLevelQueryIndex(monitor.dataSources)
                        indexDocLevelQueries(
                            monitor = monitor,
                            monitorId = monitor.id,
                            monitorMetadata,
                            indexTimeout = indexTimeout
                        )
                    } catch (e: Exception) {
                        val message = "Doc level monitor ${monitor.id}: unknown exception during " +
                            "PUT mapping on queryIndex: $targetQueryIndex"
                        if (isNodeUnavailableFailure(e)) {
                            // The node closed while the query index was being rebuilt: the run is abandoned, not failed.
                            log.debug(message, e)
                        } else {
                            log.error(message, e)
                        }
                        val unwrappedException = ExceptionsHelper.unwrapCause(e) as Exception
                        throw AlertingException.wrap(unwrappedException)
                    }
                } else {
                    log.error(
                        "Doc level monitor ${monitor.id}: unknown exception during " +
                            "PUT mapping on queryIndex: $targetQueryIndex",
                        e
                    )
                    val unwrappedException = ExceptionsHelper.unwrapCause(e) as Exception
                    throw AlertingException.wrap(unwrappedException)
                }
            }
        }
        // We did rollover, so try to apply mappings again on new targetQueryIndex
        if (targetQueryIndex.isNotEmpty()) {
            // add newly created index to monitor's metadata object so that we can fetch it later on, when either applying mappings or running queries
            monitorMetadata.sourceToQueryIndexMapping[sourceIndex + monitor.id] = targetQueryIndex
        } else {
            val failureMessage = "Failed to resolve targetQueryIndex!"
            log.error(failureMessage)
            throw AlertingException(failureMessage, RestStatus.INTERNAL_SERVER_ERROR, IllegalStateException(failureMessage))
        }
        return Pair(updateMappingResponse, targetQueryIndex)
    }

    /**
     * merge conflicting leaf fields in the mapping tree
     */
    private fun mergeConflictingFields(oldField: Map<String, Any>, newField: Map<String, Any>): Map<String, Any> {
        val mergedField = mutableMapOf<String, Any>()
        oldField.entries.forEach {
            if (newField.containsKey(it.key)) {
                if (it.value is Map<*, *> && newField[it.key] is Map<*, *>) {
                    mergedField[it.key] =
                        mergeConflictingFields(it.value as Map<String, Any>, newField[it.key] as Map<String, Any>)
                } else {
                    mergedField[it.key] = it.value
                }
            } else {
                mergedField[it.key] = it.value
            }
        }

        newField.entries.forEach {
            if (!oldField.containsKey(it.key)) {
                mergedField[it.key] = it.value
            }
        }
        return mergedField
    }

    /**
     * Wazuh: whether two leaf mappings are the same, taking 1000 and 1000.0 as one number: a dynamic template
     * holds a parameter as it was written and a mapping as the field stores it (`scaling_factor`).
     */
    private fun sameMapping(a: Any?, b: Any?): Boolean = when {
        a is Number && b is Number -> a.toDouble() == b.toDouble()
        a is Map<*, *> && b is Map<*, *> -> a.size == b.size && a.all { (key, value) -> b.containsKey(key) && sameMapping(value, b[key]) }
        else -> a == b
    }

    /**
     * get all fields which have same name but different mappings belonging to an index pattern
     *
     * Wazuh: the fields that [queries] name and an index only declares count as mapped, as in
     * [indexDocLevelQueries]: the queries and the documents are renamed from this set, so both have to read
     * the same mappings. A single index has nothing to conflict with, so its mapping is not read.
     */
    fun getAllConflictingFields(
        clusterState: ClusterState,
        concreteIndices: List<String>,
        queries: List<DocLevelQuery>,
        subFieldNames: Set<String> = emptySet()
    ): Set<String> {
        if (concreteIndices.size < 2) return emptySet()
        val fieldNames = queryFieldNamesOf(queries, subFieldNames)
        val conflictingFields = mutableSetOf<String>()
        val allFlattenPaths = mutableMapOf<String, MutableMap<String, Any>>()
        concreteIndices.forEach { concreteIndexName ->
            if (clusterState.routingTable.hasIndex(concreteIndexName)) {
                val indexMetadata = clusterState.metadata.index(concreteIndexName)
                val properties = sourceProperties(indexMetadata.mapping()?.sourceAsMap, fieldNames)
                if (properties != null) {
                    // Node processor function is used to process leaves of index mappings tree
                    //
                    val leafNodeProcessor =
                        fun(fieldName: String, _: String, props: MutableMap<String, Any>): Triple<String, String, MutableMap<String, Any>> {
                            return Triple(fieldName, fieldName, props)
                        }
                    // Traverse and update index mappings here while extracting flatten field paths
                    val flattenPaths = mutableMapOf<String, MutableMap<String, Any>>()
                    traverseMappingsAndUpdate(properties, "", leafNodeProcessor, flattenPaths)

                    flattenPaths.forEach {
                        if (allFlattenPaths.containsKey(it.key) && !sameMapping(allFlattenPaths[it.key], it.value)) {
                            conflictingFields.add(it.key)
                        }
                        allFlattenPaths.putIfAbsent(it.key, it.value)
                    }
                }
            }
        }
        return conflictingFields
    }

    /**
     * checks the max field limit for a concrete index
     */
    private suspend fun checkMaxFieldLimit(sourceIndex: String): Long {
        val getSettingsResponse: GetSettingsResponse = client.suspendUntil {
            admin().indices().getSettings(GetSettingsRequest().indices(sourceIndex), it)
        }
        return getSettingsResponse.getSetting(sourceIndex, INDEX_MAPPING_TOTAL_FIELDS_LIMIT_SETTING.key)?.toLong() ?: 1000L
    }

    /**
     * Adjusts max field limit index setting for query index if source index has higher limit.
     * This will prevent max field limit exception, when source index has more fields then query index limit
     */
    private suspend fun adjustMaxFieldLimitForQueryIndex(sourceIndexFieldLimit: Long, concreteQueryIndex: String) {
        val getSettingsResponse: GetSettingsResponse = client.suspendUntil {
            admin().indices().getSettings(GetSettingsRequest().indices(concreteQueryIndex), it)
        }
        val queryIndexLimit =
            getSettingsResponse.getSetting(concreteQueryIndex, INDEX_MAPPING_TOTAL_FIELDS_LIMIT_SETTING.key)?.toLong() ?: 1000L
        // Our query index initially has 3 fields we defined and 5 more builtin metadata fields in mappings so we have to account for that
        if (sourceIndexFieldLimit > (queryIndexLimit - QUERY_INDEX_BASE_FIELDS_COUNT)) {
            val updateSettingsResponse: AcknowledgedResponse = client.suspendUntil {
                admin().indices().updateSettings(
                    UpdateSettingsRequest(concreteQueryIndex).settings(
                        Settings.builder().put(
                            INDEX_MAPPING_TOTAL_FIELDS_LIMIT_SETTING.key,
                            sourceIndexFieldLimit + QUERY_INDEX_BASE_FIELDS_COUNT
                        )
                    ),
                    it
                )
            }
        }
    }

    private suspend fun rolloverQueryIndex(monitor: Monitor): String {
        val queryIndex = monitor.dataSources.queryIndex
        val queryIndexPattern = monitor.dataSources.queryIndex + INDEX_PATTERN_SUFFIX

        val request = RolloverRequest(queryIndex, null)
        request.createIndexRequest.index(queryIndexPattern)
            .mapping(docLevelQueriesMappings())
            .settings(docLevelQueriesSettings())
        val response: RolloverResponse = client.suspendUntil {
            client.admin().indices().rolloverIndex(request, it)
        }
        if (response.isRolledOver == false) {
            val message = "failed to rollover queryIndex:$queryIndex queryIndexPattern:$queryIndexPattern"
            log.error(message)
            throw AlertingException.wrap(
                OpenSearchStatusException(message, RestStatus.INTERNAL_SERVER_ERROR)
            )
        }
        return response.newIndex
    }

    /**
     * Resolves the write index behind a monitor's queryIndex alias, remembering a failure for the rest of the
     * run. A successful resolution is never cached: [rolloverQueryIndex] can move the alias mid-run, so each
     * source index must see the current write index.
     */
    private inner class QueryIndexWriteIndexResolver {
        private var unresolved = false

        suspend fun resolve(alias: String): String? {
            if (unresolved) return null
            return getWriteIndexNameForAliasWithRetry(alias).also { if (it == null) unresolved = true }
        }
    }

    private suspend fun getWriteIndexNameForAliasWithRetry(alias: String, maxAttempts: Int = 3): String? {
        repeat(maxAttempts) { attempt ->
            val writeIndex = getWriteIndexNameForAlias(alias)
            if (writeIndex != null) return writeIndex
            if (attempt < maxAttempts - 1) delay(100L * (attempt + 1))
        }
        return null
    }

    private fun getWriteIndexNameForAlias(alias: String): String? {
        return this.clusterService.state().metadata().indicesLookup?.get(alias)?.writeIndex?.index?.name
    }
}
