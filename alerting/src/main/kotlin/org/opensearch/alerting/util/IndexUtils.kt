/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.util

import org.opensearch.action.admin.indices.mapping.put.PutMappingRequest
import org.opensearch.action.support.IndicesOptions
import org.opensearch.action.support.clustermanager.AcknowledgedResponse
import org.opensearch.alerting.alerts.AlertIndices
import org.opensearch.alerting.comments.CommentsIndices
import org.opensearch.alerting.core.ScheduledJobIndices
import org.opensearch.cluster.ClusterState
import org.opensearch.cluster.metadata.IndexAbstraction
import org.opensearch.cluster.metadata.IndexMetadata
import org.opensearch.cluster.metadata.IndexNameExpressionResolver
import org.opensearch.cluster.service.ClusterService
import org.opensearch.common.xcontent.LoggingDeprecationHandler
import org.opensearch.common.xcontent.XContentHelper
import org.opensearch.common.xcontent.XContentType
import org.opensearch.commons.alerting.util.IndexUtils
import org.opensearch.core.action.ActionListener
import org.opensearch.core.xcontent.NamedXContentRegistry
import org.opensearch.core.xcontent.XContentParser
import org.opensearch.transport.client.IndicesAdminClient
import java.util.concurrent.ConcurrentHashMap

class IndexUtils {

    companion object {
        const val _META = "_meta"
        const val SCHEMA_VERSION = "schema_version"

        var scheduledJobIndexSchemaVersion: Int
            private set
        var alertIndexSchemaVersion: Int
            private set
        var findingIndexSchemaVersion: Int
            private set
        var alertingCommentIndexSchemaVersion: Int
            private set

        var scheduledJobIndexUpdated: Boolean = false
            private set
        var alertIndexUpdated: Boolean = false
            private set
        var findingIndexUpdated: Boolean = false
            private set
        var commentsIndexUpdated: Boolean = false
            private set
        var lastUpdatedAlertHistoryIndex: String? = null
        var lastUpdatedFindingHistoryIndex: String? = null
        var lastUpdatedCommentsHistoryIndex: String? = null

        init {
            scheduledJobIndexSchemaVersion = getSchemaVersion(ScheduledJobIndices.scheduledJobMappings())
            alertIndexSchemaVersion = getSchemaVersion(AlertIndices.alertMapping())
            findingIndexSchemaVersion = getSchemaVersion(AlertIndices.findingMapping())
            alertingCommentIndexSchemaVersion = getSchemaVersion(CommentsIndices.commentsMapping())
        }

        @JvmStatic
        fun scheduledJobIndexUpdated() {
            scheduledJobIndexUpdated = true
        }

        @JvmStatic
        fun alertIndexUpdated() {
            alertIndexUpdated = true
        }

        @JvmStatic
        fun findingIndexUpdated() {
            findingIndexUpdated = true
        }

        @JvmStatic
        fun commentsIndexUpdated() {
            commentsIndexUpdated = true
        }

        @JvmStatic
        fun getSchemaVersion(mapping: String): Int {
            val xcp = XContentType.JSON.xContent().createParser(
                NamedXContentRegistry.EMPTY,
                LoggingDeprecationHandler.INSTANCE, mapping
            )

            while (!xcp.isClosed) {
                val token = xcp.currentToken()
                if (token != null && token != XContentParser.Token.END_OBJECT && token != XContentParser.Token.START_OBJECT) {
                    if (xcp.currentName() != _META) {
                        xcp.nextToken()
                        xcp.skipChildren()
                    } else {
                        while (xcp.nextToken() != XContentParser.Token.END_OBJECT) {
                            when (xcp.currentName()) {
                                SCHEMA_VERSION -> {
                                    val version = xcp.intValue()
                                    require(version > -1)
                                    return version
                                }
                                else -> xcp.nextToken()
                            }
                        }
                    }
                }
                xcp.nextToken()
            }
            return IndexUtils.NO_SCHEMA_VERSION
        }

        @JvmStatic
        fun getIndexNameWithAlias(clusterState: ClusterState, alias: String): String {
            return clusterState.metadata.indices.entries.first { it.value.aliases.containsKey(alias) }.key
        }

        @JvmStatic
        fun shouldUpdateIndex(index: IndexMetadata, mapping: String): Boolean {
            var oldVersion = IndexUtils.NO_SCHEMA_VERSION
            val newVersion = getSchemaVersion(mapping)

            val indexMapping = index.mapping()?.sourceAsMap()
            if (indexMapping != null && indexMapping.containsKey(_META) && indexMapping[_META] is HashMap<*, *>) {
                val metaData = indexMapping[_META] as HashMap<*, *>
                if (metaData.containsKey(SCHEMA_VERSION)) {
                    oldVersion = metaData[SCHEMA_VERSION] as Int
                }
            }
            return newVersion > oldVersion
        }

        /** The mappings parsed by [shouldUpdateIndexMapping], without their `_meta`, by their JSON. */
        private val parsedMappings = ConcurrentHashMap<String, Map<String, Any?>>()

        /**
         * Whether [mapping] has to be put on [index]. An index with an older schema version always gets it, and one with a
         * newer schema version never does. At the same schema version, it gets it only when it does not hold every
         * definition of [mapping] other than `_meta`, which catches a mapping changed without a schema version bump.
         */
        @JvmStatic
        fun shouldUpdateIndexMapping(index: IndexMetadata, mapping: String): Boolean {
            val indexMapping = index.mapping()?.sourceAsMap() ?: return true
            val metaData = indexMapping[_META] as? Map<*, *>
            val oldVersion = metaData?.get(SCHEMA_VERSION) as? Int ?: IndexUtils.NO_SCHEMA_VERSION
            val newVersion = getSchemaVersion(mapping)
            if (oldVersion != newVersion) return newVersion > oldVersion
            val expected = parsedMappings.computeIfAbsent(mapping) {
                XContentHelper.convertToMap(XContentType.JSON.xContent(), it, false) - _META
            }
            return !containsMapping(indexMapping, expected)
        }

        /**
         * Whether [actual] holds every key of [expected] with the same value, ignoring the keys only [actual] has. Values
         * other than objects and lists are compared as text, because a stored mapping keeps some booleans as strings.
         */
        private fun containsMapping(actual: Any?, expected: Any?): Boolean = when (expected) {
            is Map<*, *> -> actual is Map<*, *> &&
                expected.all { (key, value) -> actual.containsKey(key) && containsMapping(actual[key], value) }
            is List<*> -> actual is List<*> && actual.size == expected.size &&
                actual.zip(expected).all { (a, e) -> containsMapping(a, e) }
            else -> actual?.toString() == expected?.toString()
        }

        /** The index [alias] writes to, or the first index that holds [alias] when it has no write index. */
        @JvmStatic
        fun getWriteIndexNameWithAlias(clusterState: ClusterState, alias: String): String =
            getWriteIndex(alias, clusterState) ?: getIndexNameWithAlias(clusterState, alias)

        @JvmStatic
        fun updateIndexMapping(
            index: String,
            mapping: String,
            clusterState: ClusterState,
            client: IndicesAdminClient,
            actionListener: ActionListener<AcknowledgedResponse>
        ) {
            if (clusterState.metadata.indices.containsKey(index)) {
                if (shouldUpdateIndex(clusterState.metadata.indices[index]!!, mapping)) {
                    val putMappingRequest: PutMappingRequest = PutMappingRequest(index).source(mapping, XContentType.JSON)
                    client.putMapping(putMappingRequest, actionListener)
                } else {
                    actionListener.onResponse(AcknowledgedResponse(true))
                }
            }
        }

        @JvmStatic
        fun resolveAllIndices(indices: List<String>, clusterService: ClusterService, resolver: IndexNameExpressionResolver): List<String> {
            val result = mutableListOf<String>()

            indices.forEach { index ->
                val concreteIndices = resolver.concreteIndexNames(
                    clusterService.state(),
                    IndicesOptions.lenientExpand(),
                    true,
                    index
                )
                result.addAll(concreteIndices)
            }

            return result
        }

        @JvmStatic
        fun isDataStream(name: String, clusterState: ClusterState): Boolean {
            return clusterState.metadata().dataStreams().containsKey(name)
        }

        @JvmStatic
        fun isAlias(name: String, clusterState: ClusterState): Boolean {
            return clusterState.metadata().hasAlias(name)
        }

        @JvmStatic
        fun getWriteIndex(index: String, clusterState: ClusterState): String? {
            if (isAlias(index, clusterState) || isDataStream(index, clusterState)) {
                val metadata = clusterState.metadata.indicesLookup[index]?.writeIndex
                if (metadata != null) {
                    return metadata.index.name
                }
            }
            return null
        }

        @JvmStatic
        fun getNewestIndicesByCreationDate(concreteIndices: List<String>, clusterState: ClusterState, thresholdDate: Long): List<String> {
            val filteredIndices = mutableListOf<String>()
            val lookup = clusterState.metadata().indicesLookup
            concreteIndices.forEach { indexName ->
                val index = lookup[indexName]
                val indexMetadata = clusterState.metadata.index(indexName)
                if (index != null && index.type == IndexAbstraction.Type.CONCRETE_INDEX) {
                    if (indexMetadata.creationDate >= thresholdDate) {
                        filteredIndices.add(indexName)
                    }
                }
            }
            return filteredIndices
        }

        @JvmStatic
        fun getCreationDateForIndex(index: String, clusterState: ClusterState): Long {
            return clusterState.metadata.index(index).creationDate
        }
    }
}
