/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.util

import org.opensearch.Version
import org.opensearch.alerting.alerts.AlertIndices
import org.opensearch.alerting.parser
import org.opensearch.cluster.ClusterName
import org.opensearch.cluster.ClusterState
import org.opensearch.cluster.metadata.AliasMetadata
import org.opensearch.cluster.metadata.IndexMetadata
import org.opensearch.cluster.metadata.Metadata
import org.opensearch.test.OpenSearchTestCase
import java.lang.NumberFormatException
import kotlin.test.assertFailsWith

class IndexUtilsTests : OpenSearchTestCase() {

    private val createdVersion = Version.CURRENT.id.toString()

    fun `test get schema version`() {
        val message = "{\"user\":{ \"name\":\"test\"},\"_meta\":{\"schema_version\": 1}}"

        val schemaVersion = IndexUtils.getSchemaVersion(message)
        assertEquals(1, schemaVersion)
    }

    fun `test get schema version without _meta`() {
        val message = "{\"user\":{ \"name\":\"test\"}}"

        val schemaVersion = IndexUtils.getSchemaVersion(message)
        assertEquals(0, schemaVersion)
    }

    fun `test get schema version without schema_version`() {
        val message = "{\"user\":{ \"name\":\"test\"},\"_meta\":{\"test\": 1}}"

        val schemaVersion = IndexUtils.getSchemaVersion(message)
        assertEquals(0, schemaVersion)
    }

    fun `test get schema version with negative schema_version`() {
        val message = "{\"user\":{ \"name\":\"test\"},\"_meta\":{\"schema_version\": -1}}"

        assertFailsWith(IllegalArgumentException::class, "Expected IllegalArgumentException") {
            IndexUtils.getSchemaVersion(message)
        }
    }

    fun `test get schema version with wrong schema_version`() {
        val message = "{\"user\":{ \"name\":\"test\"},\"_meta\":{\"schema_version\": \"wrong\"}}"

        assertFailsWith(NumberFormatException::class, "Expected NumberFormatException") {
            IndexUtils.getSchemaVersion(message)
        }
    }

    fun `test should update index without original version`() {
        val indexContent = "{\"testIndex\":{\"settings\":{\"index\":{\"creation_date\":\"1558407515699\"," +
            "\"number_of_shards\":\"1\",\"number_of_replicas\":\"1\",\"uuid\":\"t-VBBW6aR6KpJ3XP5iISOA\"," +
            "\"version\":{\"created\":\"$createdVersion\"},\"provided_name\":\"data_test\"}},\"mapping_version\":123," +
            "\"settings_version\":123,\"aliases_version\":1,\"mappings\":{\"_doc\":{\"properties\":{\"name\":{\"type\":\"keyword\"}}}}}}"
        val newMapping = "{\"_meta\":{\"schema_version\":10},\"properties\":{\"name\":{\"type\":\"keyword\"}}}"
        val index: IndexMetadata = IndexMetadata.fromXContent(parser(indexContent))

        val shouldUpdateIndex = IndexUtils.shouldUpdateIndex(index, newMapping)
        assertTrue(shouldUpdateIndex)
    }

    fun `test should update index with lagged version`() {
        val indexContent = "{\"testIndex\":{\"settings\":{\"index\":{\"creation_date\":\"1558407515699\"," +
            "\"number_of_shards\":\"1\",\"number_of_replicas\":\"1\",\"uuid\":\"t-VBBW6aR6KpJ3XP5iISOA\"," +
            "\"version\":{\"created\":\"$createdVersion\"},\"provided_name\":\"data_test\"}},\"mapping_version\":123," +
            "\"settings_version\":123,\"aliases_version\":1,\"mappings\":{\"_doc\":{\"_meta\":{\"schema_version\":1},\"properties\":" +
            "{\"name\":{\"type\":\"keyword\"}}}}}}"
        val newMapping = "{\"_meta\":{\"schema_version\":10},\"properties\":{\"name\":{\"type\":\"keyword\"}}}"
        val index: IndexMetadata = IndexMetadata.fromXContent(parser(indexContent))

        val shouldUpdateIndex = IndexUtils.shouldUpdateIndex(index, newMapping)
        assertTrue(shouldUpdateIndex)
    }

    fun `test should update index with same version`() {
        val indexContent = "{\"testIndex\":{\"settings\":{\"index\":{\"creation_date\":\"1558407515699\"," +
            "\"number_of_shards\":\"1\",\"number_of_replicas\":\"1\",\"uuid\":\"t-VBBW6aR6KpJ3XP5iISOA\"," +
            "\"version\":{\"created\":\"$createdVersion\"},\"provided_name\":\"data_test\"}},\"mapping_version\":\"1\"," +
            "\"settings_version\":\"1\",\"aliases_version\":\"1\",\"mappings\":" +
            "{\"_doc\":{\"_meta\":{\"schema_version\":1},\"properties\":{\"name\":{\"type\":\"keyword\"}}}}}}"
        val newMapping = "{\"_meta\":{\"schema_version\":1},\"properties\":{\"name\":{\"type\":\"keyword\"}}}"
        val xContentParser = parser(indexContent)
        val index: IndexMetadata = IndexMetadata.fromXContent(xContentParser)

        val shouldUpdateIndex = IndexUtils.shouldUpdateIndex(index, newMapping)
        assertFalse(shouldUpdateIndex)
    }

    fun `test should update index mapping with the same mapping`() {
        assertFalse(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(MAPPING), MAPPING))
    }

    fun `test should update index mapping with the alert mapping`() {
        assertFalse(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(AlertIndices.alertMapping()), AlertIndices.alertMapping()))
    }

    fun `test should update index mapping with an older schema version`() {
        assertTrue(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(MAPPING.replace("\"schema_version\":2", "\"schema_version\":1")), MAPPING))
    }

    fun `test should update index mapping with a newer schema version`() {
        val newer = """{"_meta":{"schema_version":3},"properties":{"name":{"type":"keyword"}}}"""
        assertFalse(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(newer), MAPPING))
    }

    fun `test should update index mapping without a field`() {
        val withoutField = """{"dynamic":"strict","_meta":{"schema_version":2},"properties":{"name":{"type":"keyword"},""" +
            """"details":{"type":"object","dynamic":"true"}}}"""
        assertTrue(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(withoutField), MAPPING))
    }

    fun `test should update index mapping without a subfield`() {
        val withoutSubfield = MAPPING.replace(""","fields":{"keyword":{"type":"keyword"}}""", "")
        assertTrue(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(withoutSubfield), MAPPING))
    }

    fun `test should update index mapping with a subfield of another type`() {
        val otherType = MAPPING.replace("\"keyword\":{\"type\":\"keyword\"}", "\"keyword\":{\"type\":\"long\"}")
        assertTrue(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(otherType), MAPPING))
    }

    fun `test should update index mapping with another dynamic setting`() {
        val dynamic = MAPPING.replace("\"dynamic\":\"strict\"", "\"dynamic\":\"true\"")
        assertTrue(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(dynamic), MAPPING))
    }

    fun `test should update index mapping with a boolean stored as a string`() {
        val stored = MAPPING.replace("\"dynamic\":true", "\"dynamic\":\"true\"")
        assertFalse(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(stored), MAPPING))
    }

    fun `test should update index mapping with fields only the index has`() {
        val more = MAPPING
            .replace("\"keyword\":{\"type\":\"keyword\"}", "\"keyword\":{\"type\":\"keyword\"},\"raw\":{\"type\":\"keyword\"}")
            .replace("\"name\":{\"type\":\"keyword\"}", "\"name\":{\"type\":\"keyword\"},\"extra\":{\"type\":\"long\"}")
        assertFalse(IndexUtils.shouldUpdateIndexMapping(indexWithMapping(more), MAPPING))
    }

    fun `test write index name with alias is the write index`() {
        // The indices of a cluster state are not ordered: make the write index the one the first match does not find.
        val first = IndexUtils.getIndexNameWithAlias(stateWithAlias(null, "history-1", "history-2"), ALIAS)
        val writeIndex = listOf("history-1", "history-2").single { it != first }
        val state = stateWithAlias(writeIndex, "history-1", "history-2")

        assertEquals(writeIndex, IndexUtils.getWriteIndexNameWithAlias(state, ALIAS))
    }

    fun `test write index name with alias without a write index`() {
        val state = stateWithAlias(null, "history-1", "history-2")

        assertEquals(IndexUtils.getIndexNameWithAlias(state, ALIAS), IndexUtils.getWriteIndexNameWithAlias(state, ALIAS))
    }

    fun `test write index name with alias of a single index`() {
        assertEquals("history-1", IndexUtils.getWriteIndexNameWithAlias(stateWithAlias(null, "history-1"), ALIAS))
    }

    private fun indexWithMapping(mapping: String): IndexMetadata {
        val indexContent = "{\"testIndex\":{\"settings\":{\"index\":{\"creation_date\":\"1558407515699\"," +
            "\"number_of_shards\":\"1\",\"number_of_replicas\":\"1\",\"uuid\":\"t-VBBW6aR6KpJ3XP5iISOA\"," +
            "\"version\":{\"created\":\"$createdVersion\"},\"provided_name\":\"data_test\"}},\"mapping_version\":\"1\"," +
            "\"settings_version\":\"1\",\"aliases_version\":\"1\",\"mappings\":{\"_doc\":$mapping}}}"
        return IndexMetadata.fromXContent(parser(indexContent))
    }

    /** A cluster state with [indices] under [ALIAS], [writeIndex] being its write index when not null. */
    private fun stateWithAlias(writeIndex: String?, vararg indices: String): ClusterState {
        val metadata = Metadata.builder()
        indices.forEach { name ->
            val alias = AliasMetadata.builder(ALIAS)
            if (writeIndex != null) alias.writeIndex(name == writeIndex)
            metadata.put(
                IndexMetadata.builder(name).settings(settings(Version.CURRENT)).numberOfShards(1).numberOfReplicas(0).putAlias(alias)
                    .build(),
                false
            )
        }
        return ClusterState.builder(ClusterName.DEFAULT).metadata(metadata).build()
    }

    companion object {
        private const val ALIAS = "history"
        private const val MAPPING = """{"dynamic":"strict","_meta":{"schema_version":2},"properties":{"name":{"type":"keyword"},""" +
            """"details":{"type":"object","dynamic":true},"clusters":{"type":"text","fields":{"keyword":{"type":"keyword"}}}}}"""
    }
}
