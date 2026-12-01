/*
 * Copyright (C) 2026, Wazuh Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.alerts

import org.opensearch.alerting.util.IndexUtils
import org.opensearch.common.xcontent.XContentHelper
import org.opensearch.common.xcontent.XContentType
import org.opensearch.test.OpenSearchTestCase
import java.security.MessageDigest
import java.util.Locale

/**
 * Monitors update the mapping of an existing alert or finding index only when its schema version is older, or when it
 * lacks part of the mapping. A mapping changed without a schema version bump still reaches existing indices that way, but
 * these tests make the change explicit: each schema version is tied to the content of its mapping file.
 */
class AlertIndicesMappingTests : OpenSearchTestCase() {

    fun `test the alert mapping matches its schema version`() {
        assertMappingMatchesSchemaVersion("alert_mapping.json", AlertIndices.alertMapping(), ALERT_MAPPING_HASHES)
    }

    fun `test the finding mapping matches its schema version`() {
        assertMappingMatchesSchemaVersion("finding_mapping.json", AlertIndices.findingMapping(), FINDING_MAPPING_HASHES)
    }

    private fun assertMappingMatchesSchemaVersion(file: String, mapping: String, hashes: Map<Int, String>) {
        val schemaVersion = IndexUtils.getSchemaVersion(mapping)
        val hash = contentHash(mapping)
        assertEquals(
            "$file changed without a schema version bump. Bump its _meta.schema_version (now $schemaVersion) and add " +
                "$hash for the new version to the hashes of this test.",
            hashes[schemaVersion],
            hash
        )
    }

    /** The SHA-256 of [mapping] without its `_meta`, with the keys of every object sorted, so that formatting does not count. */
    private fun contentHash(mapping: String): String {
        val content = XContentHelper.convertToMap(XContentType.JSON.xContent(), mapping, false) - "_meta"
        val digest = MessageDigest.getInstance("SHA-256").digest(canonical(content).toByteArray())
        return digest.joinToString("") { "%02x".format(Locale.ROOT, it) }
    }

    /** Strings are quoted, so that `true` and `"true"`, or `["a,b"]` and `["a","b"]`, do not give the same text. */
    private fun canonical(value: Any?): String = when (value) {
        is Map<*, *> -> value.entries.sortedBy { it.key.toString() }
            .joinToString(",", "{", "}") { "${canonical(it.key)}=${canonical(it.value)}" }
        is List<*> -> value.joinToString(",", "[", "]") { canonical(it) }
        is String -> "\"" + value.replace("\\", "\\\\").replace("\"", "\\\"") + "\""
        else -> value.toString()
    }

    companion object {
        private val ALERT_MAPPING_HASHES = mapOf(
            5 to "c17c6ee19a82929501886e8d0598ccba6b1d9c1821f6e8fbcae03126b04d2e12"
        )
        private val FINDING_MAPPING_HASHES = mapOf(
            4 to "feff53a68de9e33f33186d995721c91dd531fcbbf85a507a6106bffdc00fa79a"
        )
    }
}
