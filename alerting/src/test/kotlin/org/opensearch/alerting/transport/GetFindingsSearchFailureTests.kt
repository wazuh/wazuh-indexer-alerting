/*
 * Copyright (C) 2026, Wazuh Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.transport

import org.opensearch.action.search.SearchPhaseExecutionException
import org.opensearch.action.search.ShardSearchFailure
import org.opensearch.commons.alerting.util.AlertingException
import org.opensearch.core.concurrency.OpenSearchRejectedExecutionException
import org.opensearch.core.rest.RestStatus
import org.opensearch.test.OpenSearchTestCase

/**
 * A findings search whose search phase fails with a client error keeps its 4xx, as the alerts search does,
 * instead of being wrapped into a 500. Any other failure is wrapped as before
 * (wazuh/wazuh-indexer-security-analytics#430).
 */
class GetFindingsSearchFailureTests : OpenSearchTestCase() {

    private fun allShardsFailed(vararg causes: Exception) = SearchPhaseExecutionException(
        "query",
        "all shards failed",
        causes.map { ShardSearchFailure(it) }.toTypedArray()
    )

    fun `test a shard failure for a client error is passed on as it is`() {
        val failed = allShardsFailed(
            IllegalArgumentException("Result window is too large, from + size must be less than or equal to: [10000]")
        )

        val result = findingsSearchFailure(failed)

        assertSame(failed, result)
        assertEquals(RestStatus.BAD_REQUEST, (result as SearchPhaseExecutionException).status())
    }

    fun `test shards rejected for a full queue are passed on with 429`() {
        val failed = allShardsFailed(OpenSearchRejectedExecutionException("rejected execution"))

        val result = findingsSearchFailure(failed)

        assertSame(failed, result)
        assertEquals(RestStatus.TOO_MANY_REQUESTS, (result as SearchPhaseExecutionException).status())
    }

    fun `test a client error together with a server error on another shard is wrapped as 500`() {
        val result = findingsSearchFailure(allShardsFailed(IllegalArgumentException("bad"), IllegalStateException("boom")))

        assertTrue(result is AlertingException)
        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, (result as AlertingException).status())
    }

    fun `test a search failure without shard failures takes the status of its cause`() {
        val failed = SearchPhaseExecutionException(
            "query",
            "all shards failed",
            IllegalArgumentException("bad"),
            ShardSearchFailure.EMPTY_ARRAY
        )

        assertSame(failed, findingsSearchFailure(failed))
        assertEquals(RestStatus.BAD_REQUEST, failed.status())
    }

    fun `test a search failure without shard failures is wrapped as 500 as before`() {
        val failed = allShardsFailed()
        assertEquals(RestStatus.SERVICE_UNAVAILABLE, failed.status())

        val result = findingsSearchFailure(failed)

        assertTrue(result is AlertingException)
        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, (result as AlertingException).status())
    }

    fun `test other failures are wrapped as before`() {
        val runtime = findingsSearchFailure(RuntimeException("boom"))
        assertTrue(runtime is AlertingException)
        assertEquals(RestStatus.INTERNAL_SERVER_ERROR, (runtime as AlertingException).status())

        val illegalArgument = findingsSearchFailure(IllegalArgumentException("bad"))
        assertTrue(illegalArgument is AlertingException)
        assertEquals(RestStatus.BAD_REQUEST, (illegalArgument as AlertingException).status())
    }
}
