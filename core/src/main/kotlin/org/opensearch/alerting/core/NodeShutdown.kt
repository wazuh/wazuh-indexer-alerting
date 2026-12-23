/*
 * Copyright (C) 2026, Wazuh Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

package org.opensearch.alerting.core

import org.apache.logging.log4j.Level
import org.opensearch.common.lifecycle.LifecycleComponent
import org.opensearch.common.lifecycle.LifecycleListener

/**
 * Tells whether the local node is shutting down, so that the requests it cuts are not logged as errors.
 *
 * The exception is not looked at. A stop fails requests with a closed node or with a lost connection, and a peer that
 * leaves gives both as well. In that case this node keeps running, and nothing here repeats the creation of a monitor
 * or a workflow, so it stays an error. This is what sets it apart from `isNodeUnavailableFailure`, which is meant for
 * work that the next run repeats and also accepts a peer that leaves.
 */
object NodeShutdown {

    /** Set once the watched component starts stopping. */
    @Volatile private var stopping = false

    /**
     * Starts watching [component], normally the node's cluster service, and forgets a stop seen on a component watched
     * before (a node restarted in the same JVM by the test framework).
     */
    fun watch(component: LifecycleComponent) {
        stopping = false
        component.addLifecycleListener(object : LifecycleListener() {
            override fun beforeStop() {
                stopping = true
            }
        })
    }

    /** Returns the level to log a failure at: debug once the local node has started shutting down, [level] otherwise. */
    fun levelFor(level: Level): Level = if (stopping) Level.DEBUG else level
}
