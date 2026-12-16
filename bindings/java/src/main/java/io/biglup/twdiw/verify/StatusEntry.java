/*
 * \file StatusEntry.java
 *
 * \author angel.castillo
 *
 * Copyright 2026 Biglup Labs
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package io.biglup.twdiw.verify;

/**
 * One status entry of a credential: where its revocation or suspension status is published.
 *
 * <p>An entry cannot be changed and can be shared between threads.
 */
public final class StatusEntry {
    /** The address of the status list. */
    private final String list;

    /** The position of the credential in the list. */
    private final String index;

    /** What the list tells. */
    private final String purpose;

    /**
     * Creates a status entry.
     *
     * @param list the address of the status list
     * @param index the position of the credential in the list
     * @param purpose what the list tells
     */
    StatusEntry(String list, String index, String purpose) {
        this.list = list;
        this.index = index;
        this.purpose = purpose;
    }

    /**
     * Gets the address of the status list.
     *
     * @return the address, never null
     */
    public String list() {
        return list;
    }

    /**
     * Gets the position of the credential in the list.
     *
     * @return the index as decimal digits, never null
     */
    public String index() {
        return index;
    }

    /**
     * Gets what the list tells, such as revocation or suspension.
     *
     * @return the purpose, never null
     */
    public String purpose() {
        return purpose;
    }
}
