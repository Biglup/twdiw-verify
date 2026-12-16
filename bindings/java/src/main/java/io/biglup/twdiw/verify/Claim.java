/*
 * \file Claim.java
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
 * One claim a credential discloses.
 *
 * <p>A claim cannot be changed and can be shared between threads.
 */
public final class Claim {
    /** The name of the claim. */
    private final String name;

    /** The value of the claim, read from its JSON text. */
    private final ClaimValue value;

    /** The value of the claim as JSON text. */
    private final String rawValue;

    /**
     * Creates a claim.
     *
     * @param name the name of the claim
     * @param value the value of the claim, read from its JSON text
     * @param rawValue the value of the claim as JSON text
     */
    Claim(String name, ClaimValue value, String rawValue) {
        this.name = name;
        this.value = value;
        this.rawValue = rawValue;
    }

    /**
     * Gets the name of the claim.
     *
     * @return the name, never null
     */
    public String name() {
        return name;
    }

    /**
     * Gets the value of the claim, read from its JSON text. A number may lose digits on the way, see
     * {@link ClaimValue}.
     *
     * @return the value, never null
     */
    public ClaimValue value() {
        return value;
    }

    /**
     * Gets the value of the claim as JSON text, as the issuer wrote it but for the white space outside its
     * strings. Read this one when the value is needed exactly.
     *
     * @return the JSON text, never null
     */
    public String rawValue() {
        return rawValue;
    }
}
