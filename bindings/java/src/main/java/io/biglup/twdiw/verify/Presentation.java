/*
 * \file Presentation.java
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

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * What a verified presentation says.
 *
 * <p>A presentation cannot be changed and can be shared between threads.
 */
public final class Presentation {
    /** The identifier of the holder, from the credentials. */
    private final String holder;

    /** The audience the presentation was made for. */
    private final String audience;

    /** The nonce the presentation carries. */
    private final String nonce;

    /** The identifier of the presentation. */
    private final String id;

    /** The time the presentation becomes valid. */
    private final long notBefore;

    /** The time the presentation expires. */
    private final long expiresAt;

    /** The key that signed the presentation and that every credential is bound to. */
    private final String holderPublicKey;

    /** The credentials the presentation carries. */
    private final List<Credential> credentials;

    /**
     * Creates a presentation. The list is copied.
     *
     * @param holder the identifier of the holder, from the credentials
     * @param audience the audience the presentation was made for
     * @param nonce the nonce the presentation carries
     * @param id the identifier of the presentation
     * @param notBefore the time the presentation becomes valid
     * @param expiresAt the time the presentation expires
     * @param holderPublicKey the key that signed the presentation and that every credential is bound to
     * @param credentials the credentials the presentation carries
     */
    Presentation(
        String holder,
        String audience,
        String nonce,
        String id,
        long notBefore,
        long expiresAt,
        String holderPublicKey,
        List<Credential> credentials) {
        this.holder = holder;
        this.audience = audience;
        this.nonce = nonce;
        this.id = id;
        this.notBefore = notBefore;
        this.expiresAt = expiresAt;
        this.holderPublicKey = holderPublicKey;
        this.credentials = Collections.unmodifiableList(new ArrayList<>(credentials));
    }

    /**
     * Gets the identifier of the holder: the {@code sub} the issuer signed into the credentials, which
     * all of them share. The presentation may write the same key in another way in its own
     * {@code sub}.
     *
     * @return the identifier, never null
     */
    public String holder() {
        return holder;
    }

    /**
     * Gets the audience the presentation was made for.
     *
     * @return the audience, never null
     */
    public String audience() {
        return audience;
    }

    /**
     * Gets the nonce the presentation carries.
     *
     * @return the nonce, never null
     */
    public String nonce() {
        return nonce;
    }

    /**
     * Gets the identifier of the presentation.
     *
     * @return the identifier, never null
     */
    public String id() {
        return id;
    }

    /**
     * Gets the time the presentation becomes valid.
     *
     * @return the time in seconds since the Unix epoch
     */
    public long notBefore() {
        return notBefore;
    }

    /**
     * Gets the time the presentation expires.
     *
     * @return the time in seconds since the Unix epoch
     */
    public long expiresAt() {
        return expiresAt;
    }

    /**
     * Gets the key that signed the presentation and that every credential is bound to. It is the
     * stable identity of the holder key: one key can be written as more than one identifier, but it
     * has one {@code holderPublicKey}.
     *
     * @return 128 lowercase hexadecimal digits, X then Y. Never null.
     */
    public String holderPublicKey() {
        return holderPublicKey;
    }

    /**
     * Gets the credentials the presentation carries. Each of them was verified.
     *
     * @return the credentials in the order of the presentation, as a list that cannot be changed. Never null.
     */
    public List<Credential> credentials() {
        return credentials;
    }
}
