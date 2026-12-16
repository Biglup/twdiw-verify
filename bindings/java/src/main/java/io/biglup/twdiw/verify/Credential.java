/*
 * \file Credential.java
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
import java.util.Optional;

/**
 * What a verified credential says.
 *
 * <p>A credential cannot be changed and can be shared between threads.
 */
public final class Credential {
    /** The identifier of the issuer. */
    private final String issuer;

    /** The identifier of the holder the credential was issued to. */
    private final String subject;

    /** The identifier of the credential. */
    private final String id;

    /** The time the credential becomes valid. */
    private final long notBefore;

    /** The time the credential expires. */
    private final long expiresAt;

    /** The types of the credential. */
    private final List<String> types;

    /** The identifier of the schema, or null when the credential names none. */
    private final String schema;

    /** The status entries of the credential. */
    private final List<StatusEntry> status;

    /** The public key of the holder. */
    private final String holderPublicKey;

    /** The disclosed claims. */
    private final List<Claim> claims;

    /**
     * Creates a credential. The lists are copied.
     *
     * @param issuer the identifier of the issuer
     * @param subject the identifier of the holder the credential was issued to
     * @param id the identifier of the credential
     * @param notBefore the time the credential becomes valid
     * @param expiresAt the time the credential expires
     * @param types the types of the credential
     * @param schema the identifier of the schema, or null
     * @param status the status entries of the credential
     * @param holderPublicKey the public key of the holder
     * @param claims the disclosed claims
     */
    Credential(
        String issuer,
        String subject,
        String id,
        long notBefore,
        long expiresAt,
        List<String> types,
        String schema,
        List<StatusEntry> status,
        String holderPublicKey,
        List<Claim> claims) {
        this.issuer = issuer;
        this.subject = subject;
        this.id = id;
        this.notBefore = notBefore;
        this.expiresAt = expiresAt;
        this.types = Collections.unmodifiableList(new ArrayList<>(types));
        this.schema = schema;
        this.status = Collections.unmodifiableList(new ArrayList<>(status));
        this.holderPublicKey = holderPublicKey;
        this.claims = Collections.unmodifiableList(new ArrayList<>(claims));
    }

    /**
     * Gets the identifier of the issuer. Whether the issuer is trusted is for the caller to decide.
     *
     * @return the identifier, never null
     */
    public String issuer() {
        return issuer;
    }

    /**
     * Gets the identifier of the holder the credential was issued to.
     *
     * @return the identifier, never null
     */
    public String subject() {
        return subject;
    }

    /**
     * Gets the identifier of the credential.
     *
     * @return the identifier, never null
     */
    public String id() {
        return id;
    }

    /**
     * Gets the time the credential becomes valid.
     *
     * @return the time in seconds since the Unix epoch
     */
    public long notBefore() {
        return notBefore;
    }

    /**
     * Gets the time the credential expires.
     *
     * @return the time in seconds since the Unix epoch
     */
    public long expiresAt() {
        return expiresAt;
    }

    /**
     * Gets the types of the credential.
     *
     * @return the types in order, as a list that cannot be changed. Never null.
     */
    public List<String> types() {
        return types;
    }

    /**
     * Gets the identifier of the schema. The schema is not checked.
     *
     * @return the identifier, or empty when the credential names no schema. Never null.
     */
    public Optional<String> schema() {
        return Optional.ofNullable(schema);
    }

    /**
     * Gets the status entries of the credential. They are not looked up, see
     * {@link TwdiwVerify#checkStatusList(String, String, String, String, String, StatusListOptions)}.
     *
     * @return the entries in order, as a list that cannot be changed. Never null.
     */
    public List<StatusEntry> status() {
        return status;
    }

    /**
     * Gets the public key of the holder.
     *
     * @return 128 lowercase hexadecimal digits, X then Y. Never null.
     */
    public String holderPublicKey() {
        return holderPublicKey;
    }

    /**
     * Gets the disclosed claims.
     *
     * @return the claims in the order of the disclosures in the credential, as a list that cannot be changed.
     *     Never null.
     */
    public List<Claim> claims() {
        return claims;
    }
}
