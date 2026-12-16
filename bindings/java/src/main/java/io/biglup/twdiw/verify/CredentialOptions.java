/*
 * \file CredentialOptions.java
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

import java.util.OptionalLong;

/**
 * The time, the clock skew and the input limit {@link TwdiwVerify#verifyCredential(String, CredentialOptions)}
 * takes.
 *
 * <p>The options cannot be changed once they are built, and can be shared between threads and used for any
 * number of calls.
 */
public final class CredentialOptions {
    /** Whether the time is set. */
    private final boolean hasNow;

    /** The current time in seconds since the Unix epoch, when it is set. */
    private final long now;

    /** The clock skew in seconds. */
    private final long clockSkew;

    /** The input limit in bytes. */
    private final int maxInputLength;

    /**
     * Takes the options from a builder.
     *
     * @param builder the builder
     */
    private CredentialOptions(Builder builder) {
        hasNow = builder.hasNow;
        now = builder.now;
        clockSkew = builder.clockSkew;
        maxInputLength = builder.maxInputLength;
    }

    /**
     * Starts with what a call applies when nothing is set: the clock of the platform, no clock skew and an
     * input limit of {@link TwdiwVerify#DEFAULT_MAX_INPUT_LENGTH}.
     *
     * @return a new builder, never null
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Gets the current time the call verifies at.
     *
     * @return the time in seconds since the Unix epoch, or empty when the clock of the platform is read at the
     *     call. Never null.
     */
    public OptionalLong now() {
        return hasNow ? OptionalLong.of(now) : OptionalLong.empty();
    }

    /**
     * Gets the number of seconds the clock that gives the time may differ from the clock of the issuer.
     *
     * @return the clock skew, from 0 to 4294967295
     */
    public long clockSkew() {
        return clockSkew;
    }

    /**
     * Gets the largest number of UTF-8 bytes the text may have.
     *
     * @return the input limit in bytes
     */
    public int maxInputLength() {
        return maxInputLength;
    }

    /**
     * Builds {@link CredentialOptions}. A builder belongs to one thread.
     */
    public static final class Builder {
        /** Whether the time is set. */
        private boolean hasNow;

        /** The current time in seconds since the Unix epoch, when it is set. */
        private long now;

        /** The clock skew in seconds. */
        private long clockSkew;

        /** The input limit in bytes. */
        private int maxInputLength = TwdiwVerify.DEFAULT_MAX_INPUT_LENGTH;

        /** Starts with nothing set. */
        private Builder() {
        }

        /**
         * Sets the current time, in seconds since the Unix epoch. It reaches the library unchanged, as the full
         * 64 bit number it is. A negative time is handed to the library, which refuses it with a result. The
         * clock of the platform is read only when no time is set.
         *
         * @param now the current time in seconds since the Unix epoch
         * @return this builder
         */
        public Builder now(long now) {
            this.hasNow = true;
            this.now = now;

            return this;
        }

        /**
         * Sets the number of seconds the clock that gives the time may differ from the clock of the issuer. It
         * is 0 when not set, which is what the wallet verifier applies.
         *
         * @param clockSkew the clock skew in seconds, from 0 to 4294967295
         * @return this builder
         * @throws IllegalArgumentException when the clock skew is out of that range
         */
        public Builder clockSkew(long clockSkew) {
            this.clockSkew = Arguments.requireClockSkew(clockSkew);

            return this;
        }

        /**
         * Sets the largest number of UTF-8 bytes the text may have. A longer text is refused with an
         * {@link IllegalArgumentException} before anything is allocated for it.
         *
         * @param maxInputLength the input limit in bytes, from 0 to {@link TwdiwVerify#LARGEST_MAX_INPUT_LENGTH}
         * @return this builder
         * @throws IllegalArgumentException when the limit is out of that range
         */
        public Builder maxInputLength(int maxInputLength) {
            this.maxInputLength = Arguments.requireMaxInputLength(maxInputLength);

            return this;
        }

        /**
         * Builds the options.
         *
         * @return the options, never null
         */
        public CredentialOptions build() {
            return new CredentialOptions(this);
        }
    }
}
