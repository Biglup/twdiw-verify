/*
 * \file PresentationOptions.java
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

import java.util.Objects;
import java.util.Optional;
import java.util.OptionalLong;

/**
 * What a presentation is checked against, with the time, the clock skew and the input limit
 * {@link TwdiwVerify#verifyPresentation(String, PresentationOptions)} takes.
 *
 * <p>The audience and the nonce are each set as a {@link String}, which is encoded as UTF-8, or as bytes,
 * which reach the library unchanged. They are compared byte for byte, with no normalization.
 *
 * <p>An audience or a nonce that is set but empty while its check is on is not refused by the builder: it
 * reaches the library, which refuses the presentation with a result of {@code TWDIW_ERROR_INVALID_ARGUMENT}.
 *
 * <p>The options cannot be changed once they are built, and can be shared between threads and used for any
 * number of calls.
 */
public final class PresentationOptions {
    /** The expected audience as UTF-8 bytes, or null when none is set. */
    private final byte[] audience;

    /** The expected nonce as UTF-8 bytes, or null when none is set. */
    private final byte[] nonce;

    /** Whether a presentation made for any audience is accepted. */
    private final boolean skipAudienceCheck;

    /** Whether a presentation with any nonce is accepted. */
    private final boolean skipNonceCheck;

    /** Whether the time is set. */
    private final boolean hasNow;

    /** The current time in seconds since the Unix epoch, when it is set. */
    private final long now;

    /** The clock skew in seconds. */
    private final long clockSkew;

    /** The input limit in bytes. */
    private final int maxInputLength;

    /**
     * Takes the options from a builder, with the audience and the nonce as bytes.
     *
     * @param builder the builder
     * @param audience the expected audience as UTF-8 bytes, or null
     * @param nonce the expected nonce as UTF-8 bytes, or null
     */
    private PresentationOptions(Builder builder, byte[] audience, byte[] nonce) {
        this.audience = audience;
        this.nonce = nonce;
        skipAudienceCheck = builder.skipAudienceCheck;
        skipNonceCheck = builder.skipNonceCheck;
        hasNow = builder.hasNow;
        now = builder.now;
        clockSkew = builder.clockSkew;
        maxInputLength = builder.maxInputLength;
    }

    /**
     * Starts with what a call applies when nothing is set: no audience and no nonce, both checks on, the clock
     * of the platform, no clock skew and an input limit of {@link TwdiwVerify#DEFAULT_MAX_INPUT_LENGTH}. The
     * audience and the nonce have to be set, or their checks skipped, before the options can be built.
     *
     * @return a new builder, never null
     */
    public static Builder builder() {
        return new Builder();
    }

    /**
     * Gets the audience the presentation must be made for.
     *
     * @return a copy of the UTF-8 bytes of the audience, or empty when none is set. Never null.
     */
    public Optional<byte[]> audience() {
        return Optional.ofNullable(audience).map(byte[]::clone);
    }

    /**
     * Gets the nonce the presentation must carry.
     *
     * @return a copy of the UTF-8 bytes of the nonce, or empty when none is set. Never null.
     */
    public Optional<byte[]> nonce() {
        return Optional.ofNullable(nonce).map(byte[]::clone);
    }

    /**
     * Tells whether a presentation made for any audience is accepted.
     *
     * @return true when the audience check is skipped
     */
    public boolean skipAudienceCheck() {
        return skipAudienceCheck;
    }

    /**
     * Tells whether a presentation with any nonce is accepted.
     *
     * @return true when the nonce check is skipped
     */
    public boolean skipNonceCheck() {
        return skipNonceCheck;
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
     * Gets the number of seconds the clock that gives the time may differ from the clock of the wallet and of
     * the issuers.
     *
     * @return the clock skew, from 0 to 4294967295
     */
    public long clockSkew() {
        return clockSkew;
    }

    /**
     * Gets the largest number of UTF-8 bytes each text may have.
     *
     * @return the input limit in bytes
     */
    public int maxInputLength() {
        return maxInputLength;
    }

    /**
     * Gives the audience to the call without copying it.
     *
     * @return the UTF-8 bytes of the audience, or null when none is set. The array must not be changed.
     */
    byte[] audienceBytes() {
        return audience;
    }

    /**
     * Gives the nonce to the call without copying it.
     *
     * @return the UTF-8 bytes of the nonce, or null when none is set. The array must not be changed.
     */
    byte[] nonceBytes() {
        return nonce;
    }

    /**
     * Builds {@link PresentationOptions}. A builder belongs to one thread.
     */
    public static final class Builder {
        /** The expected audience when it was set as a string. */
        private String audienceText;

        /** The expected audience when it was set as bytes. */
        private byte[] audienceBytes;

        /** The expected nonce when it was set as a string. */
        private String nonceText;

        /** The expected nonce when it was set as bytes. */
        private byte[] nonceBytes;

        /** Whether a presentation made for any audience is accepted. */
        private boolean skipAudienceCheck;

        /** Whether a presentation with any nonce is accepted. */
        private boolean skipNonceCheck;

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
         * Sets the audience the presentation must be made for: the {@code client_id} of the request the
         * verifier sent to the wallet. It is encoded as UTF-8 when the options are built.
         *
         * @param audience the audience, not null
         * @return this builder
         * @throws NullPointerException when the audience is null
         */
        public Builder audience(String audience) {
            this.audienceText = Objects.requireNonNull(audience, "audience");
            this.audienceBytes = null;

            return this;
        }

        /**
         * Sets the audience the presentation must be made for, as UTF-8 bytes that reach the library
         * unchanged. The bytes are copied when the options are built.
         *
         * @param audience the audience, not null
         * @return this builder
         * @throws NullPointerException when the audience is null
         */
        public Builder audience(byte[] audience) {
            this.audienceBytes = Objects.requireNonNull(audience, "audience");
            this.audienceText = null;

            return this;
        }

        /**
         * Sets the nonce the presentation must carry: the {@code nonce} of the request the verifier sent to
         * the wallet, which has to be new for every request. It is encoded as UTF-8 when the options are
         * built.
         *
         * @param nonce the nonce, not null
         * @return this builder
         * @throws NullPointerException when the nonce is null
         */
        public Builder nonce(String nonce) {
            this.nonceText = Objects.requireNonNull(nonce, "nonce");
            this.nonceBytes = null;

            return this;
        }

        /**
         * Sets the nonce the presentation must carry, as UTF-8 bytes that reach the library unchanged. The
         * bytes are copied when the options are built.
         *
         * @param nonce the nonce, not null
         * @return this builder
         * @throws NullPointerException when the nonce is null
         */
        public Builder nonce(byte[] nonce) {
            this.nonceBytes = Objects.requireNonNull(nonce, "nonce");
            this.nonceText = null;

            return this;
        }

        /**
         * Sets whether a presentation made for any audience is accepted. Without the check a presentation made
         * for one verifier is accepted by another, so skipping it has to be a deliberate choice. The check is
         * on unless this is set.
         *
         * @param skipAudienceCheck true to skip the audience check
         * @return this builder
         */
        public Builder skipAudienceCheck(boolean skipAudienceCheck) {
            this.skipAudienceCheck = skipAudienceCheck;

            return this;
        }

        /**
         * Sets whether a presentation with any nonce is accepted. Without the check a presentation that was
         * seen once is accepted again until it expires, so skipping it has to be a deliberate choice. The check
         * is on unless this is set.
         *
         * @param skipNonceCheck true to skip the nonce check
         * @return this builder
         */
        public Builder skipNonceCheck(boolean skipNonceCheck) {
            this.skipNonceCheck = skipNonceCheck;

            return this;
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
         * Sets the number of seconds the clock that gives the time may differ from the clock of the wallet and
         * of the issuers. It is 0 when not set.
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
         * Sets the largest number of UTF-8 bytes each text may have: the presentation, the audience and the
         * nonce. A longer text is refused with an {@link IllegalArgumentException} before anything is
         * allocated for it.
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
         * Builds the options. The audience and the nonce are checked against the input limit, then encoded or
         * copied, so a later change to an array that was handed in does not reach the options.
         *
         * @return the options, never null
         * @throws IllegalArgumentException when no audience is set while the audience check is not skipped,
         *     when no nonce is set while the nonce check is not skipped, when the audience or the nonce is
         *     longer than the input limit, and when one of them is a string with a surrogate without its pair
         */
        public PresentationOptions build() {
            if (!skipAudienceCheck && audienceText == null && audienceBytes == null) {
                throw new IllegalArgumentException("audience must be set unless skipAudienceCheck is set.");
            }

            if (!skipNonceCheck && nonceText == null && nonceBytes == null) {
                throw new IllegalArgumentException("nonce must be set unless skipNonceCheck is set.");
            }

            return new PresentationOptions(
                this,
                Arguments.toBytes(audienceText, audienceBytes, "audience", maxInputLength),
                Arguments.toBytes(nonceText, nonceBytes, "nonce", maxInputLength));
        }
    }
}
