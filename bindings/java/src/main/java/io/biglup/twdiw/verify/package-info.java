/*
 * \file package-info.java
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

/**
 * Offline verifier for Taiwan Digital Identity Wallet credentials, presentations and status lists.
 *
 * <p>The package is the Java binding of twdiw-verify, a C library. {@link io.biglup.twdiw.verify.TwdiwVerify}
 * has the three operations. Each hands its arguments to the C library and gives back what the library
 * answered: a result that says whether the check succeeded and why not, what was verified, and the JSON
 * document the library wrote, byte for byte.
 *
 * <p>A check that fails is a result, never an exception. Nothing is downloaded, and the current time is an
 * option of each call. Every type of the package can be shared between threads, but for the builders of the
 * options.
 *
 * <p>Unofficial: the library is not affiliated with or endorsed by the Ministry of Digital Affairs.
 */
package io.biglup.twdiw.verify;
