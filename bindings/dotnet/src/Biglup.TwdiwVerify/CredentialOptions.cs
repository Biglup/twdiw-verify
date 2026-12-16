/*
 * \file CredentialOptions.cs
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

namespace Biglup.TwdiwVerify;

/// <summary>
/// The time, the clock skew and the input limit
/// <see cref="TwdiwVerifier.VerifyCredential(string, CredentialOptions?)"/> takes.
/// </summary>
/// <example>
/// <code>
/// CredentialOptions options = new() { Now = 1781000000, MaxInputLength = 64 * 1024 };
/// </code>
/// </example>
public sealed class CredentialOptions : VerificationOptions
{
    /// <summary>
    /// Creates options with the defaults: the clock of the platform, no clock skew and an input limit of 1 MiB.
    /// </summary>
    public CredentialOptions()
    {
    }
}
