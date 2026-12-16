/*
 * \file OneTimeInitialization.cs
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

using System;
using System.Threading;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Runs the one step the C library needs before threads use it, once, and remembers how it ended.
/// </summary>
/// <remarks>
/// The first thread that asks runs the step, and every thread that asks meanwhile waits until it is done. A
/// step that fails is not run again: the result code it gave, or the exception it threw, is reported to every
/// later caller.
/// </remarks>
internal sealed class OneTimeInitialization
{
    /// <summary>The result code of the step, computed by the first caller.</summary>
    private readonly Lazy<int> _code;

    /// <summary>
    /// Creates the initialization for a step.
    /// </summary>
    /// <param name="initialize">The step, which gives a result code that is 0 for success.</param>
    internal OneTimeInitialization(Func<int> initialize)
    {
        _code = new Lazy<int>(initialize, LazyThreadSafetyMode.ExecutionAndPublication);
    }

    /// <summary>
    /// Runs the step if no caller has yet, and reports a step that failed.
    /// </summary>
    /// <exception cref="TwdiwInternalException">The step gave a result code other than success.</exception>
    /// <exception cref="DllNotFoundException">The native library could not be loaded.</exception>
    internal void Ensure()
    {
        int code = _code.Value;

        if (code != NativeMethods.Success)
        {
            throw new TwdiwInternalException(code);
        }
    }
}
