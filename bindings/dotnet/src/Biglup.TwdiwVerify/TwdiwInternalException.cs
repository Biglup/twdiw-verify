/*
 * \file TwdiwInternalException.cs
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
using System.Globalization;

namespace Biglup.TwdiwVerify;

/// <summary>
/// Thrown when the C library did what it never does: its one-time initialization failed, a call wrote no
/// document, or the document is not one the library writes.
/// </summary>
/// <remarks>
/// This is a defect of the library or of the binding to report, not a fault of the texts or the options of the
/// call, and no input is meant to cause it. It is an exception and not a crash so that a service is not stopped
/// by it. The call verified nothing and is to be treated as a failure. The exception carries the result code of
/// the library and nothing from the input. A failed initialization is kept: every later call throws an
/// exception with the same code.
/// </remarks>
public sealed class TwdiwInternalException : Exception
{
    /// <summary>
    /// Creates the exception for a result code.
    /// </summary>
    /// <param name="code">The result code the library gave at the step that went wrong.</param>
    internal TwdiwInternalException(int code)
        : base(
            "The library or the binding has a defect, which is not caused by the input. Result code: " +
            code.ToString(CultureInfo.InvariantCulture) + ".")
    {
        Code = code;
    }

    /// <summary>
    /// Gets the result code the library gave at the step that went wrong.
    /// </summary>
    /// <value>
    /// The result code. It is the code of success, 0, when the library reported success and what it wrote could
    /// not be used.
    /// </value>
    public int Code { get; }
}
